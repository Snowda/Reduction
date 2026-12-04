// The raw HTTP/1.1 data plane: parse the client head in place, forward edited head bytes to a pooled backend
// connection, relay the response re-framed as hyper would. Anything it cannot reproduce exactly goes to hyper.
use std::io;
use std::time::Instant;

use bytes::{Buf, Bytes};
use http::Method;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::{Instant as TokioInstant, Sleep};
use tracing::{Level, warn};

use super::ProxyState;
use super::admission::request_timeout;
use super::outcome::{BODY_TIMED_OUT, record_completion};
use crate::proxy::pool::Shard;
use crate::proxy::router::ListenerScope;
use crate::transport::ConnectAddr;

// The three wire parsers are pub so the fuzz crate can drive them directly (fuzz/src/fastlane/).
pub mod chunked;
mod client;
mod date;
mod deadline;
mod exchange;
pub mod fields;
mod h2;
mod local;
mod prefixed;
mod relay;
pub mod request;
pub mod response;
#[cfg(test)]
pub mod testutil;
mod upstream;

use client::{ClientIo, Disposition};
use deadline::{Deadline, Timers};
use exchange::{ConnCtx, Exchange, serve_exchange};
use fields::{ClientClose, PeerFields};
use local::write_refusal;
pub use prefixed::Prefixed;
use request::{ClassifyInput, NotReady, RequestFacts, Template, classify};
use response::RequestMethod;

// A head still incomplete at this size is left to hyper, which owns the 400/431 answers for long heads.
const MAX_REQUEST_HEAD: usize = 64 * 1024;

// How the raw plane left a connection: finished, or handed to hyper with every byte it read replayed first.
pub enum Served<IO> {
	Done,
	Handoff(Prefixed<IO>),
}

// Why a connection has no next request for this lane: hyper takes it, or it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
	Handoff,
	Closed,
}

fn handoff<IO>(client: ClientIo<IO>) -> Served<IO> {
	return Served::Handoff(Prefixed::new(client.buf.freeze(), client.io));
}

// The head missed its deadline: close with no response, as hyper does on its header read timeout. A warning
// shows only when part of a head was read. An idle keep-alive connection closes without a log line.
#[cold]
fn head_timed_out(buf: &[u8]) -> Stop {
	if !buf.is_empty() {
		warn!("request head did not arrive by the request deadline");
	}
	return Stop::Closed;
}

// Read until the buffer holds a classified head. An idle connection closes on the shutdown signal, as hyper's
// graceful shutdown closes a connection with no request in progress. As with hyper's header read timeout, the
// clock starts when the wait for a head starts, so it also covers keep-alive idle time. The bound is the
// global request timeout because the route, and so its own timeout, is not known until the head parses.
async fn next_request<IO: AsyncRead + AsyncWrite + Unpin>(
	client: &mut ClientIo<IO>,
	(ctx, input): (&ConnCtx<'_>, &ClassifyInput<'_>),
	template: &mut Template,
	head: &mut Deadline<'_>,
) -> Result<RequestFacts, Stop> {
	let due: TokioInstant = TokioInstant::now() + request_timeout(ctx.state, None);
	loop {
		// While a subscriber takes the proxy_request span, hyper's path records spans this path does not.
		if tracing::enabled!(target: super::SPAN_TARGET, Level::DEBUG) {
			return Err(Stop::Handoff);
		}
		if !client.buf.is_empty() {
			match classify(&client.buf, input, template) {
				Ok(facts) => return Ok(facts),
				Err(NotReady::Handoff) => return Err(Stop::Handoff),
				Err(NotReady::Partial) if client.buf.len() >= MAX_REQUEST_HEAD => return Err(Stop::Handoff),
				Err(NotReady::Partial) => {}
			}
		}
		let bounded: Option<io::Result<usize>> = if client.buf.is_empty() {
			tokio::select! {
				read = head.bound(due, client.read_more()) => read,
				() = ctx.signal.closed() => return Err(Stop::Closed),
			}
		} else {
			head.bound(due, client.read_more()).await
		};
		let Some(read) = bounded else {
			return Err(head_timed_out(&client.buf));
		};
		match read {
			Ok(0) | Err(_) => return Err(Stop::Closed),
			Ok(_) => {}
		}
	}
}

// The whole body is buffered before forwarding; a client that closes first gets no response, as from hyper.
async fn read_body<IO: AsyncRead + AsyncWrite + Unpin>(client: &mut ClientIo<IO>, len: usize) -> Option<Bytes> {
	while client.buf.len() < len {
		match client.read_more().await {
			Ok(0) | Err(_) => return None,
			Ok(_) => {}
		}
	}
	return Some(client.buf.split_to(len).freeze());
}

// The body missed the request deadline: answer 408 and close, as hyper's path does.
#[cold]
async fn refuse_late_body<IO: AsyncRead + AsyncWrite + Unpin>(
	mut client: ClientIo<IO>,
	state: &ProxyState,
	start: Instant,
	facts: &RequestFacts,
) -> Served<IO> {
	let backend_id: &str = facts.route.backend_id.as_str();
	warn!(backend = backend_id, "request body did not arrive by the request deadline");
	record_completion(state, start, BODY_TIMED_OUT.status(), backend_id);
	let method: RequestMethod = if facts.method == Method::HEAD {
		RequestMethod::Head
	} else {
		RequestMethod::Other
	};
	let _ = write_refusal(&mut client, BODY_TIMED_OUT, method, ClientClose::Close).await;
	let _ = client.io.shutdown().await;
	return Served::Done;
}

pub async fn serve<IO: AsyncRead + AsyncWrite + Unpin>(
	io: IO,
	peer: ConnectAddr,
	state: &'static ProxyState,
	listener: Option<ListenerScope>,
	signal: &watch::Sender<()>,
	shard: Shard,
) -> Served<IO> {
	let Some(peer_headers) = PeerFields::new(peer).and_then(|fields: PeerFields| fields.headers()) else {
		return Served::Handoff(Prefixed::new(Bytes::new(), io));
	};
	let mut client: ClientIo<IO> = ClientIo::new(io);
	let mut template: Template = Template::default();
	let ctx: ConnCtx<'_> = ConnCtx {
		state,
		peer,
		signal,
		shard,
	};
	let input: ClassifyInput<'_> = ClassifyInput {
		state,
		listener: listener.as_ref().map(ListenerScope::as_str),
		peer,
		peer_headers: &peer_headers,
	};
	let request_timer: Sleep = deadline::unarmed();
	let idle_timer: Sleep = deadline::unarmed();
	tokio::pin!(request_timer, idle_timer);
	let mut timers: Timers<'_> = Timers {
		request: Deadline::new(request_timer),
		idle: Deadline::new(idle_timer),
	};
	loop {
		let facts: RequestFacts = match next_request(&mut client, (&ctx, &input), &mut template, &mut timers.request).await {
			Ok(facts) => facts,
			Err(Stop::Handoff) => return handoff(client),
			Err(Stop::Closed) => return Served::Done,
		};
		client.buf.advance(facts.head_len);
		// The body read counts against the request deadline, as on hyper's path.
		let start: Instant = Instant::now();
		let due: TokioInstant = TokioInstant::from_std(start + request_timeout(state, facts.route.timeout));
		let body: Bytes = match timers.request.bound(due, read_body(&mut client, facts.body_len)).await {
			Some(Some(body)) => body,
			Some(None) => return Served::Done,
			None => return refuse_late_body(client, state, start, &facts).await,
		};
		let exchange: Exchange<'_> = Exchange {
			facts,
			template: &mut template,
			body,
			start,
		};
		if serve_exchange(&mut client, &ctx, exchange, &mut timers).await == Disposition::Close {
			let _ = client.io.shutdown().await;
			return Served::Done;
		}
	}
}

#[cfg(test)]
mod tests {
	use std::mem::size_of_val;
	use std::time::{Duration, Instant};

	use tokio::io::{AsyncReadExt, duplex, split};
	use tokio::task::JoinHandle;
	use tokio::time::{sleep, timeout};

	use super::testutil::{
		Backend, CASE_TIMEOUT, Drive, Ending, Greeting, Left, PEER, Run, Signal, drive, drive_with, spawn_backend, state,
		status_lines,
	};
	use super::*;
	use crate::tls::PeerIdentity;
	use crate::transport::ConnectAddr;
	use crate::test_support::Fail;

	const PLAIN: &[u8] = b"GET /plain?q=1 HTTP/1.1\r\nHost: front\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n";
	const ABSOLUTE: &[u8] = b"GET http://front/plain HTTP/1.1\r\nHost: front\r\n\r\n";
	const PIPE_BYTES: usize = 4096;
	// Where the split-head test cuts its request, inside the Host field.
	const SPLIT_AT: usize = 20;
	// Long enough for the server to read and classify the first piece alone.
	const PIECE_GAP: Duration = Duration::from_millis(50);
	// The trickle outlasts CASE_TIMEOUT, so only the proxy's deadline can end it.
	const TRICKLE_BODY: usize = 64;
	const TRICKLE_GAP: Duration = Duration::from_millis(250);
	// The 408 can come this much after the deadline: one gap plus timer jitter.
	const TRICKLE_SLACK: Duration = Duration::from_secs(1);
	const SPKI_BYTE: u8 = 7;
	const SPKI_LEN: usize = 32;
	// A held lease is over 1 KiB, so each copy of one in the exchange's state shows here. 12336 B before the slot.
	const MAX_SERVE_FUTURE_BYTES: usize = 12 * 1024;

	#[test]
	fn serve_future_stays_small() -> Result<(), Fail> {
		let state: &'static ProxyState = state(PEER.0)?;
		let (signal, _receiver) = watch::channel(());
		let (server, _client) = duplex(PIPE_BYTES);
		let size: usize = size_of_val(&serve(server, PEER, state, None, &signal, Shard::FIRST));
		assert!(size <= MAX_SERVE_FUTURE_BYTES, "serve future is {size} B per connection: keep the lease in the exchange's slot");
		return Ok(());
	}

	#[tokio::test]
	async fn a_plain_get_is_relayed_and_its_upstream_pooled() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let run: Run = drive(state, PLAIN).await?;
		let text: String = run.text();
		assert_eq!(status_lines(&text), ["HTTP/1.1 200 OK"], "{text}");
		assert!(text.ends_with("\r\n\r\nhello"), "{text}");
		assert!(text.contains("\r\ndate: "), "a missing Date is added: {text}");
		assert_eq!((run.ending, run.left), (Ending::Open, Left::Done), "keep-alive, then done once the client left");
		let sent: Vec<Vec<u8>> = backend.take_requests();
		assert_eq!(sent.len(), 1);
		let upstream: String = String::from_utf8_lossy(&sent[0]).into_owned();
		assert!(upstream.starts_with("GET /plain?q=1 HTTP/1.1\r\n"), "{upstream}");
		assert!(upstream.contains("host: localhost\r\n"), "Host is the backend's: {upstream}");
		assert!(upstream.contains("x-forwarded-for: 127.0.0.1\r\n"), "the proven peer is forwarded: {upstream}");
		assert!(!upstream.contains("6.6.6.6"), "the client's chain is dropped: {upstream}");
		assert_eq!(state.conn_pool.pooled_raw_h1_conns(&backend.addr), 1, "the upstream went back to the raw pool");
		return Ok(());
	}

	#[tokio::test]
	async fn pipelined_requests_are_answered_in_order_on_one_upstream() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let run: Run = drive(state, b"GET /a HTTP/1.1\r\n\r\nGET /chunked HTTP/1.1\r\n\r\n").await?;
		let text: String = run.text();
		assert_eq!(status_lines(&text), ["HTTP/1.1 200 OK", "HTTP/1.1 200 OK"], "{text}");
		assert!(text.ends_with("3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n"), "the second is re-chunked: {text}");
		let sent: Vec<Vec<u8>> = backend.take_requests();
		assert!(sent[0].starts_with(b"GET /a ") && sent[1].starts_with(b"GET /chunked "), "{sent:?}");
		assert_eq!(backend.accepted(), 1, "the second request reused the first's upstream");
		return Ok(());
	}

	#[tokio::test]
	async fn a_head_the_raw_plane_cannot_serve_is_handed_off_with_every_byte() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let run: Run = drive(state, ABSOLUTE).await?;
		assert!(run.bytes.is_empty(), "the raw plane wrote nothing: {}", run.text());
		assert_eq!(run.left, Left::Handoff(ABSOLUTE.to_vec()), "hyper sees the request as the client sent it");
		assert!(backend.take_requests().is_empty());
		return Ok(());
	}

	#[tokio::test]
	async fn a_handoff_after_a_served_request_replays_only_the_unserved_bytes() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let mut request: Vec<u8> = PLAIN.to_vec();
		request.extend_from_slice(ABSOLUTE);
		let run: Run = drive(state, &request).await?;
		assert_eq!(status_lines(&run.text()), ["HTTP/1.1 200 OK"], "{}", run.text());
		assert_eq!(run.left, Left::Handoff(ABSOLUTE.to_vec()));
		return Ok(());
	}

	#[tokio::test]
	async fn a_head_still_partial_at_the_limit_is_handed_off() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let mut request: Vec<u8> = b"GET / HTTP/1.1\r\nx-long: ".to_vec();
		request.resize(MAX_REQUEST_HEAD + 1, b'a');
		let run: Run = drive(state, &request).await?;
		assert!(run.bytes.is_empty(), "hyper owns the answer to a long head");
		assert_eq!(run.left, Left::Handoff(request), "every byte read is replayed");
		return Ok(());
	}

	#[tokio::test]
	async fn a_client_that_closes_mid_body_gets_no_response_and_nothing_is_forwarded() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let run: Run = drive(state, b"POST /echo HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc").await?;
		assert!(run.bytes.is_empty(), "{}", run.text());
		assert_eq!(run.left, Left::Done);
		assert!(backend.take_requests().is_empty(), "a partial body is never sent upstream");
		return Ok(());
	}

	#[tokio::test]
	async fn an_idle_connection_closes_on_the_shutdown_signal() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let run: Run = drive_with(
			state,
			Drive {
				signal: Signal::Closed,
				..Drive::new(b"")
			},
		)
		.await?;
		assert_eq!((run.bytes.len(), run.ending, run.left), (0, Ending::Closed, Left::Done));
		return Ok(());
	}

	#[tokio::test]
	async fn a_peer_identity_hyper_would_refuse_hands_the_connection_off_unread() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let identity: PeerIdentity = PeerIdentity::from_cn_for_test("dev\u{1}", [SPKI_BYTE; SPKI_LEN])?;
		let run: Run = drive_with(
			state,
			Drive {
				peer: ConnectAddr(PEER.0, Some(identity)),
				..Drive::new(PLAIN)
			},
		)
		.await?;
		assert!(run.bytes.is_empty());
		// Nothing was read before the handoff, so the replay is the stream itself: the whole request.
		assert_eq!(run.left, Left::Handoff(PLAIN.to_vec()));
		return Ok(());
	}

	// The client sends one body byte in each gap. No single read stalls, so only a deadline over the whole body stops it.
	#[tokio::test]
	async fn a_body_trickled_past_the_request_timeout_is_answered_408_and_closed() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let limit: Duration = state.timeouts.request.get();
		let (client, server) = duplex(PIPE_BYTES);
		let (mut reader, mut writer) = split(client);
		let task: JoinHandle<bool> = tokio::spawn(async move {
			let (signal, _receiver) = watch::channel(());
			return matches!(serve(server, PEER, state, None, &signal, Shard::FIRST).await, Served::Done);
		});
		let head: String = format!("POST / HTTP/1.1\r\nContent-Length: {TRICKLE_BODY}\r\n\r\n");
		writer.write_all(head.as_bytes()).await.map_err(|err| fail!("{err:?}"))?;
		let started: Instant = Instant::now();
		let trickle: JoinHandle<usize> = tokio::spawn(async move {
			let mut sent: usize = 0;
			while sent < TRICKLE_BODY && writer.write_all(b"x").await.is_ok() {
				sent += 1;
				sleep(TRICKLE_GAP).await;
			}
			return sent;
		});
		let mut got: Vec<u8> = Vec::new();
		timeout(CASE_TIMEOUT, reader.read_to_end(&mut got))
			.await
			.map_err(|_| "a trickled body held the connection past its deadline")?
			.map_err(|err| fail!("{err:?}"))?;
		let elapsed: Duration = started.elapsed();
		trickle.abort();
		let text: String = String::from_utf8_lossy(&got).into_owned();
		assert_eq!(status_lines(&text), ["HTTP/1.1 408 Request Timeout"], "{text}");
		assert!(text.contains("\r\nconnection: close\r\n"), "{text}");
		assert!(elapsed >= limit, "the deadline covers the whole body, not one read: {elapsed:?}");
		assert!(elapsed < limit + TRICKLE_SLACK, "the 408 comes at the deadline: {elapsed:?}");
		assert!(task.await.map_err(|err| fail!("{err:?}"))?, "the connection ends served, not handed off");
		assert!(backend.take_requests().is_empty(), "a partial body is never sent upstream");
		return Ok(());
	}

	// The client sends one head byte in each gap. No single read stalls, so only a deadline over the whole head
	// stops it. hyper closes with no response on its header read timeout, so this plane does the same.
	#[tokio::test]
	async fn a_head_trickled_past_the_request_timeout_is_closed_unanswered() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let limit: Duration = state.timeouts.request.get();
		let (client, server) = duplex(PIPE_BYTES);
		let (mut reader, mut writer) = split(client);
		// Taken before serve starts: the head clock starts when serve first waits for a head.
		let started: Instant = Instant::now();
		let task: JoinHandle<bool> = tokio::spawn(async move {
			let (signal, _receiver) = watch::channel(());
			return matches!(serve(server, PEER, state, None, &signal, Shard::FIRST).await, Served::Done);
		});
		let trickle: JoinHandle<usize> = tokio::spawn(async move {
			let mut sent: usize = 0;
			while sent < PLAIN.len() && writer.write_all(&PLAIN[sent..=sent]).await.is_ok() {
				sent += 1;
				sleep(TRICKLE_GAP).await;
			}
			return sent;
		});
		let mut got: Vec<u8> = Vec::new();
		timeout(CASE_TIMEOUT, reader.read_to_end(&mut got))
			.await
			.map_err(|_| "a trickled head held the connection past its deadline")?
			.map_err(|err| fail!("{err:?}"))?;
		let elapsed: Duration = started.elapsed();
		trickle.abort();
		assert!(got.is_empty(), "the connection closes unanswered: {}", String::from_utf8_lossy(&got));
		assert!(elapsed >= limit, "the deadline covers the whole head, not one read: {elapsed:?}");
		assert!(elapsed < limit + TRICKLE_SLACK, "the close comes at the deadline: {elapsed:?}");
		assert!(task.await.map_err(|err| fail!("{err:?}"))?, "the connection ends served, not handed off");
		assert!(backend.take_requests().is_empty(), "a partial head is never sent upstream");
		return Ok(());
	}

	#[tokio::test]
	async fn a_head_split_across_reads_is_served_once_whole() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let (mut client, server) = duplex(PIPE_BYTES);
		let task: JoinHandle<bool> = tokio::spawn(async move {
			let (signal, _receiver) = watch::channel(());
			let served: Served<_> = serve(server, PEER, state, None, &signal, Shard::FIRST).await;
			return matches!(served, Served::Done);
		});
		client.write_all(&PLAIN[..SPLIT_AT]).await.map_err(|err| fail!("{err:?}"))?;
		sleep(PIECE_GAP).await;
		client.write_all(&PLAIN[SPLIT_AT..]).await.map_err(|err| fail!("{err:?}"))?;
		client.shutdown().await.map_err(|err| fail!("{err:?}"))?;
		let mut got: Vec<u8> = Vec::new();
		timeout(CASE_TIMEOUT, client.read_to_end(&mut got))
			.await
			.map_err(|_| "no end of response")?
			.map_err(|err| fail!("{err:?}"))?;
		let text: String = String::from_utf8_lossy(&got).into_owned();
		assert_eq!(status_lines(&text), ["HTTP/1.1 200 OK"], "{text}");
		assert!(task.await.map_err(|err| fail!("{err:?}"))?, "the connection ends served, not handed off");
		return Ok(());
	}
}
