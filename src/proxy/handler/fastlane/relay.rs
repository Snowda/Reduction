// Relay a backend response to the client: the edited head, then the body re-framed as hyper's server would.
use std::io::Write;
use std::time::Duration;

use bytes::Buf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::time::Instant;
use tracing::debug;

use super::chunked::ChunkedDecoder;
use super::client::{ClientIo, Disposition};
use super::deadline::Deadline;
use super::fields::ClientClose;
use super::response::{Decode, Encode, ResponseFacts, Reuse};
use crate::proxy::pool::{RawConn, RawLease};

// Free space kept ahead of each backend read.
const READ_RESERVE: usize = 16 * 1024;

// Why a relay stopped early. The client connection then closes mid-message, as hyper aborts on a body error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abort {
	Framing,
	TooLarge,
	Short,
	Overrun,
}

enum Decoder {
	Empty,
	Length(u64),
	Chunked(ChunkedDecoder),
	UntilClose,
}

pub struct Encoder {
	encode: Encode,
	remaining: u64,
}

impl Encoder {
	pub const fn new(encode: Encode) -> Self {
		let remaining: u64 = match encode {
			Encode::Length(n) => n,
			Encode::Empty | Encode::Chunked | Encode::UntilClose => 0,
		};
		return Self { encode, remaining };
	}

	pub fn emit(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Abort> {
		if data.is_empty() {
			return Ok(());
		}
		match self.encode {
			Encode::Empty => return Err(Abort::Overrun),
			Encode::Length(_) => {
				let len: u64 = u64::try_from(data.len()).unwrap_or(u64::MAX);
				if len > self.remaining {
					return Err(Abort::Overrun);
				}
				self.remaining -= len;
				out.extend_from_slice(data);
			}
			Encode::Chunked => {
				// hyper's chunk-size line: uppercase hex, no extensions.
				let _ = write!(out, "{:X}\r\n", data.len());
				out.extend_from_slice(data);
				out.extend_from_slice(b"\r\n");
			}
			Encode::UntilClose => out.extend_from_slice(data),
		}
		return Ok(());
	}

	// A sized body with every byte sent.
	#[must_use]
	pub const fn is_complete(&self) -> bool {
		return matches!(self.encode, Encode::Length(_)) && self.remaining == 0;
	}

	pub fn finish(&self, out: &mut Vec<u8>) -> Result<(), Abort> {
		if self.remaining > 0 {
			return Err(Abort::Short);
		}
		if self.encode == Encode::Chunked {
			out.extend_from_slice(b"0\r\n\r\n");
		}
		return Ok(());
	}
}

// Count `data` against the response cap, then encode it.
pub fn emit_data(encoder: &mut Encoder, allowance: &mut u64, data: &[u8], out: &mut Vec<u8>) -> Result<(), Abort> {
	let len: u64 = u64::try_from(data.len()).unwrap_or(u64::MAX);
	if len > *allowance {
		return Err(Abort::TooLarge);
	}
	*allowance -= len;
	return encoder.emit(data, out);
}

struct Body {
	decoder: Decoder,
	encoder: Encoder,
	// Data bytes still allowed under max_response_body_bytes (http_body_util::Limited).
	allowance: u64,
}

impl Body {
	fn new(decode: Decode, encode: Encode, cap: u64) -> Self {
		let decoder: Decoder = match decode {
			Decode::Empty | Decode::Length(0) => Decoder::Empty,
			Decode::Length(n) => Decoder::Length(n),
			Decode::Chunked => Decoder::Chunked(ChunkedDecoder::default()),
			Decode::UntilClose => Decoder::UntilClose,
		};
		return Self {
			decoder,
			encoder: Encoder::new(encode),
			allowance: cap,
		};
	}

	// Consume what `input` holds: the bytes used and whether the body ended.
	fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(usize, bool), Abort> {
		let Self {
			decoder,
			encoder,
			allowance,
		} = self;
		let (used, is_done): (usize, bool) = match decoder {
			Decoder::Empty => (0, true),
			Decoder::Length(remaining) => {
				let take: usize = usize::try_from(*remaining).unwrap_or(usize::MAX).min(input.len());
				*remaining -= u64::try_from(take).unwrap_or(u64::MAX);
				emit_data(encoder, allowance, &input[..take], out)?;
				(take, *remaining == 0)
			}
			Decoder::Chunked(chunks) => {
				let mut failed: Option<Abort> = None;
				let used: usize = chunks
					.decode(input, &mut |span: &[u8]| {
						if failed.is_none() {
							failed = emit_data(encoder, allowance, span, out).err();
						}
					})
					.map_err(|err| {
						debug!(error = %err, "aborting relay");
						return Abort::Framing;
					})?;
				if let Some(abort) = failed {
					return Err(abort);
				}
				(used, chunks.is_done())
			}
			Decoder::UntilClose => {
				emit_data(encoder, allowance, input, out)?;
				(input.len(), false)
			}
		};
		if is_done {
			encoder.finish(out)?;
		}
		return Ok((used, is_done));
	}

	// The backend closed: only a close-delimited body ends this way.
	fn end_of_stream(&self, out: &mut Vec<u8>) -> Result<(), Abort> {
		if !matches!(self.decoder, Decoder::UntilClose) {
			return Err(Abort::Short);
		}
		return self.encoder.finish(out);
	}
}

pub struct RelayLimits {
	pub idle_timeout: Duration,
	pub max_body_bytes: u64,
}

// Send the head and body. The upstream connection returns to the pool only after a complete, keep-alive body
// with nothing read past its end; otherwise it closes here, before the caller's guards drop. The slot ends empty.
pub async fn relay<IO: AsyncRead + AsyncWrite + Unpin>(
	client: &mut ClientIo<IO>,
	slot: &mut Option<RawLease>,
	facts: ResponseFacts,
	(close, limits): (ClientClose, RelayLimits),
	idle: &mut Deadline<'_>,
) -> Disposition {
	let Some(lease) = slot.as_mut() else {
		return Disposition::Close;
	};
	client.out.clear();
	client.out.extend_from_slice(&lease.conn.head_out);
	client.end_head(close, facts.date);
	let mut body: Body = Body::new(facts.decode, facts.encode, limits.max_body_bytes);
	let is_complete: bool = match pump(client, &mut lease.conn, &mut body, (limits.idle_timeout, idle)).await {
		Ok(()) => true,
		Err(abort) => {
			debug!(?abort, "raw relay stopped before the body ended");
			false
		}
	};
	let reusable: bool = is_complete
		&& facts.upstream == Reuse::KeepAlive
		&& !matches!(body.decoder, Decoder::UntilClose)
		&& lease.conn.read_buf.is_empty();
	if let Some(lease) = slot.take()
		&& reusable
	{
		lease.release();
	}
	if !is_complete || close == ClientClose::Close || facts.encode == Encode::UntilClose {
		return Disposition::Close;
	}
	return Disposition::KeepAlive;
}

async fn pump<IO: AsyncRead + AsyncWrite + Unpin>(
	client: &mut ClientIo<IO>,
	conn: &mut RawConn,
	body: &mut Body,
	(idle_timeout, idle): (Duration, &mut Deadline<'_>),
) -> Result<(), Abort> {
	loop {
		let (used, is_done): (usize, bool) = body.feed(&conn.read_buf, &mut client.out)?;
		conn.read_buf.advance(used);
		if is_done || !client.out.is_empty() {
			client.send_out().await.map_err(|_| Abort::Short)?;
		}
		if is_done {
			return Ok(());
		}
		conn.read_buf.reserve(READ_RESERVE);
		let read: usize = match idle.bound(Instant::now() + idle_timeout, conn.stream.read_buf(&mut conn.read_buf)).await {
			Some(Ok(n)) => n,
			Some(Err(_)) | None => return Err(Abort::Short),
		};
		if read == 0 {
			body.end_of_stream(&mut client.out)?;
			client.send_out().await.map_err(|_| Abort::Short)?;
			return Ok(());
		}
	}
}

#[cfg(test)]
mod tests {

	use http::StatusCode;
	use tokio::io::{DuplexStream, duplex};
	use tokio::time::Sleep;

	use super::super::deadline::unarmed;
	use super::super::response::{DateField, RequestMethod};
	use super::super::testutil::{
		BACKEND_HOST, BIG_BODY, Backend, CASE_TIMEOUT, Drive, Ending, Greeting, KEEP_ALIVE_READ, Run, backend_config, drive, drive_with,
		spawn_backend, state, status_lines,
	};
	use super::super::upstream::{Lane, forward_raw};
	use super::*;
	use crate::config::BackendConfig;
	use crate::proxy::handler::policy::RetryAfterField;
	use crate::proxy::handler::ProxyState;
	use crate::proxy::pool::Shard;
	use crate::test_support::Fail;

	const CAP: u64 = 1024;
	// The fixture's response_idle timeout. A stalled body ends no sooner.
	const IDLE_TIMEOUT: Duration = Duration::from_secs(1);
	const PIPE_BYTES: usize = 4096;

	struct Left {
		slot: Option<RawLease>,
		pooled: usize,
		disposition: Disposition,
	}

	// Fill a slot from `path`, relay it, and report what stays behind.
	async fn after_relay(path: &str) -> Result<Left, Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let config: BackendConfig = backend_config(backend.addr)?;
		let timer: Sleep = unarmed();
		tokio::pin!(timer);
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let mut lane: Lane<'_, '_> = Lane {
			shard: Shard::FIRST,
			deadline: &mut deadline,
		};
		let request: Vec<u8> = format!("GET {path} HTTP/1.1\r\nhost: {BACKEND_HOST}\r\n\r\n").into_bytes();
		let mut slot: Option<RawLease> = None;
		let facts: ResponseFacts = forward_raw(state, &config, (CASE_TIMEOUT, &mut lane), (&request, RequestMethod::Other), &mut slot)
			.await
			.map_err(|err| fail!("{err}"))?;
		let (server, _peer): (DuplexStream, DuplexStream) = duplex(PIPE_BYTES);
		let mut client: ClientIo<DuplexStream> = ClientIo::new(server);
		let limits: RelayLimits = RelayLimits {
			idle_timeout: IDLE_TIMEOUT,
			max_body_bytes: CAP,
		};
		let disposition: Disposition = relay(&mut client, &mut slot, facts, (ClientClose::KeepAlive, limits), &mut deadline).await;
		return Ok(Left {
			slot,
			pooled: state.conn_pool.pooled_raw_h1_conns(&backend.addr),
			disposition,
		});
	}

	// A lease left in the slot would close only after serve_exchange drops the guards that count it.
	#[tokio::test]
	async fn a_relay_empties_its_slot_whatever_becomes_of_the_lease() -> Result<(), Fail> {
		let pooled: Left = after_relay("/").await?;
		assert!(pooled.slot.is_none(), "a reusable lease went back to the pool");
		assert_eq!((pooled.pooled, pooled.disposition), (1, Disposition::KeepAlive));
		let retired: Left = after_relay("/close").await?;
		assert!(retired.slot.is_none(), "a lease the backend closes is dropped");
		assert_eq!((retired.pooled, retired.disposition), (0, Disposition::KeepAlive));
		let aborted: Left = after_relay("/big").await?;
		assert!(aborted.slot.is_none(), "an aborted relay drops its lease too");
		assert_eq!((aborted.pooled, aborted.disposition), (0, Disposition::Close));
		return Ok(());
	}

	// serve_exchange only relays a filled slot; if that ever broke, the client must get a close and no bytes.
	#[tokio::test]
	async fn an_empty_slot_closes_the_client_with_nothing_sent() {
		let timer: Sleep = unarmed();
		tokio::pin!(timer);
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let (server, _peer): (DuplexStream, DuplexStream) = duplex(PIPE_BYTES);
		let mut client: ClientIo<DuplexStream> = ClientIo::new(server);
		let facts: ResponseFacts = ResponseFacts {
			status: StatusCode::OK,
			decode: Decode::Empty,
			encode: Encode::Empty,
			upstream: Reuse::KeepAlive,
			date: DateField::Present,
			retry_after: RetryAfterField::Absent,
		};
		let limits: RelayLimits = RelayLimits {
			idle_timeout: IDLE_TIMEOUT,
			max_body_bytes: CAP,
		};
		let disposition: Disposition = relay(&mut client, &mut None, facts, (ClientClose::KeepAlive, limits), &mut deadline).await;
		assert_eq!(disposition, Disposition::Close);
		assert!(client.out.is_empty(), "no head is written without a lease");
	}

	async fn served(path: &str) -> Result<(Run, usize), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let request: Vec<u8> = format!("GET {path} HTTP/1.1\r\n\r\n").into_bytes();
		let run: Run = drive_with(
			state,
			Drive {
				window: KEEP_ALIVE_READ,
				..Drive::new(&request)
			},
		)
		.await?;
		return Ok((run, state.conn_pool.pooled_raw_h1_conns(&backend.addr)));
	}

	#[tokio::test]
	async fn a_body_over_the_cap_aborts_the_client_connection() -> Result<(), Fail> {
		let (run, pooled): (Run, usize) = served("/big").await?;
		assert_eq!(run.ending, Ending::Closed, "the client sees the connection end mid-message");
		assert!(run.bytes.len() < BIG_BODY, "the whole body never arrives: {} bytes", run.bytes.len());
		assert_eq!(pooled, 0, "an aborted upstream is not pooled");
		return Ok(());
	}

	#[tokio::test]
	async fn a_stalled_body_ends_at_the_idle_timeout() -> Result<(), Fail> {
		let start: Instant = Instant::now();
		let (run, pooled): (Run, usize) = served("/stall-body").await?;
		assert!(run.text().ends_with("\r\n\r\nabc"), "what arrived is relayed: {}", run.text());
		assert_eq!(run.ending, Ending::Closed);
		assert!(start.elapsed() >= IDLE_TIMEOUT, "not before the idle timeout: {:?}", start.elapsed());
		assert_eq!(pooled, 0);
		return Ok(());
	}

	#[tokio::test]
	async fn a_close_delimited_body_closes_the_client_after_it() -> Result<(), Fail> {
		let (run, pooled): (Run, usize) = served("/http10").await?;
		let text: String = run.text();
		assert_eq!(status_lines(&text), ["HTTP/1.0 200 OK"], "hyper's server keeps a 1.0 response's version: {text}");
		assert!(text.ends_with("until-close"), "{text}");
		assert_eq!(run.ending, Ending::Closed, "only a close can end that body for the client");
		assert_eq!(pooled, 0);
		return Ok(());
	}

	#[tokio::test]
	async fn bytes_past_the_body_keep_the_upstream_out_of_the_pool() -> Result<(), Fail> {
		let (run, pooled): (Run, usize) = served("/leftover").await?;
		assert!(run.text().ends_with("\r\n\r\nok"), "only the framed body is relayed: {}", run.text());
		assert_eq!(run.ending, Ending::Open, "the client connection is still sound");
		assert_eq!(pooled, 0, "a connection with unrequested bytes is retired");
		return Ok(());
	}

	#[tokio::test]
	async fn an_upstream_close_retires_it_but_keeps_the_client() -> Result<(), Fail> {
		let (run, pooled): (Run, usize) = served("/close").await?;
		assert!(run.text().ends_with("\r\n\r\nok"), "{}", run.text());
		assert!(!run.text().contains("connection: close"), "the upstream's close is hop-by-hop");
		assert_eq!((run.ending, pooled), (Ending::Open, 0));
		return Ok(());
	}

	#[tokio::test]
	async fn a_bodyless_status_is_relayed_without_a_length_and_pooled() -> Result<(), Fail> {
		let (run, pooled): (Run, usize) = served("/nocontent").await?;
		let text: String = run.text();
		assert_eq!(status_lines(&text), ["HTTP/1.1 204 No Content"], "{text}");
		assert!(!text.contains("content-length"), "{text}");
		assert_eq!((run.ending, pooled), (Ending::Open, 1));
		return Ok(());
	}

	#[tokio::test]
	async fn a_client_close_closes_after_the_response_and_still_pools_the_upstream() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let run: Run = drive(state, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").await?;
		assert!(run.text().contains("\r\nconnection: close\r\n") && run.text().ends_with("hello"), "{}", run.text());
		assert_eq!(run.ending, Ending::Closed);
		assert_eq!(state.conn_pool.pooled_raw_h1_conns(&backend.addr), 1);
		return Ok(());
	}

	// Feed `pieces` in order; the client bytes and how it ended.
	fn run(decode: Decode, encode: Encode, cap: u64, pieces: &[&[u8]], eof: bool) -> (Vec<u8>, Result<bool, Abort>) {
		let mut body: Body = Body::new(decode, encode, cap);
		let mut out: Vec<u8> = Vec::new();
		for piece in pieces {
			match body.feed(piece, &mut out) {
				Ok((_, true)) => return (out, Ok(true)),
				Ok((_, false)) => {}
				Err(abort) => return (out, Err(abort)),
			}
		}
		if eof {
			return match body.end_of_stream(&mut out) {
				Ok(()) => (out, Ok(true)),
				Err(abort) => (out, Err(abort)),
			};
		}
		return (out, Ok(false));
	}

	#[test]
	fn chunked_upstream_is_rechunked_without_extensions_or_trailers() {
		let (out, ended) = run(
			Decode::Chunked,
			Encode::Chunked,
			CAP,
			&[b"3;ext=1\r\nabc\r\n", b"a\r\n0123456789\r\n0\r\nx-t: 1\r\n\r\n"],
			false,
		);
		assert_eq!(ended, Ok(true));
		assert_eq!(out, b"3\r\nabc\r\nA\r\n0123456789\r\n0\r\n\r\n");
	}

	#[test]
	fn chunked_upstream_with_a_length_is_sent_raw_and_checked() {
		let (out, ended) = run(Decode::Chunked, Encode::Length(3), CAP, &[b"3\r\nabc\r\n0\r\n\r\n"], false);
		assert_eq!((out, ended), (b"abc".to_vec(), Ok(true)));
		let (_, short) = run(Decode::Chunked, Encode::Length(4), CAP, &[b"3\r\nabc\r\n0\r\n\r\n"], false);
		assert_eq!(short, Err(Abort::Short), "fewer bytes than the length promised aborts");
		let (_, over) = run(Decode::Chunked, Encode::Length(2), CAP, &[b"3\r\nabc\r\n0\r\n\r\n"], false);
		assert_eq!(over, Err(Abort::Overrun), "more bytes than the length promised aborts");
	}

	#[test]
	fn close_delimited_upstream_ends_at_eof() {
		let (out, ended) = run(Decode::UntilClose, Encode::Chunked, CAP, &[b"ab", b"c"], true);
		assert_eq!((out, ended), (b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n".to_vec(), Ok(true)));
		let (raw, raw_ended) = run(Decode::UntilClose, Encode::UntilClose, CAP, &[b"ab"], true);
		assert_eq!((raw, raw_ended), (b"ab".to_vec(), Ok(true)));
	}

	#[test]
	fn a_sized_body_cut_short_aborts() {
		let (_, ended) = run(Decode::Length(5), Encode::Length(5), CAP, &[b"abc"], true);
		assert_eq!(ended, Err(Abort::Short));
		let (out, done) = run(Decode::Length(5), Encode::Length(5), CAP, &[b"abc", b"de"], false);
		assert_eq!((out, done), (b"abcde".to_vec(), Ok(true)));
	}

	#[test]
	fn the_response_cap_aborts_like_limited() {
		let (_, ended) = run(Decode::Length(5), Encode::Length(5), 4, &[b"abcde"], false);
		assert_eq!(ended, Err(Abort::TooLarge));
		let (_, exact) = run(Decode::Length(4), Encode::Length(4), 4, &[b"abcd"], false);
		assert_eq!(exact, Ok(true), "a body exactly at the cap passes");
	}

	#[test]
	fn malformed_chunks_abort() {
		let (_, ended) = run(Decode::Chunked, Encode::Chunked, CAP, &[b"zz\r\n"], false);
		assert_eq!(ended, Err(Abort::Framing));
	}

	#[test]
	fn an_empty_body_is_done_at_once() {
		let (out, ended) = run(Decode::Empty, Encode::Empty, CAP, &[b""], false);
		assert_eq!((out, ended), (Vec::new(), Ok(true)));
	}
}
