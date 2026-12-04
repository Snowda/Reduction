// Differential tests for the raw HTTP/1.1 data plane. The same client bytes go through `serve` with
// `h1_data_plane = "raw"` and `"hyper"` against one scripted TLS HTTP/1.1 backend. hyper is the oracle: the
// client bytes, the close behaviour and the upstream request must match, and only the raw run uses the raw pool.

mod support;
#[path = "support/wire.rs"]
mod wire;

use std::future;
use std::io;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::time::{Duration, Instant};

use ahash::AHashMap;
use arrayvec::ArrayString;
use reduction::transport::listener::Listener;
use reduction::acl::AccessControl;
use reduction::balancer::BackendPool;
use reduction::circuit::CircuitState;
use reduction::config::{
	ConfigDuration, NonZeroDuration,
	BackendConfig, BackendProtocol, CircuitBreakerConfig, ClientAuthPolicy, H1DataPlane, MAX_BACKEND_ID_LEN,
	ProxyConfig, RetryConfig,
	RouteConfig, Stickiness, RuntimeFlavor, TimeoutConfig, TransportKind,
};
use reduction::proxy::cores::{CoreListen, serve_per_core};
use reduction::proxy::handler::{ProxyState, ReloadableState, TestProxyStateParams};
use reduction::proxy::pool::Shard;
use reduction::proxy::router::Router;
use reduction::proxy::server::serve;
use reduction::transport::placement::{Loads, Placement};
use reduction::transport::tcp::{DEFAULT_CHANNEL_CAPACITY, TcpListener as TlsListener};
use reduction::tunnel::revocation::RevocationSet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::support::Context;
use crate::wire::{
	Ending, Exchanged, HTTP1, MAX_FIELDS, Message, READ_CHUNK, client_config, exchange, field, find, normalize_fields,
	server_config, split_responses,
};

const BACKEND_HOST: &str = "fastlane.internal";
const BACKEND_ID: &str = "svc";
// A response is complete once the proxy sends nothing for this long (or closes).
const IDLE_READ: Duration = Duration::from_millis(300);
const CASE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BODY: u32 = 1024;
const BIG_BODY: usize = 2000;
const RETRY_DELAY_MS: u64 = 10;
const ONE_SEC: NonZeroU64 = NonZeroU64::MIN;
const TWO_WORKERS: NonZeroU32 = NonZeroU32::MIN.saturating_add(1);
const REQUEST_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::MIN.saturating_add(1);
// Long enough to see the proxy act on a stalled backend.
const STALL_READ: Duration = Duration::from_secs(4);
// Scheduling slack allowed past a timeout before the proxy acts on it.
const TIMER_SLACK: Duration = Duration::from_millis(900);
const LOAD_POLL: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterReply {
	KeepOpen,
	Close,
}

// The backend's reply to a path: raw response bytes, and whether it closes the connection after them.
fn script(path: &str) -> (Vec<u8>, AfterReply) {
	let fixed = |bytes: &[u8]| -> (Vec<u8>, AfterReply) { (bytes.to_vec(), AfterReply::KeepOpen) };
	return match path {
		"/chunked" => fixed(
			b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nx-a: 1\r\n\r\n3;ext=1\r\nhel\r\n2\r\nlo\r\n0\r\nx-trailer: t\r\n\r\n",
		),
		"/nocontent" => fixed(b"HTTP/1.1 204 No Content\r\nx-a: 1\r\n\r\n"),
		"/nocontent-len" => fixed(b"HTTP/1.1 204 No Content\r\ncontent-length: 7\r\nx-a: 1\r\n\r\n"),
		"/early" => fixed(b"HTTP/1.1 103 Early Hints\r\nlink: </a>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"),
		"/close" => (b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok".to_vec(), AfterReply::Close),
		"/http10" => (b"HTTP/1.0 200 OK\r\nx-a: 1\r\n\r\nuntil-close".to_vec(), AfterReply::Close),
		"/bad" => (b"HTTP/1.1 200 OK\r\ncontent-length: abc\r\n\r\n".to_vec(), AfterReply::Close),
		"/unavailable" => fixed(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\n\r\nbusy"),
		"/te-cl" => fixed(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
		// Both stall on an open connection: no head at all, or a head and part of the body.
		"/stall-head" => fixed(b""),
		"/stall-body" => fixed(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc"),
		"/big" => {
			let mut bytes: Vec<u8> = format!("HTTP/1.1 200 OK\r\ncontent-length: {BIG_BODY}\r\n\r\n").into_bytes();
			bytes.resize(bytes.len() + BIG_BODY, b'x');
			(bytes, AfterReply::KeepOpen)
		}
		_ => fixed(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nx-a: 1\r\n\r\nhello"),
	};
}

struct Parsed {
	len: usize,
	path: String,
	is_head: bool,
}

// One whole request (head plus Content-Length body) at the front of `buf`, or None while it is incomplete.
fn parse_request(buf: &[u8]) -> Option<Parsed> {
	let mut fields: [httparse::Header<'_>; MAX_FIELDS] = [httparse::EMPTY_HEADER; MAX_FIELDS];
	let mut req: httparse::Request<'_, '_> = httparse::Request::new(&mut fields);
	let httparse::Status::Complete(head_len) = req.parse(buf).ok()? else {
		return None;
	};
	let body_len: usize = req
		.headers
		.iter()
		.find(|field| field.name.eq_ignore_ascii_case("content-length"))
		.and_then(|field| str::from_utf8(field.value).ok()?.parse().ok())
		.unwrap_or(0);
	if buf.len() < head_len + body_len {
		return None;
	}
	return Some(Parsed {
		len: head_len + body_len,
		path: req.path?.to_owned(),
		is_head: req.method == Some("HEAD"),
	});
}

// Answer each request with its script and report the exact request bytes on `captured`.
async fn serve_scripted(mut tls: TlsStream<TcpStream>, captured: mpsc::UnboundedSender<Vec<u8>>) {
	let mut buf: Vec<u8> = Vec::new();
	loop {
		let parsed: Parsed = loop {
			if let Some(parsed) = parse_request(&buf) {
				break parsed;
			}
			let mut chunk: [u8; READ_CHUNK] = [0; READ_CHUNK];
			match tls.read(&mut chunk).await {
				Ok(0) | Err(_) => return,
				Ok(n) => buf.extend_from_slice(&chunk[..n]),
			}
		};
		let _ = captured.send(buf.drain(..parsed.len).collect());
		let (mut reply, after): (Vec<u8>, AfterReply) = script(&parsed.path);
		if parsed.is_head
			&& let Some(end) = find(&reply, b"\r\n\r\n")
		{
			reply.truncate(end + 4);
		}
		if tls.write_all(&reply).await.is_err() || tls.flush().await.is_err() {
			return;
		}
		if after == AfterReply::Close {
			let _ = tls.shutdown().await;
			return;
		}
	}
}

async fn spawn_backend() -> Result<(SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>), String> {
	let acceptor: TlsAcceptor = TlsAcceptor::from(server_config(HTTP1)?);
	let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.context("bind backend")?;
	let addr: SocketAddr = listener.local_addr().context("backend address")?;
	let (captured, requests) = mpsc::unbounded_channel();
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			let acceptor: TlsAcceptor = acceptor.clone();
			let captured: mpsc::UnboundedSender<Vec<u8>> = captured.clone();
			tokio::spawn(async move {
				if let Ok(tls) = acceptor.accept(tcp).await {
					serve_scripted(tls, captured).await;
				}
			});
		}
	});
	return Ok((addr, requests));
}

// Short enough for the stall cases to end in seconds; connect stays under request so an attempt is made.
const fn short_timeouts() -> TimeoutConfig {
	return TimeoutConfig {
		connect: NonZeroDuration::from_secs(ONE_SEC),
		handshake: NonZeroDuration::from_secs(ONE_SEC),
		request: NonZeroDuration::from_secs(REQUEST_TIMEOUT_SECS),
		response_idle: NonZeroDuration::from_secs(ONE_SEC),
	};
}

fn build_state(backend: SocketAddr, plane: H1DataPlane) -> Result<&'static ProxyState, String> {
	return build_state_with(
		backend,
		ProxyConfig {
			h1_data_plane: plane,
			max_response_body_bytes: MAX_RESPONSE_BODY,
			..ProxyConfig::default()
		},
	);
}

fn build_state_with(backend: SocketAddr, proxy_config: ProxyConfig) -> Result<&'static ProxyState, String> {
	let config: BackendConfig = BackendConfig::new(BACKEND_ID, backend, 1.0, TransportKind::Tcp)
		.context("backend")?
		.with_protocol(BackendProtocol::Http1)
		.with_host(BACKEND_HOST)
		.context("host")?;
	let id: ArrayString<MAX_BACKEND_ID_LEN> = ArrayString::from(BACKEND_ID).context("backend id")?;
	let mut backend_pools: AHashMap<ArrayString<MAX_BACKEND_ID_LEN>, BackendPool> = AHashMap::default();
	backend_pools.insert(id, BackendPool::new(vec![config]).context("backend pool")?);
	let reloadable: ReloadableState = ReloadableState {
		router: Router::new(&[RouteConfig {
			path_prefix: ArrayString::from("/").context("route prefix")?,
			backend_id: Some(id),
			timeout: None,
			is_wakeable: false,
			stickiness: Stickiness::Identity,
			allows_spill_on_exhaustion: false,
			split: Vec::new(),
		}]),
		backend_pools,
		acl: AccessControl::new(vec![], vec![]),
	};
	return ProxyState::for_test(TestProxyStateParams {
		client_auth: ClientAuthPolicy::Disabled,
		proxy_config,
		// Failures from the error cases must not open the breaker for the cases after them.
		circuit_breaker_config: CircuitBreakerConfig {
			failure_threshold: NonZeroU32::MAX,
			..CircuitBreakerConfig::default()
		},
		// Every retry of a case lands inside its read window.
		retry_config: RetryConfig {
			base_delay: ConfigDuration::from_millis(RETRY_DELAY_MS),
			max_delay: ConfigDuration::from_millis(RETRY_DELAY_MS),
			jitter: ConfigDuration::ZERO,
			..RetryConfig::default()
		},
		..TestProxyStateParams::new(reloadable, RevocationSet::default(), client_config(HTTP1), short_timeouts())
	})
	.context("ProxyState::for_test");
}

// An upstream request in the same normal form: hyper writes lowercase names in map order, the raw plane
// keeps the client's names and order, and both send the same message.
#[derive(Debug, PartialEq, Eq)]
struct Upstream {
	line: String,
	fields: Vec<(String, String)>,
	body: Vec<u8>,
}

fn normalize_request(raw: &[u8]) -> Result<Upstream, String> {
	let mut fields: [httparse::Header<'_>; MAX_FIELDS] = [httparse::EMPTY_HEADER; MAX_FIELDS];
	let mut req: httparse::Request<'_, '_> = httparse::Request::new(&mut fields);
	let httparse::Status::Complete(head_len) = req.parse(raw).context("upstream head")? else {
		return Err("partial upstream head".to_owned());
	};
	let pairs: Vec<(String, String)> = normalize_fields(req.headers)?;
	return Ok(Upstream {
		line: format!(
			"{} {} HTTP/1.{}",
			req.method.unwrap_or(""),
			req.path.unwrap_or(""),
			req.version.unwrap_or(0)
		),
		fields: pairs,
		body: raw[head_len..].to_vec(),
	});
}

#[derive(Debug, PartialEq, Eq)]
struct Observed {
	responses: Vec<Message>,
	unparsed: String,
	ending: Ending,
	upstream: Vec<Upstream>,
	breaker: CircuitState,
}

// What a case is checked against. hyper is the oracle except where its debug build asserts on the backend's
// reply; there the raw plane is held to RFC 9110 alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Oracle {
	Hyper,
	Rfc,
}

struct Case {
	name: &'static str,
	request: &'static [u8],
	is_head: bool,
	oracle: Oracle,
	window: Duration,
}

const fn case(name: &'static str, request: &'static [u8]) -> Case {
	return Case {
		name,
		request,
		is_head: false,
		oracle: Oracle::Hyper,
		window: IDLE_READ,
	};
}

const CASES: [Case; 19] = [
	case(
		"plain",
		b"GET /plain?q=1 HTTP/1.1\r\nHost: front\r\nUser-Agent: t\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\n\
		X-Forwarded-For: 6.6.6.6\r\nX-Reduction-Client-Id: forged\r\nAccept-Encoding: gzip\r\n\r\n",
	),
	case("post", b"POST /echo HTTP/1.1\r\nHost: front\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nabc"),
	case("chunked", b"GET /chunked HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("no-content", b"GET /nocontent HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("early-hints", b"GET /early HTTP/1.1\r\nHost: front\r\n\r\n"),
	case(
		"upstream-close-then-pipelined",
		b"GET /close HTTP/1.1\r\nHost: front\r\n\r\nGET /plain HTTP/1.1\r\nHost: front\r\n\r\n",
	),
	case("http10-upstream", b"GET /http10 HTTP/1.1\r\nHost: front\r\n\r\n"),
	Case {
		is_head: true,
		..case("head", b"HEAD /plain HTTP/1.1\r\nHost: front\r\n\r\n")
	},
	case("client-close", b"GET /plain HTTP/1.1\r\nHost: front\r\nConnection: close\r\n\r\n"),
	case("bad-length", b"GET /bad HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("retry-503", b"GET /unavailable HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("te-and-length", b"GET /te-cl HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("absolute-form-handoff", b"GET http://front/plain HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("http10-client-handoff", b"GET /plain HTTP/1.0\r\nHost: front\r\n\r\n"),
	case("after-handoffs", b"GET /plain HTTP/1.1\r\nHost: front\r\n\r\n"),
	Case {
		oracle: Oracle::Rfc,
		..case("no-content-with-length", b"GET /nocontent-len HTTP/1.1\r\nHost: front\r\n\r\n")
	},
	Case {
		oracle: Oracle::Rfc,
		..case("too-large", b"GET /big HTTP/1.1\r\nHost: front\r\n\r\n")
	},
	Case {
		window: STALL_READ,
		..case("stalled-head", b"GET /stall-head HTTP/1.1\r\nHost: front\r\n\r\n")
	},
	Case {
		window: STALL_READ,
		..case("stalled-body", b"GET /stall-body HTTP/1.1\r\nHost: front\r\n\r\n")
	},
];

// Pool occupancy after the first case: which data plane carried it.
#[derive(Debug, PartialEq, Eq)]
struct Pools {
	raw: usize,
	hyper: usize,
}

// One plane's run: what each case observed, how long until the client's last byte and until its first, and
// the first case's pools.
struct Run {
	observed: Vec<Observed>,
	elapsed: Vec<Duration>,
	first_byte: Vec<Option<Duration>>,
	pools: Pools,
}

async fn observe(plane: H1DataPlane) -> Result<Run, String> {
	let (backend, mut requests) = spawn_backend().await?;
	let state: &'static ProxyState = build_state(backend, plane)?;
	let listener: TlsListener = TlsListener::bind("127.0.0.1:0".parse().context("proxy addr")?, server_config(HTTP1)?, None)
		.await
		.context("bind proxy")?;
	let proxy: SocketAddr = Listener::local_addr(&listener).context("proxy address")?;
	let server: JoinHandle<io::Result<()>> = tokio::spawn(serve(listener, state, None, future::pending()));
	let mut observed: Vec<Observed> = Vec::with_capacity(CASES.len());
	let mut elapsed: Vec<Duration> = Vec::with_capacity(CASES.len());
	let mut first_byte: Vec<Option<Duration>> = Vec::with_capacity(CASES.len());
	let mut pools: Option<Pools> = None;
	for case in &CASES {
		let name: &str = case.name;
		let start: Instant = Instant::now();
		let Exchanged {
			bytes: client,
			ending,
			first_byte: first,
		} = timeout(CASE_TIMEOUT, exchange(proxy, case.request, case.window))
			.await
			.context(name)?
			.map_err(|err| format!("{name}: {err}"))?;
		elapsed.push(start.elapsed().saturating_sub(if ending == Ending::Open { case.window } else { Duration::ZERO }));
		first_byte.push(first);
		let mut upstream: Vec<Upstream> = Vec::new();
		while let Ok(raw) = requests.try_recv() {
			upstream.push(normalize_request(&raw).map_err(|err| format!("{name}: {err}"))?);
		}
		let (responses, unparsed) = split_responses(&client, case.is_head).map_err(|err| format!("{name}: {err}"))?;
		observed.push(Observed {
			responses,
			unparsed,
			ending,
			upstream,
			breaker: state.circuit_breakers.state(BACKEND_ID),
		});
		pools.get_or_insert(Pools {
			raw: state.conn_pool.pooled_raw_h1_conns(&backend),
			hyper: state.conn_pool.pooled_h1_conns(&backend),
		});
	}
	server.abort();
	return Ok(Run {
		observed,
		elapsed,
		first_byte,
		pools: pools.context("first case ran")?,
	});
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "differential run against a live TLS backend")]
async fn raw_plane_is_observably_identical_to_hyper() -> Result<(), String> {
	let hyper_run: Run = observe(H1DataPlane::Hyper).await.map_err(|err| format!("hyper: {err}"))?;
	let raw_run: Run = observe(H1DataPlane::Raw).await.map_err(|err| format!("raw: {err}"))?;
	let (oracle, hyper_pools): (&[Observed], &Pools) = (&hyper_run.observed, &hyper_run.pools);
	let (raw, raw_pools): (&[Observed], &Pools) = (&raw_run.observed, &raw_run.pools);
	CASES
		.iter()
		.zip(raw.iter().zip(oracle.iter()))
		.filter(|(case, _)| case.oracle == Oracle::Hyper)
		.for_each(|(case, (raw, oracle))| assert_eq!(raw, oracle, "case {}: raw plane diverged from hyper", case.name));

	// The feature did run: the first request rode the raw pool only with the raw plane on.
	assert_eq!(*hyper_pools, Pools { raw: 0, hyper: 1 }, "hyper plane uses the hyper store");
	assert_eq!(*raw_pools, Pools { raw: 1, hyper: 0 }, "raw plane uses the raw store");

	let by_name: AHashMap<&str, &Observed> = CASES.iter().map(|case| case.name).zip(raw.iter()).collect();
	let get = |name: &str| -> Result<&Observed, String> { return by_name.get(name).copied().context(name) };

	// Invariants on the values themselves, so two broken paths cannot agree by accident.
	let plain: &Observed = get("plain")?;
	assert_eq!(plain.responses.len(), 1, "{plain:?}");
	assert_eq!(plain.responses[0].status_line, "HTTP/1.1 200 OK");
	assert_eq!(plain.responses[0].body, "hello");
	assert_eq!(field(&plain.responses[0].fields, "content-length"), ["5"]);
	assert_eq!(field(&plain.responses[0].fields, "date"), ["*"], "a missing Date is added");
	let sent: &Upstream = &plain.upstream[0];
	assert_eq!(sent.line, "GET /plain?q=1 HTTP/1.1");
	assert_eq!(field(&sent.fields, "host"), [BACKEND_HOST], "Host is the backend's");
	assert_eq!(field(&sent.fields, "x-forwarded-for"), ["127.0.0.1"], "the proven peer replaces the client's chain");
	assert!(field(&sent.fields, "x-hop").is_empty() && field(&sent.fields, "connection").is_empty(), "hop-by-hop dropped");
	assert!(field(&sent.fields, "x-reduction-client-id").is_empty(), "a forged identity never reaches the backend");

	assert_eq!(get("post")?.upstream[0].body, b"abc", "the request body is forwarded whole");
	let chunked: &Message = &get("chunked")?.responses[0];
	assert_eq!(chunked.body, "3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n", "re-chunked without extensions or trailers");
	assert!(field(&get("no-content")?.responses[0].fields, "content-length").is_empty(), "204 has no length");
	assert_eq!(get("early-hints")?.responses.len(), 1, "a 1xx is not relayed");
	assert_eq!(get("upstream-close-then-pipelined")?.responses.len(), 2, "both pipelined requests answered");
	assert_eq!(get("http10-upstream")?.ending, Ending::Closed, "a close-delimited body ends with the connection");
	assert!(get("head")?.responses[0].body.is_empty(), "HEAD has no body");
	assert_eq!(get("client-close")?.ending, Ending::Closed, "Connection: close closes after the response");
	assert!(get("bad-length")?.responses[0].status_line.starts_with("HTTP/1.1 502 "), "a bad length is a 502");
	assert!(get("retry-503")?.upstream.len() > 1, "a 503 is retried");
	let te_cl: &Message = &get("te-and-length")?.responses[0];
	assert_eq!((te_cl.body.as_str(), field(&te_cl.fields, "content-length")), ("hello", vec!["5".to_owned()]));
	assert!(field(&te_cl.fields, "transfer-encoding").is_empty(), "one framing reaches the client");

	let no_content: &Observed = get("no-content-with-length")?;
	assert_eq!(no_content.responses[0].status_line, "HTTP/1.1 204 No Content");
	assert!(field(&no_content.responses[0].fields, "content-length").is_empty(), "RFC 9110 8.6: no length on 204");
	assert_eq!(no_content.ending, Ending::Open, "the connection stays usable");
	let too_large: &Observed = get("too-large")?;
	assert_eq!(too_large.ending, Ending::Closed, "a body over the cap aborts the connection");
	assert!(too_large.responses.iter().all(|m| m.body.len() < BIG_BODY), "the over-cap body never arrives whole");

	// The connection's deadlines fire at the configured times, not early and not a period late.
	let index = |name: &str| -> Result<usize, String> {
		return CASES.iter().position(|case| case.name == name).context(name);
	};
	let took = |name: &str| -> Result<Duration, String> { return Ok(raw_run.elapsed[index(name)?]) };
	let request_timeout: Duration = Duration::from_secs(REQUEST_TIMEOUT_SECS.get());
	let idle_timeout: Duration = Duration::from_secs(ONE_SEC.get());
	let stalled_head: &Observed = get("stalled-head")?;
	assert!(stalled_head.responses[0].status_line.starts_with("HTTP/1.1 502 "), "{stalled_head:?}");
	let head_wait: Duration = raw_run.first_byte[index("stalled-head")?].context("the 502 arrived")?;
	assert!(head_wait >= request_timeout && head_wait < request_timeout + TIMER_SLACK, "{head_wait:?}");
	// The wait for the next head has the same deadline, so the idle connection closes one request timeout later.
	assert_eq!(stalled_head.ending, Ending::Closed, "the idle keep-alive connection is closed, as hyper closes it");
	let idle_close: Duration = took("stalled-head")?.saturating_sub(head_wait);
	assert!(idle_close >= request_timeout && idle_close < request_timeout + TIMER_SLACK, "{idle_close:?}");
	let stalled_body: &Observed = get("stalled-body")?;
	assert_eq!((stalled_body.responses[0].body.as_str(), stalled_body.ending), ("abc", Ending::Closed));
	let body_wait: Duration = took("stalled-body")?;
	assert!(body_wait >= idle_timeout && body_wait < idle_timeout + TIMER_SLACK, "{body_wait:?}");
	return Ok(());
}

const PLAIN: &[u8] = b"GET /plain HTTP/1.1\r\nHost: front\r\n\r\n";

fn per_core_state(backend: SocketAddr) -> Result<&'static ProxyState, String> {
	return build_state_with(
		backend,
		ProxyConfig {
			runtime: RuntimeFlavor::PerCore,
			runtime_workers: Some(TWO_WORKERS),
			..ProxyConfig::default()
		},
	);
}

// Two connections in turn; what each got back, then the idle raw connections in each worker's shard.
async fn two_connections(proxy: SocketAddr, state: &ProxyState, backend: SocketAddr) -> Result<(Vec<Vec<Message>>, [usize; 2]), String> {
	let mut replies: Vec<Vec<Message>> = Vec::new();
	for _ in 0..TWO_WORKERS.get() {
		replies.push(one_exchange(proxy).await?);
	}
	let pooled = |shard: u32| -> usize { return state.conn_pool.pooled_raw_h1_conns_in(Shard(shard), &backend) };
	return Ok((replies, [pooled(0), pooled(1)]));
}

fn core_listen(placement: Placement) -> Result<CoreListen, String> {
	return Ok(CoreListen {
		addr: "127.0.0.1:0".parse().context("proxy addr")?,
		tls_config: server_config(HTTP1)?,
		challenge_config: None,
		channel_capacity: DEFAULT_CHANNEL_CAPACITY,
		placement,
	});
}

// Wait until each worker counts exactly `want` live connections.
async fn loads_reach(loads: &Loads, want: [u32; 2]) -> Result<(), String> {
	let settled = async {
		while [loads.count(0), loads.count(1)] != want {
			sleep(LOAD_POLL).await;
		}
	};
	return timeout(CASE_TIMEOUT, settled)
		.await
		.map_err(|_| format!("loads stayed at {:?}, want {want:?}", [loads.count(0), loads.count(1)]));
}

// The replies to one request on a fresh connection.
async fn one_exchange(proxy: SocketAddr) -> Result<Vec<Message>, String> {
	let exchanged: Exchanged = timeout(CASE_TIMEOUT, exchange(proxy, PLAIN, IDLE_READ)).await.context("exchange")??;
	return Ok(split_responses(&exchanged.bytes, false)?.0);
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "differential run against a live TLS backend")]
async fn pack_fills_one_worker_before_the_next_and_frees_each_seat_when_its_connection_ends() -> Result<(), String> {
	let (backend, _requests) = spawn_backend().await?;
	let state: &'static ProxyState = per_core_state(backend)?;
	let shutdown: CancellationToken = CancellationToken::new();
	let pack: CoreListen = core_listen(Placement::Pack(NonZeroU32::MIN))?;
	let (proxy, loads, drained) = serve_per_core(pack, state, TWO_WORKERS, &shutdown).await.context("start workers")?;
	let workers: JoinHandle<io::Result<()>> = tokio::spawn(drained);
	let pooled = |shard: u32| -> usize { return state.conn_pool.pooled_raw_h1_conns_in(Shard(shard), &backend) };

	// Two connections one after the other: each finds worker 0 empty, so the second reuses the first's upstream.
	// Spread puts them on workers 0 and 1, which gives [1, 1].
	let first: Vec<Message> = one_exchange(proxy).await?;
	loads_reach(loads, [0, 0]).await?;
	let second: Vec<Message> = one_exchange(proxy).await?;
	loads_reach(loads, [0, 0]).await?;
	assert_eq!([pooled(0), pooled(1)], [1, 0], "both connections ran on worker 0");
	assert_eq!(first, second);
	assert_eq!(first[0].body, "hello");

	// A silent connection fills worker 0 from the moment it is placed, so the next request spills to worker 1.
	let silent: TcpStream = TcpStream::connect(proxy).await.context("silent connect")?;
	loads_reach(loads, [1, 0]).await?;
	let spilled: Vec<Message> = one_exchange(proxy).await?;
	loads_reach(loads, [1, 0]).await?;
	assert_eq!([pooled(0), pooled(1)], [1, 1], "worker 1 dialed its own upstream");
	assert_eq!(spilled, first);

	// Its handshake fails when it closes, and that frees the seat too.
	drop(silent);
	loads_reach(loads, [0, 0]).await?;

	shutdown.cancel();
	timeout(CASE_TIMEOUT, workers).await.context("workers drain")?.context("worker join")?.context("worker result")?;
	return Ok(());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "differential run against a live TLS backend")]
async fn per_core_workers_serve_and_pool_their_own_connections() -> Result<(), String> {
	let (backend, _requests) = spawn_backend().await?;

	// OFF: the shared runtime serves both connections as worker 0, so the second reuses the first's upstream.
	let shared: &'static ProxyState = per_core_state(backend)?;
	let listener: TlsListener = TlsListener::bind("127.0.0.1:0".parse().context("proxy addr")?, server_config(HTTP1)?, None)
		.await
		.context("bind proxy")?;
	let proxy: SocketAddr = Listener::local_addr(&listener).context("proxy address")?;
	let server: JoinHandle<io::Result<()>> = tokio::spawn(serve(listener, shared, None, future::pending()));
	let (shared_replies, shared_pools) = two_connections(proxy, shared, backend).await?;
	server.abort();
	assert_eq!(shared_pools, [1, 0], "one runtime, one shard, one reused upstream connection");

	// ON: the spreader hands the connections to workers 0 and 1, and each pools the connection it dialed.
	let state: &'static ProxyState = per_core_state(backend)?;
	let shutdown: CancellationToken = CancellationToken::new();
	let (proxy, _loads, drained) = serve_per_core(core_listen(Placement::Spread)?, state, TWO_WORKERS, &shutdown)
		.await
		.context("start workers")?;
	let workers: JoinHandle<io::Result<()>> = tokio::spawn(drained);
	let (replies, pools) = two_connections(proxy, state, backend).await?;
	assert_eq!(pools, [1, 1], "each worker keeps the upstream connection it dialed");
	assert_eq!(replies, shared_replies, "per-core workers answer as the shared runtime does");
	assert_eq!(replies[0][0].body, "hello");

	shutdown.cancel();
	timeout(CASE_TIMEOUT, workers).await.context("workers drain")?.context("worker join")?.context("worker result")?;
	return Ok(());
}
