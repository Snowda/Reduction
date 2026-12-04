// Differential tests for the raw plane's HTTP/2 upstream. The same client bytes go through `serve` with
// `h1_data_plane = "raw"` and `"hyper"` against one scripted TLS HTTP/2 backend. hyper is the oracle: the client
// bytes, the close behaviour and the request the backend sees must match.

mod support;
#[path = "support/wire.rs"]
mod wire;

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future;
use std::io;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use ahash::AHashMap;
use arrayvec::ArrayString;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use reduction::acl::AccessControl;
use reduction::balancer::BackendPool;
use reduction::circuit::CircuitState;
use reduction::config::{
	ConfigDuration, NonZeroDuration,
	BackendConfig, BackendProtocol, CircuitBreakerConfig, ClientAuthPolicy, H1DataPlane, MAX_BACKEND_ID_LEN,
	ProxyConfig, RetryConfig,
	RouteConfig, Stickiness, TimeoutConfig, TransportKind,
};
use reduction::proxy::handler::{ProxyState, ReloadableState, TestProxyStateParams};
use reduction::proxy::router::Router;
use reduction::proxy::server::serve;
use reduction::transport::listener::Listener;
use reduction::transport::tcp::TcpListener as TlsListener;
use reduction::tunnel::revocation::RevocationSet;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::support::Context;
use crate::wire::{Ending, Exchanged, HTTP1, Message, client_config, exchange, field, server_config, split_responses};

const H2: &[u8] = b"h2";
const BACKEND_HOST: &str = "fastlane-h2.internal";
const BACKEND_ID: &str = "svc";
// A response is complete once the proxy sends nothing for this long (or closes).
const IDLE_READ: Duration = Duration::from_millis(300);
const CASE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BODY: u32 = 1024;
const BIG_BODY: usize = 2000;
const STALL_BODY_LENGTH: u64 = 10;
const ODD_STATUS: u16 = 599;
const RETRY_DELAY_MS: u64 = 10;
const ONE_SEC: NonZeroU64 = NonZeroU64::MIN;
const REQUEST_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::MIN.saturating_add(1);
// Long enough to see the proxy act on a stalled backend.
const STALL_READ: Duration = Duration::from_secs(4);
// Far past every timeout here: a stalled head never comes.
const STALL_FOREVER: Duration = Duration::from_secs(60);
// Scheduling slack allowed past a timeout before the proxy acts on it.
const TIMER_SLACK: Duration = Duration::from_millis(900);
const FIXED_DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

// A response body that hands out `frames`, then ends or (when `stalls`) never answers again.
struct Scripted {
	frames: VecDeque<Frame<Bytes>>,
	length: Option<u64>,
	stalls: bool,
}

impl Scripted {
	fn data(chunks: &[&'static [u8]], length: Option<u64>) -> Self {
		return Self {
			frames: chunks.iter().map(|chunk| Frame::data(Bytes::from_static(chunk))).collect(),
			length,
			stalls: false,
		};
	}
}

impl HttpBody for Scripted {
	type Data = Bytes;
	type Error = Infallible;

	fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
		return match self.frames.pop_front() {
			Some(frame) => Poll::Ready(Some(Ok(frame))),
			None if self.stalls => Poll::Pending,
			None => Poll::Ready(None),
		};
	}

	fn is_end_stream(&self) -> bool {
		return self.frames.is_empty() && !self.stalls;
	}

	fn size_hint(&self) -> SizeHint {
		return self.length.map_or_else(SizeHint::default, SizeHint::with_exact);
	}
}

// The request as the backend saw it: names in arrival order, then the comparable form.
#[derive(Debug)]
struct Captured {
	order: Vec<String>,
	upstream: Upstream,
}

#[derive(Debug, PartialEq, Eq)]
struct Upstream {
	line: String,
	fields: Vec<(String, String)>,
	body: Vec<u8>,
}

fn sorted_fields(headers: &HeaderMap) -> Vec<(String, String)> {
	let mut pairs: Vec<(String, String)> = headers
		.iter()
		.map(|(name, value)| (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
		.collect();
	pairs.sort_by(|a, b| a.0.cmp(&b.0));
	return pairs;
}

fn respond(status: u16, body: Scripted) -> Result<Response<Scripted>, String> {
	let mut response: Response<Scripted> = Response::new(body);
	*response.status_mut() = StatusCode::from_u16(status).context("status")?;
	response.headers_mut().insert("x-a", HeaderValue::from_static("1"));
	return Ok(response);
}

// The backend's reply to a path; `body` is the request body for the echo.
async fn script(path: &str, body: Bytes) -> Result<Response<Scripted>, String> {
	return match path {
		"/echo" => {
			let length: u64 = u64::try_from(body.len()).context("echo length")?;
			let mut reply: Scripted = Scripted::data(&[], Some(length));
			reply.frames.push_back(Frame::data(body));
			respond(200, reply)
		}
		"/stream" => respond(200, Scripted::data(&[b"hel", b"lo"], None)),
		"/trailers" => {
			let mut reply: Scripted = Scripted::data(&[b"abc"], None);
			let mut trailers: HeaderMap = HeaderMap::new();
			trailers.insert("x-t", HeaderValue::from_static("1"));
			reply.frames.push_back(Frame::trailers(trailers));
			respond(200, reply)
		}
		"/nocontent" => respond(204, Scripted::data(&[], Some(0))),
		"/empty" => respond(200, Scripted::data(&[], Some(0))),
		"/dated" => {
			let mut reply: Response<Scripted> = respond(200, Scripted::data(&[b"d"], Some(1)))?;
			reply.headers_mut().insert("date", HeaderValue::from_static(FIXED_DATE));
			Ok(reply)
		}
		"/odd" => respond(ODD_STATUS, Scripted::data(&[b"x"], Some(1))),
		"/multi" => {
			let mut reply: Response<Scripted> = respond(200, Scripted::data(&[b"m"], Some(1)))?;
			let name: HeaderName = HeaderName::from_static("x-m");
			reply.headers_mut().append(name.clone(), HeaderValue::from_static("a"));
			reply.headers_mut().append(name, HeaderValue::from_static("b"));
			Ok(reply)
		}
		"/unavailable" => respond(503, Scripted::data(&[b"busy"], Some(4))),
		"/big" => {
			let mut reply: Scripted = Scripted::data(&[], Some(u64::try_from(BIG_BODY).context("big length")?));
			reply.frames.push_back(Frame::data(Bytes::from(vec![b'x'; BIG_BODY])));
			respond(200, reply)
		}
		"/stall-head" => {
			sleep(STALL_FOREVER).await;
			respond(200, Scripted::data(&[], Some(0)))
		}
		"/stall-body" => {
			let mut reply: Scripted = Scripted::data(&[b"abc"], Some(STALL_BODY_LENGTH));
			reply.stalls = true;
			respond(200, reply)
		}
		_ => respond(200, Scripted::data(&[b"hello"], Some(5))),
	};
}

async fn answer(req: Request<Incoming>, captured: mpsc::UnboundedSender<Captured>) -> Result<Response<Scripted>, String> {
	let (head, incoming) = req.into_parts();
	let body: Bytes = incoming.collect().await.context("request body")?.to_bytes();
	let _ = captured.send(Captured {
		order: head.headers.keys().map(|name| name.as_str().to_owned()).collect(),
		upstream: Upstream {
			line: format!("{} {}", head.method, head.uri),
			fields: sorted_fields(&head.headers),
			body: body.to_vec(),
		},
	});
	return script(head.uri.path(), body).await;
}

async fn spawn_backend() -> Result<(SocketAddr, mpsc::UnboundedReceiver<Captured>), String> {
	let acceptor: TlsAcceptor = TlsAcceptor::from(server_config(H2)?);
	let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.context("bind backend")?;
	let addr: SocketAddr = listener.local_addr().context("backend address")?;
	let (captured, requests) = mpsc::unbounded_channel();
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			let acceptor: TlsAcceptor = acceptor.clone();
			let captured: mpsc::UnboundedSender<Captured> = captured.clone();
			tokio::spawn(async move {
				let Ok(tls) = acceptor.accept(tcp).await else {
					return;
				};
				let service = service_fn(move |req: Request<Incoming>| answer(req, captured.clone()));
				let _ = http2::Builder::new(TokioExecutor::new())
					.serve_connection(TokioIo::new(tls), service)
					.await;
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
	let config: BackendConfig = BackendConfig::new(BACKEND_ID, backend, 1.0, TransportKind::Tcp)
		.context("backend")?
		.with_protocol(BackendProtocol::H2)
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
		proxy_config: ProxyConfig {
			h1_data_plane: plane,
			max_response_body_bytes: MAX_RESPONSE_BODY,
			..ProxyConfig::default()
		},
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
		..TestProxyStateParams::new(reloadable, RevocationSet::default(), client_config(H2), short_timeouts())
	})
	.context("ProxyState::for_test");
}

#[derive(Debug, PartialEq, Eq)]
struct Observed {
	responses: Vec<Message>,
	unparsed: String,
	ending: Ending,
	upstream: Vec<Upstream>,
	breaker: CircuitState,
}

// What a case is checked against: hyper, or RFC 9110 alone where hyper's abort path writes differently.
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

const CASES: [Case; 18] = [
	case(
		"plain",
		b"GET /plain?q=1 HTTP/1.1\r\nHost: front\r\nUser-Agent: t\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\n\
		X-Forwarded-For: 6.6.6.6\r\nX-Reduction-Client-Id: forged\r\nAccept-Encoding: gzip\r\n\r\n",
	),
	case("post", b"POST /echo HTTP/1.1\r\nHost: front\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nabc"),
	case("post-without-length", b"POST /echo HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("stream", b"GET /stream HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("trailers", b"GET /trailers HTTP/1.1\r\nHost: front\r\nTE: trailers\r\n\r\n"),
	case("no-content", b"GET /nocontent HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("empty", b"GET /empty HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("dated", b"GET /dated HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("odd-status", b"GET /odd HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("multi-field", b"GET /multi HTTP/1.1\r\nHost: front\r\n\r\n"),
	case(
		"pipelined",
		b"GET /plain HTTP/1.1\r\nHost: front\r\n\r\nGET /stream HTTP/1.1\r\nHost: front\r\n\r\n",
	),
	Case {
		is_head: true,
		..case("head", b"HEAD /plain HTTP/1.1\r\nHost: front\r\n\r\n")
	},
	case("client-close", b"GET /plain HTTP/1.1\r\nHost: front\r\nConnection: close\r\n\r\n"),
	case("retry-503", b"GET /unavailable HTTP/1.1\r\nHost: front\r\n\r\n"),
	case("absolute-form-handoff", b"GET http://front/plain HTTP/1.1\r\nHost: front\r\n\r\n"),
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

// One plane's run: what each case observed, the backend's field order per case, and time to the last byte and
// to the first.
struct Run {
	observed: Vec<Observed>,
	orders: Vec<Vec<Vec<String>>>,
	elapsed: Vec<Duration>,
	first_byte: Vec<Option<Duration>>,
}

async fn observe(plane: H1DataPlane) -> Result<Run, String> {
	let (backend, mut requests) = spawn_backend().await?;
	let state: &'static ProxyState = build_state(backend, plane)?;
	let listener: TlsListener = TlsListener::bind("127.0.0.1:0".parse().context("proxy addr")?, server_config(HTTP1)?, None)
		.await
		.context("bind proxy")?;
	let proxy: SocketAddr = Listener::local_addr(&listener).context("proxy address")?;
	let server: JoinHandle<io::Result<()>> = tokio::spawn(serve(listener, state, None, future::pending()));
	let mut run: Run = Run {
		observed: Vec::with_capacity(CASES.len()),
		orders: Vec::with_capacity(CASES.len()),
		elapsed: Vec::with_capacity(CASES.len()),
		first_byte: Vec::with_capacity(CASES.len()),
	};
	for case in &CASES {
		let name: &str = case.name;
		let start: Instant = Instant::now();
		let Exchanged {
			bytes: client,
			ending,
			first_byte,
		} = timeout(CASE_TIMEOUT, exchange(proxy, case.request, case.window))
			.await
			.context(name)?
			.map_err(|err| format!("{name}: {err}"))?;
		run.elapsed.push(start.elapsed().saturating_sub(if ending == Ending::Open { case.window } else { Duration::ZERO }));
		run.first_byte.push(first_byte);
		let mut upstream: Vec<Upstream> = Vec::new();
		let mut orders: Vec<Vec<String>> = Vec::new();
		while let Ok(captured) = requests.try_recv() {
			orders.push(captured.order);
			upstream.push(captured.upstream);
		}
		let (responses, unparsed) = split_responses(&client, case.is_head).map_err(|err| format!("{name}: {err}"))?;
		run.observed.push(Observed {
			responses,
			unparsed,
			ending,
			upstream,
			breaker: state.circuit_breakers.state(BACKEND_ID),
		});
		run.orders.push(orders);
	}
	server.abort();
	return Ok(run);
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "differential run against a live TLS backend")]
async fn raw_h2_upstream_is_observably_identical_to_hyper() -> Result<(), String> {
	let hyper_run: Run = observe(H1DataPlane::Hyper).await.map_err(|err| format!("hyper: {err}"))?;
	let raw_run: Run = observe(H1DataPlane::Raw).await.map_err(|err| format!("raw: {err}"))?;
	CASES
		.iter()
		.zip(raw_run.observed.iter().zip(hyper_run.observed.iter()))
		.filter(|(case, _)| case.oracle == Oracle::Hyper)
		.for_each(|(case, (raw, oracle))| assert_eq!(raw, oracle, "case {}: raw plane diverged from hyper", case.name));

	// The feature did run: hyper keeps the client's Host where it stood, the raw plane appends the backend's last.
	let hyper_order: &[String] = &hyper_run.orders[0][0];
	let raw_order: &[String] = &raw_run.orders[0][0];
	assert_eq!(raw_order.last().map(String::as_str), Some("host"), "raw plane order: {raw_order:?}");
	assert_ne!(hyper_order.last().map(String::as_str), Some("host"), "hyper plane order: {hyper_order:?}");

	let by_name: AHashMap<&str, &Observed> = CASES.iter().map(|case| case.name).zip(raw_run.observed.iter()).collect();
	let get = |name: &str| -> Result<&Observed, String> { return by_name.get(name).copied().context(name) };

	// Invariants on the values themselves, so two broken paths cannot agree by accident.
	let plain: &Observed = get("plain")?;
	assert_eq!(plain.responses.len(), 1, "{plain:?}");
	let reply: &Message = &plain.responses[0];
	assert_eq!((reply.status_line.as_str(), reply.body.as_str()), ("HTTP/1.1 200 OK", "hello"));
	assert_eq!(field(&reply.fields, "content-length"), ["5"], "the backend's length reaches the client");
	assert_eq!(field(&reply.fields, "date"), ["*"], "a missing Date is added");
	assert_eq!(field(&reply.fields, "x-a"), ["1"]);
	let sent: &Upstream = &plain.upstream[0];
	assert_eq!(sent.line, "GET /plain?q=1");
	assert_eq!(field(&sent.fields, "host"), [BACKEND_HOST], "Host is the backend's");
	assert_eq!(field(&sent.fields, "x-forwarded-for"), ["127.0.0.1"], "the proven peer replaces the client's chain");
	assert_eq!(field(&sent.fields, "user-agent"), ["t"], "end-to-end fields pass");
	assert!(field(&sent.fields, "x-hop").is_empty() && field(&sent.fields, "connection").is_empty(), "hop-by-hop dropped");
	assert!(field(&sent.fields, "x-reduction-client-id").is_empty(), "a forged identity never reaches the backend");

	let post: &Observed = get("post")?;
	assert_eq!((post.upstream[0].body.as_slice(), post.responses[0].body.as_str()), (&b"abc"[..], "abc"));
	assert_eq!(field(&get("post-without-length")?.upstream[0].fields, "content-length"), ["0"], "a POST says its length");
	let stream: &Message = &get("stream")?.responses[0];
	assert_eq!(stream.body, "3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n", "a body of unknown length is chunked");
	assert_eq!(field(&stream.fields, "transfer-encoding"), ["chunked"]);
	assert_eq!(get("trailers")?.responses[0].body, "3\r\nabc\r\n0\r\n\r\n", "trailers are not relayed");
	let no_content: &Message = &get("no-content")?.responses[0];
	assert_eq!(no_content.status_line, "HTTP/1.1 204 No Content");
	assert!(field(&no_content.fields, "content-length").is_empty(), "204 has no length");
	assert_eq!(field(&get("empty")?.responses[0].fields, "content-length"), ["0"]);
	assert_eq!(field(&get("dated")?.responses[0].fields, "date"), ["*"], "the backend's Date is kept, not doubled");
	assert_eq!(get("odd-status")?.responses[0].status_line, "HTTP/1.1 599 <none>", "no reason phrase is invented");
	assert_eq!(field(&get("multi-field")?.responses[0].fields, "x-m"), ["a", "b"], "repeated fields keep their order");
	assert_eq!(get("pipelined")?.responses.len(), 2, "both pipelined requests answered");
	let head: &Message = &get("head")?.responses[0];
	assert!(head.body.is_empty() && field(&head.fields, "content-length") == ["5"], "{head:?}");
	assert_eq!(get("client-close")?.ending, Ending::Closed, "Connection: close closes after the response");
	let retried: &Observed = get("retry-503")?;
	assert!(retried.upstream.len() > 1 && retried.responses[0].body == "busy", "a 503 is retried: {retried:?}");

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
