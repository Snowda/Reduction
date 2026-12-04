// A scripted TLS HTTP/1.1 backend, a proxy state that routes "/" to it, and a duplex client that drives
// `fastlane::serve`, shared by the raw data plane's unit tests.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ahash::AHashMap;
use arrayvec::ArrayString;
use rcgen::{CertifiedKey, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::config::{ConfigDuration, NonZeroDuration};
use crate::test_support::Ctx;

use super::{Served, serve};
use crate::acl::AccessControl;
use crate::balancer::BackendPool;
use crate::config::{
	BackendConfig, BackendProtocol, CircuitBreakerConfig, ClientAuthPolicy, MAX_BACKEND_ID_LEN, ProxyConfig, RetryConfig,
	RouteConfig, Stickiness, TimeoutConfig, TransportKind,
};
use crate::proxy::handler::{ProxyState, ReloadableState, TestProxyStateParams};
use crate::proxy::pool::Shard;
use crate::proxy::pool::testutil::NoVerify;
use crate::proxy::router::Router;
use crate::test_support::each::serve_each;
use crate::test_support::{LOOPBACK_ANY, generate_ca, generate_localhost_cert};
use crate::transport::ConnectAddr;
use crate::tunnel::revocation::RevocationSet;
use crate::test_support::Fail;

pub const BACKEND_ID: &str = "svc";
// The backend certificate's name, so the proxy's TLS dial to it verifies (under NoVerify) and sends SNI.
pub const BACKEND_HOST: &str = "localhost";
// A response is complete once the proxy sends nothing for this long, or closes.
pub const IDLE_READ: Duration = Duration::from_millis(300);
// Outlasts the response idle timeout but ends before the request timeout closes an idle keep-alive.
pub const KEEP_ALIVE_READ: Duration = Duration::from_millis(1500);
pub const CASE_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_RESPONSE_BODY: u32 = 1024;
pub const BIG_BODY: usize = 2000;
// One field line longer than the raw plane's response-head ceiling, sent without its line end.
pub const HUGE_HEAD_FILLER: usize = 512 * 1024;
const ONE_SEC: NonZeroU64 = NonZeroU64::MIN;
const REQUEST_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::MIN.saturating_add(1);
const RETRY_DELAY_MS: u64 = 1;
const PIPE_BYTES: usize = 64 * 1024;
const READ_CHUNK: usize = 4096;
const MAX_FIELDS: usize = 64;
const PEER_PORT: u16 = 40_000;

// The downstream peer every driven connection reports: loopback, no client certificate.
pub const PEER: ConnectAddr = ConnectAddr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), PEER_PORT), None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
	KeepOpen,
	Close,
}

// The backend's reply to a path: raw response bytes, and whether it closes the connection after them.
fn script(path: &str) -> (Vec<u8>, After) {
	let fixed = |bytes: &[u8]| -> (Vec<u8>, After) { (bytes.to_vec(), After::KeepOpen) };
	return match path {
		"/chunked" => fixed(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3;ext=1\r\nhel\r\n2\r\nlo\r\n0\r\nx-t: t\r\n\r\n"),
		"/nocontent" => fixed(b"HTTP/1.1 204 No Content\r\nx-a: 1\r\n\r\n"),
		"/early" => fixed(b"HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"),
		"/close" => (b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok".to_vec(), After::Close),
		"/http10" => (b"HTTP/1.0 200 OK\r\nx-a: 1\r\n\r\nuntil-close".to_vec(), After::Close),
		"/bad" => (b"HTTP/1.1 200 OK\r\ncontent-length: abc\r\n\r\n".to_vec(), After::Close),
		"/unavailable" => fixed(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\n\r\nbusy"),
		"/drop" => (Vec::new(), After::Close),
		"/stall-head" => fixed(b""),
		"/stall-body" => fixed(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc"),
		"/leftover" => fixed(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nokEXTRA"),
		"/huge-head" => {
			let mut bytes: Vec<u8> = b"HTTP/1.1 200 OK\r\nx-filler: ".to_vec();
			bytes.resize(bytes.len() + HUGE_HEAD_FILLER, b'a');
			(bytes, After::KeepOpen)
		}
		"/big" => {
			let mut bytes: Vec<u8> = format!("HTTP/1.1 200 OK\r\ncontent-length: {BIG_BODY}\r\n\r\n").into_bytes();
			bytes.resize(bytes.len() + BIG_BODY, b'x');
			(bytes, After::KeepOpen)
		}
		_ => fixed(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nx-a: 1\r\n\r\nhello"),
	};
}

// What the backend does with its first accepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Greeting {
	Serve,
	// Reset it (zero linger) RESET_DELAY after the TLS handshake, before any request.
	ResetFirst,
}

// Long enough for a test to pool and check out the first connection before its reset arrives.
pub const RESET_DELAY: Duration = Duration::from_millis(300);

pub struct Backend {
	pub addr: SocketAddr,
	// The exact request bytes the backend read, one entry per request.
	pub requests: mpsc::UnboundedReceiver<Vec<u8>>,
	pub accepted: Arc<AtomicUsize>,
}

impl Backend {
	pub fn take_requests(&mut self) -> Vec<Vec<u8>> {
		let mut taken: Vec<Vec<u8>> = Vec::new();
		while let Ok(raw) = self.requests.try_recv() {
			taken.push(raw);
		}
		return taken;
	}

	#[must_use]
	pub fn accepted(&self) -> usize {
		return self.accepted.load(Ordering::SeqCst);
	}
}

pub fn install_crypto() {
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

// A localhost server config offering http/1.1, for the backend and for the proxy's own listener.
pub fn server_config() -> Result<Arc<rustls::ServerConfig>, Fail> {
	install_crypto();
	let ca: CertifiedKey<KeyPair> = generate_ca()?;
	let leaf: CertifiedKey<KeyPair> = generate_localhost_cert(&ca)?;
	let key: PrivatePkcs8KeyDer<'static> = PrivatePkcs8KeyDer::from(leaf.signing_key.serialize_der());
	let mut config: rustls::ServerConfig = rustls::ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![CertificateDer::from(leaf.cert)], PrivateKeyDer::Pkcs8(key))
		.ctx("server config")?;
	config.alpn_protocols = vec![b"http/1.1".to_vec()];
	return Ok(Arc::new(config));
}

// A client config that accepts any server certificate and offers http/1.1.
#[must_use]
pub fn client_config() -> Arc<rustls::ClientConfig> {
	install_crypto();
	let mut config: rustls::ClientConfig = rustls::ClientConfig::builder()
		.dangerous()
		.with_custom_certificate_verifier(Arc::new(NoVerify))
		.with_no_client_auth();
	config.alpn_protocols = vec![b"http/1.1".to_vec()];
	return Arc::new(config);
}

// The length of one whole request (head plus Content-Length body) at the front of `buf`, and its path.
fn parse_request(buf: &[u8]) -> Option<(usize, &str, bool)> {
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
	return Some((head_len + body_len, req.path?, req.method == Some("HEAD")));
}

async fn serve_scripted(mut tls: TlsStream<TcpStream>, captured: &mpsc::UnboundedSender<Vec<u8>>) {
	let mut buf: Vec<u8> = Vec::new();
	loop {
		// The reply is scripted while `path` still borrows `buf`, before the request drains out of it.
		let (len, (mut reply, after), is_head): (usize, (Vec<u8>, After), bool) = loop {
			if let Some((len, path, is_head)) = parse_request(&buf) {
				break (len, script(path), is_head);
			}
			let mut chunk: [u8; READ_CHUNK] = [0; READ_CHUNK];
			match tls.read(&mut chunk).await {
				Ok(0) | Err(_) => return,
				Ok(n) => buf.extend_from_slice(&chunk[..n]),
			}
		};
		let _ = captured.send(buf.drain(..len).collect());
		if is_head && let Some(end) = find(&reply, b"\r\n\r\n") {
			reply.truncate(end + 4);
		}
		if tls.write_all(&reply).await.is_err() || tls.flush().await.is_err() {
			return;
		}
		if after == After::Close {
			let _ = tls.shutdown().await;
			return;
		}
	}
}

pub async fn spawn_backend(greeting: Greeting) -> Result<Backend, Fail> {
	let acceptor: &'static TlsAcceptor = Box::leak(Box::new(TlsAcceptor::from(server_config()?)));
	let listener: TcpListener = TcpListener::bind(LOOPBACK_ANY)
		.await
		.ctx("bind backend")?;
	let addr: SocketAddr = listener.local_addr().ctx("backend address")?;
	let (captured, requests) = mpsc::unbounded_channel();
	let accepted: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
	let counter: Arc<AtomicUsize> = Arc::clone(&accepted);
	tokio::spawn(async move {
		let (listener, counter, captured): (&TcpListener, &AtomicUsize, &mpsc::UnboundedSender<Vec<u8>>) =
			(&listener, &counter, &captured);
		let connections = move || async move {
			let (tcp, _): (TcpStream, SocketAddr) = listener.accept().await.ok()?;
			return Some((tcp, counter.fetch_add(1, Ordering::SeqCst)));
		};
		serve_each(connections, move |(tcp, index): (TcpStream, usize)| async move {
			let is_reset: bool = greeting == Greeting::ResetFirst && index == 0;
			if is_reset && tcp.set_zero_linger().is_err() {
				return;
			}
			let Ok(tls) = acceptor.accept(tcp).await else {
				return;
			};
			if is_reset {
				sleep(RESET_DELAY).await;
				drop(tls);
				return;
			}
			serve_scripted(tls, captured).await;
		})
		.await;
	});
	return Ok(Backend {
		addr,
		requests,
		accepted,
	});
}

// An address nothing listens on: bound once, then released.
pub async fn refused_addr() -> Result<SocketAddr, Fail> {
	let listener: TcpListener = TcpListener::bind(LOOPBACK_ANY)
		.await
		.ctx("bind")?;
	return listener.local_addr().ctx("local_addr");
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

pub fn backend_config(addr: SocketAddr) -> Result<BackendConfig, Fail> {
	return BackendConfig::new(BACKEND_ID, addr, 1.0, TransportKind::Tcp)
		.ctx("backend")?
		.with_protocol(BackendProtocol::Http1)
		.with_host(BACKEND_HOST)
		.ctx("host");
}

// "/" routes to the one backend `backends` lists.
pub fn routed(backends: Vec<BackendConfig>) -> Result<ReloadableState, Fail> {
	let id: ArrayString<MAX_BACKEND_ID_LEN> = ArrayString::from(BACKEND_ID).ctx("backend id")?;
	let mut backend_pools: AHashMap<ArrayString<MAX_BACKEND_ID_LEN>, BackendPool> = AHashMap::default();
	backend_pools.insert(id, BackendPool::new(backends).ctx("backend pool")?);
	return Ok(ReloadableState {
		router: Router::new(&[RouteConfig {
			path_prefix: ArrayString::from("/").ctx("route prefix")?,
			backend_id: Some(id),
			timeout: None,
			is_wakeable: false,
			stickiness: Stickiness::Identity,
			allows_spill_on_exhaustion: false,
			split: Vec::new(),
		}]),
		backend_pools,
		acl: AccessControl::new(vec![], vec![]),
	});
}

// A state routing "/" to `backend`; `tweak` adjusts the parameters before the state is built.
pub fn state_with(
	backend: SocketAddr,
	tweak: impl FnOnce(TestProxyStateParams) -> TestProxyStateParams,
) -> Result<&'static ProxyState, Fail> {
	let params: TestProxyStateParams = TestProxyStateParams {
		client_auth: ClientAuthPolicy::Disabled,
		proxy_config: ProxyConfig {
			max_response_body_bytes: MAX_RESPONSE_BODY,
			..ProxyConfig::default()
		},
		// Failures from one case must not open the breaker for the next.
		circuit_breaker_config: CircuitBreakerConfig {
			failure_threshold: NonZeroU32::MAX,
			..CircuitBreakerConfig::default()
		},
		retry_config: RetryConfig {
			base_delay: ConfigDuration::from_millis(RETRY_DELAY_MS),
			max_delay: ConfigDuration::from_millis(RETRY_DELAY_MS),
			jitter: ConfigDuration::ZERO,
			..RetryConfig::default()
		},
		..TestProxyStateParams::new(
			routed(vec![backend_config(backend)?])?,
			RevocationSet::default(),
			client_config(),
			short_timeouts(),
		)
	};
	return ProxyState::for_test(tweak(params)).map_err(|err| fail!("{err}"));
}

pub fn state(backend: SocketAddr) -> Result<&'static ProxyState, Fail> {
	return state_with(backend, |params: TestProxyStateParams| params);
}

// Whether the connection's shutdown signal has fired before the connection starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
	Live,
	Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
	Open,
	Closed,
}

// How `serve` left the connection: finished, or handed to hyper with these bytes replayed first.
#[derive(Debug, PartialEq, Eq)]
pub enum Left {
	Done,
	Handoff(Vec<u8>),
}

pub struct Run {
	pub bytes: Vec<u8>,
	pub ending: Ending,
	pub left: Left,
}

impl Run {
	#[must_use]
	pub fn text(&self) -> String {
		return String::from_utf8_lossy(&self.bytes).into_owned();
	}
}

pub struct Drive<'r> {
	pub peer: ConnectAddr,
	pub request: &'r [u8],
	pub window: Duration,
	pub signal: Signal,
}

impl<'r> Drive<'r> {
	#[must_use]
	pub const fn new(request: &'r [u8]) -> Self {
		return Self {
			peer: PEER,
			request,
			window: IDLE_READ,
			signal: Signal::Live,
		};
	}
}

// Send `drive.request` on a fresh connection served by `fastlane::serve`; everything sent back, whether the
// connection then closed, and how `serve` left it.
pub async fn drive_with(state: &'static ProxyState, drive: Drive<'_>) -> Result<Run, Fail> {
	let (mut client, server) = duplex(PIPE_BYTES);
	let (signal, receiver) = watch::channel(());
	let receiver: Option<watch::Receiver<()>> = match drive.signal {
		Signal::Live => Some(receiver),
		Signal::Closed => {
			drop(receiver);
			None
		}
	};
	let peer: ConnectAddr = drive.peer;
	let mut task: JoinHandle<Served<DuplexStream>> = tokio::spawn(async move {
		return serve(server, peer, state, None, &signal, Shard::FIRST).await;
	});
	client.write_all(drive.request).await.ctx("send request")?;
	let mut bytes: Vec<u8> = Vec::new();
	let mut served: Option<Served<DuplexStream>> = None;
	let ending: Ending = loop {
		let mut chunk: [u8; READ_CHUNK] = [0; READ_CHUNK];
		tokio::select! {
			read = timeout(drive.window, client.read(&mut chunk)) => match read {
				Err(_) => break Ending::Open,
				Ok(Ok(0) | Err(_)) => break Ending::Closed,
				Ok(Ok(n)) => bytes.extend_from_slice(&chunk[..n]),
			},
			joined = &mut task, if served.is_none() => {
				served = Some(joined.ctx("serve task")?);
			}
		}
	};
	drop(client);
	let served: Served<DuplexStream> = match served {
		Some(served) => served,
		None => timeout(CASE_TIMEOUT, task)
			.await
			.map_err(|_| "serve did not end after the client left")?
			.ctx("serve task")?,
	};
	drop(receiver);
	let left: Left = match served {
		Served::Done => Left::Done,
		Served::Handoff(mut replay) => {
			let mut replayed: Vec<u8> = Vec::new();
			replay
				.read_to_end(&mut replayed)
				.await
				.ctx("read replay")?;
			Left::Handoff(replayed)
		}
	};
	return Ok(Run { bytes, ending, left });
}

pub async fn drive(state: &'static ProxyState, request: &[u8]) -> Result<Run, Fail> {
	return drive_with(state, Drive::new(request)).await;
}

#[must_use]
pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
	return haystack.windows(needle.len()).position(|window| window == needle);
}

// The status lines of every response in `text`, in order; a line may start right after the previous body.
#[must_use]
pub fn status_lines(text: &str) -> Vec<&str> {
	return text
		.match_indices("HTTP/1.")
		.map(|(start, _): (usize, &str)| {
			let rest: &str = &text[start..];
			return rest.split_once("\r\n").map_or(rest, |(line, _)| line);
		})
		.collect();
}
