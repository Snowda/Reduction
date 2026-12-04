// End-to-end HTTP/1.1 keep-alive tests through the real `proxy_request` and a live TLS HTTP/1.1 backend.
// The backend counts connections and echoes what it got. From that, the tests check connection reuse,
// the `max_connections` cap, and origin-form HTTP/1.1 upstream requests.

mod support;

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ahash::AHashMap;
use arrayvec::ArrayString;
use reduction::body::Body;
use http::{Request, Response, StatusCode, Version};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use reduction::acl::AccessControl;
use reduction::balancer::BackendPool;
use reduction::config::{
	BackendConfig, BackendProtocol, ClientAuthPolicy, MAX_BACKEND_ID_LEN, RouteConfig, Stickiness, TimeoutConfig,
	TransportKind,
};
use reduction::proxy::handler::{ProxyState, ReloadableState, TestProxyStateParams, proxy_request};
use reduction::proxy::router::Router;
use reduction::transport::ConnectAddr;
use reduction::tunnel::revocation::RevocationSet;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::support::Context;

const E2E_TIMEOUT: Duration = Duration::from_secs(10);
const BACKEND_HOST: &str = "keepalive.internal";
const BACKEND_ID: &str = "svc";
const SEQUENTIAL_REQUESTS: usize = 5;
const MAX_CONNECTIONS: u32 = 3;
const CONCURRENT_REQUESTS: usize = 8;
const CLIENT_PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const CLIENT_PEER_PORT: u16 = 40000;
const HOLD_POLLS: usize = 500;
const HOLD_POLL_INTERVAL: Duration = Duration::from_millis(10);
const HOLD_SETTLE: Duration = Duration::from_millis(200);

fn install_crypto() {
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

// A self-signed "localhost" leaf offering only ALPN http/1.1, like an NGINX upstream with h2 off.
fn backend_acceptor() -> Result<TlsAcceptor, String> {
	install_crypto();
	let key: rcgen::KeyPair = rcgen::KeyPair::generate().context("generate key")?;
	let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).context("cert params")?;
	let cert: rcgen::Certificate = params.self_signed(&key).context("self-sign")?;
	let key_der: PrivatePkcs8KeyDer<'static> = PrivatePkcs8KeyDer::from(key.serialize_der());
	let mut config: rustls::ServerConfig = rustls::ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key_der))
		.context("server config")?;
	config.alpn_protocols = vec![b"http/1.1".to_vec()];
	return Ok(TlsAcceptor::from(Arc::new(config)));
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
	fn verify_server_cert(
		&self,
		_: &CertificateDer<'_>,
		_: &[CertificateDer<'_>],
		_: &ServerName<'_>,
		_: &[u8],
		_: UnixTime,
	) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
		return Ok(rustls::client::danger::ServerCertVerified::assertion());
	}
	fn verify_tls12_signature(
		&self,
		_: &[u8],
		_: &CertificateDer<'_>,
		_: &rustls::DigitallySignedStruct,
	) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
		return Ok(rustls::client::danger::HandshakeSignatureValid::assertion());
	}
	fn verify_tls13_signature(
		&self,
		_: &[u8],
		_: &CertificateDer<'_>,
		_: &rustls::DigitallySignedStruct,
	) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
		return Ok(rustls::client::danger::HandshakeSignatureValid::assertion());
	}
	fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
		return rustls::crypto::aws_lc_rs::default_provider()
			.signature_verification_algorithms
			.supported_schemes();
	}
}

fn client_config() -> Arc<rustls::ClientConfig> {
	install_crypto();
	return Arc::new(
		rustls::ClientConfig::builder()
			.dangerous()
			.with_custom_certificate_verifier(Arc::new(NoVerify))
			.with_no_client_auth(),
	);
}

struct BackendOptions {
	keep_alive: bool,
	// Each request waits for one permit before it answers, so a test can hold requests in flight.
	hold: Option<Arc<Semaphore>>,
}

struct Backend {
	addr: SocketAddr,
	accepted: Arc<AtomicUsize>,
}

// A TLS HTTP/1.1 backend that echoes the connection id, request target, version and Host it saw.
async fn spawn_backend(options: BackendOptions) -> Result<Backend, String> {
	let acceptor: TlsAcceptor = backend_acceptor()?;
	let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.context("bind backend")?;
	let addr: SocketAddr = listener.local_addr().context("backend address")?;
	let accepted: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
	let counter: Arc<AtomicUsize> = Arc::clone(&accepted);
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			let conn_id: usize = counter.fetch_add(1, Ordering::SeqCst);
			let acceptor: TlsAcceptor = acceptor.clone();
			let hold: Option<Arc<Semaphore>> = options.hold.clone();
			let keep_alive: bool = options.keep_alive;
			tokio::spawn(async move {
				let Ok(tls) = acceptor.accept(tcp).await else { return };
				let service = service_fn(move |req: Request<hyper::body::Incoming>| {
					let hold: Option<Arc<Semaphore>> = hold.clone();
					async move {
						if let Some(sem) = hold
							&& let Ok(permit) = sem.acquire().await
						{
							permit.forget();
						}
						return Ok::<_, Infallible>(echo(&req, conn_id));
					}
				});
				let _ = http1::Builder::new()
					.keep_alive(keep_alive)
					.serve_connection(TokioIo::new(tls), service)
					.await;
			});
		}
	});
	return Ok(Backend { addr, accepted });
}

fn echo(req: &Request<hyper::body::Incoming>, conn_id: usize) -> Response<Full<Bytes>> {
	let mut response: Response<Full<Bytes>> = Response::new(Full::new(Bytes::from_static(b"ok")));
	let target: String = req.uri().to_string();
	let host: String = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
	let version: String = format!("{:?}", req.version());
	let headers = response.headers_mut();
	for (name, value) in [("x-conn", conn_id.to_string()), ("x-target", target), ("x-host", host), ("x-version", version)] {
		if let Ok(value) = value.parse() {
			headers.insert(name, value);
		}
	}
	return response;
}

fn http1_backend(addr: SocketAddr) -> Result<BackendConfig, String> {
	return BackendConfig::new(BACKEND_ID, addr, 1.0, TransportKind::Tcp)
		.context("backend")?
		.with_protocol(BackendProtocol::Http1)
		.with_host(BACKEND_HOST)
		.and_then(|backend: BackendConfig| backend.with_max_connections(MAX_CONNECTIONS))
		.context("max_connections");
}

fn build_state(backend: BackendConfig) -> Result<&'static ProxyState, String> {
	let id: ArrayString<MAX_BACKEND_ID_LEN> = ArrayString::from(BACKEND_ID).context("backend id")?;
	let mut backend_pools: AHashMap<ArrayString<MAX_BACKEND_ID_LEN>, BackendPool> = AHashMap::default();
	backend_pools.insert(id, BackendPool::new(vec![backend]).context("backend pool")?);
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
		..TestProxyStateParams::new(reloadable, RevocationSet::default(), client_config(), TimeoutConfig::default())
	})
	.context("ProxyState::for_test");
}

struct Answer {
	status: StatusCode,
	headers: http::HeaderMap,
	body: Bytes,
}

impl Answer {
	fn header(&self, name: &str) -> &str {
		return self.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
	}
}

// One request through the real handler, with the response body read to its end.
async fn send(state: &'static ProxyState, req: Request<Body>) -> Result<Answer, String> {
	let connect_addr: ConnectAddr = ConnectAddr(SocketAddr::new(IpAddr::V4(CLIENT_PEER), CLIENT_PEER_PORT), None);
	let response: Response<Body> = timeout(E2E_TIMEOUT, proxy_request(state, Some(connect_addr), None, req))
		.await
		.context("handler timed out")?;
	let (parts, body) = response.into_parts();
	let body: Bytes = timeout(E2E_TIMEOUT, body.collect())
		.await
		.context("body timed out")?
		.context("read body")?
		.to_bytes();
	return Ok(Answer {
		status: parts.status,
		headers: parts.headers,
		body,
	});
}

fn get(target: &str) -> Result<Request<Body>, String> {
	return Request::builder().uri(target).body(Body::empty()).context("build request");
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "end-to-end run against a live TLS backend")]
async fn sequential_requests_share_one_upstream_connection() -> Result<(), String> {
	let backend: Backend = spawn_backend(BackendOptions {
		keep_alive: true,
		hold: None,
	})
	.await?;
	let state: &'static ProxyState = build_state(http1_backend(backend.addr)?)?;
	let mut conns: Vec<String> = Vec::with_capacity(SEQUENTIAL_REQUESTS);
	for _ in 0..SEQUENTIAL_REQUESTS {
		let answer: Answer = send(state, get("/item")?).await?;
		assert_eq!(answer.status, StatusCode::OK);
		assert_eq!(answer.body.as_ref(), b"ok");
		assert_eq!(answer.header("x-version"), "HTTP/1.1");
		conns.push(answer.header("x-conn").to_owned());
	}
	assert_eq!(backend.accepted.load(Ordering::SeqCst), 1, "keep-alive: one TLS connection serves every request");
	assert!(conns.iter().all(|id| id == &conns[0]), "every request rides the same connection: {conns:?}");
	return Ok(());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "end-to-end run against a live TLS backend")]
async fn absolute_form_h2_request_goes_upstream_in_origin_form() -> Result<(), String> {
	let backend: Backend = spawn_backend(BackendOptions {
		keep_alive: true,
		hold: None,
	})
	.await?;
	let state: &'static ProxyState = build_state(http1_backend(backend.addr)?)?;
	let mut req: Request<Body> = get("https://front.example:8443/api/items?page=2")?;
	*req.version_mut() = Version::HTTP_2;
	let answer: Answer = send(state, req).await?;
	assert_eq!(answer.status, StatusCode::OK);
	assert_eq!(answer.header("x-target"), "/api/items?page=2", "RFC 9112 origin-form, no front authority");
	assert_eq!(answer.header("x-version"), "HTTP/1.1");
	assert_eq!(answer.header("x-host"), BACKEND_HOST);
	return Ok(());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "end-to-end run against a live TLS backend")]
async fn backend_closing_each_connection_is_redialed_transparently() -> Result<(), String> {
	let backend: Backend = spawn_backend(BackendOptions {
		keep_alive: false,
		hold: None,
	})
	.await?;
	let state: &'static ProxyState = build_state(http1_backend(backend.addr)?)?;
	for _ in 0..SEQUENTIAL_REQUESTS {
		assert_eq!(send(state, get("/")?).await?.status, StatusCode::OK);
	}
	assert_eq!(
		backend.accepted.load(Ordering::SeqCst),
		SEQUENTIAL_REQUESTS,
		"a `Connection: close` response must not be pooled"
	);
	return Ok(());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "end-to-end run against a live TLS backend")]
async fn concurrent_requests_stay_within_max_connections_and_reuse_after() -> Result<(), String> {
	let hold: Arc<Semaphore> = Arc::new(Semaphore::new(0));
	let backend: Backend = spawn_backend(BackendOptions {
		keep_alive: true,
		hold: Some(Arc::clone(&hold)),
	})
	.await?;
	let state: &'static ProxyState = build_state(http1_backend(backend.addr)?)?;
	let mut tasks = Vec::with_capacity(CONCURRENT_REQUESTS);
	for _ in 0..CONCURRENT_REQUESTS {
		tasks.push(tokio::spawn(async move { send(state, get("/")?).await }));
	}
	let cap: usize = usize::try_from(MAX_CONNECTIONS).context("cap")?;
	for _ in 0..HOLD_POLLS {
		if backend.accepted.load(Ordering::SeqCst) >= cap {
			break;
		}
		tokio::time::sleep(HOLD_POLL_INTERVAL).await;
	}
	// Requests past the cap are refused now, while the first `cap` are held at the backend.
	tokio::time::sleep(HOLD_SETTLE).await;
	hold.add_permits(CONCURRENT_REQUESTS);
	let mut served: usize = 0;
	for task in tasks {
		if task.await.context("join request")??.status == StatusCode::OK {
			served += 1;
		}
	}
	let peak: usize = backend.accepted.load(Ordering::SeqCst);
	assert_eq!(peak, cap, "held requests fill max_connections and never exceed it");
	assert!(served >= cap, "every request that got a connection is served: {served}");

	hold.add_permits(SEQUENTIAL_REQUESTS);
	for _ in 0..SEQUENTIAL_REQUESTS {
		assert_eq!(send(state, get("/")?).await?.status, StatusCode::OK);
	}
	assert_eq!(backend.accepted.load(Ordering::SeqCst), peak, "later requests reuse the pooled connections");
	return Ok(());
}
