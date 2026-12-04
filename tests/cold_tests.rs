// F11 end to end: a route outlives its pool while the service is cold. Through the real `proxy_request`, a
// wakeable route parks until a reload publishes the pool, then answers 200 in one client round trip. The
// same route without the flag answers 503 + Retry-After at once (before F11 the config did not load).

use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ahash::AHashMap;
use arrayvec::ArrayString;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use reduction::acl::AccessControl;
use reduction::balancer::BackendPool;
use reduction::body::Body;
use reduction::config::{
	BackendConfig, BackendScheme, ClientAuthPolicy, MAX_BACKEND_ID_LEN, ProxyConfig, RouteConfig, Stickiness, TimeoutConfig,
	NonZeroDuration, TransportKind,
};
use reduction::proxy::handler::{ProxyState, ReloadableState, TestProxyStateParams, proxy_request};
use reduction::proxy::router::Router;
use reduction::transport::ConnectAddr;
use reduction::tunnel::registry::TunnelRegistry;
use reduction::tunnel::revocation::RevocationSet;
use rustls::RootCertStore;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const E2E_TIMEOUT: Duration = Duration::from_secs(10);
// The park budget where the release must come from a reload or a refusal, never the deadline. Not 5, so a
// wake 503 and a cold 503 differ in Retry-After.
const LONG_WAKE_SECS: u64 = 6;
const LONG_WAKE: Duration = Duration::from_secs(LONG_WAKE_SECS);
// The park budget for the deadline case.
const SHORT_WAKE_SECS: u64 = 1;
// How long the test waits before it acts, so the request is already parked; also the "answered at once" bound.
const SETTLE: Duration = Duration::from_millis(300);
// The cold-pool Retry-After the handler sends when it does not park.
const COLD_RETRY_AFTER: &str = "5";
const MAX_REGISTRY_SESSIONS: u32 = 8;

struct Answer {
	status: StatusCode,
	retry_after: Option<String>,
	body: String,
}

fn install_crypto() {
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn pool_id(id: &str) -> Result<ArrayString<MAX_BACKEND_ID_LEN>, String> {
	return ArrayString::from(id).map_err(|err| format!("ArrayString::from({id:?}): {err:?}"));
}

// A plain HTTP/1.1 backend on an ephemeral port that answers every request 200 with body `svc`.
async fn spawn_backend() -> Result<SocketAddr, String> {
	let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| format!("bind: {err:?}"))?;
	let addr: SocketAddr = listener.local_addr().map_err(|err| format!("local_addr: {err:?}"))?;
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			tokio::spawn(async move {
				let service = service_fn(|_req| async {
					return Ok::<Response<Full<Bytes>>, String>(Response::new(Full::new(Bytes::from_static(b"svc"))));
				});
				let _ = http1::Builder::new().serve_connection(TokioIo::new(tcp), service).await;
			});
		}
	});
	return Ok(addr);
}

// Routing for one "/" route to pool `svc`; the pool exists only when `backend` is given.
fn routing(wakeable: bool, backend: Option<SocketAddr>) -> Result<ReloadableState, String> {
	let route: RouteConfig = RouteConfig {
		path_prefix: ArrayString::from("/").map_err(|err| format!("route prefix: {err:?}"))?,
		backend_id: Some(pool_id("svc")?),
		timeout: None,
		is_wakeable: wakeable,
		stickiness: Stickiness::Identity,
		allows_spill_on_exhaustion: false,
		split: Vec::new(),
	};
	let mut backend_pools: AHashMap<ArrayString<MAX_BACKEND_ID_LEN>, BackendPool> = AHashMap::default();
	if let Some(addr) = backend {
		let config: BackendConfig = BackendConfig::new("svc", addr, 1.0, TransportKind::Tcp)
			.map_err(|err| format!("BackendConfig::new: {err:?}"))?
			.with_scheme(BackendScheme::Http);
		let pool: BackendPool = BackendPool::new(vec![config]).map_err(|err| format!("BackendPool::new: {err:?}"))?;
		backend_pools.insert(pool_id("svc")?, pool);
	}
	return Ok(ReloadableState {
		router: Router::new(&[route]),
		backend_pools,
		acl: AccessControl::new(vec![], vec![]),
	});
}

// A proxy reading routing from `rx`, admitting anonymous clients, with a `wake_secs` park budget.
fn proxy_on(
	rx: watch::Receiver<ReloadableState>,
	wake_secs: u64,
	registry: Option<&'static TunnelRegistry>,
) -> Result<&'static ProxyState, String> {
	install_crypto();
	let client_tls: Arc<rustls::ClientConfig> = Arc::new(
		rustls::ClientConfig::builder()
			.with_root_certificates(RootCertStore::empty())
			.with_no_client_auth(),
	);
	let initial: ReloadableState = rx.borrow().clone();
	return ProxyState::for_test(TestProxyStateParams {
		proxy_config: ProxyConfig {
			wake_timeout: NonZeroDuration::from_secs(NonZeroU64::new(wake_secs).ok_or("wake_secs is zero")?),
			..ProxyConfig::default()
		},
		client_auth: ClientAuthPolicy::Disabled,
		tunnel_registry: registry,
		reloadable_rx: Some(rx),
		..TestProxyStateParams::new(initial, RevocationSet::default(), client_tls, TimeoutConfig::default())
	});
}

// One anonymous GET "/" through the real handler.
async fn get(state: &'static ProxyState) -> Result<Answer, String> {
	let req: Request<Body> = Request::builder()
		.uri("/")
		.body(Body::empty())
		.map_err(|err| format!("request: {err:?}"))?;
	let peer: SocketAddr = "10.0.0.1:40000".parse().map_err(|err| format!("peer: {err:?}"))?;
	let response: Response<Body> = timeout(E2E_TIMEOUT, proxy_request(state, Some(ConnectAddr(peer, None)), None, req))
		.await
		.map_err(|_| String::from("handler timed out"))?;
	let status: StatusCode = response.status();
	let retry_after: Option<String> = response
		.headers()
		.get("Retry-After")
		.and_then(|v| v.to_str().ok())
		.map(str::to_owned);
	let bytes: Bytes = response
		.into_body()
		.collect()
		.await
		.map_err(|err| format!("collect: {err:?}"))?
		.to_bytes();
	return Ok(Answer {
		status,
		retry_after,
		body: String::from_utf8_lossy(&bytes).into_owned(),
	});
}

fn spawn_get(state: &'static ProxyState) -> JoinHandle<Result<Answer, String>> {
	return tokio::spawn(get(state));
}

async fn joined(request: JoinHandle<Result<Answer, String>>) -> Result<Answer, String> {
	return request.await.map_err(|err| format!("request task: {err:?}"))?;
}

// The F11 gate. A request for a wakeable route with no pool parks. A reload then publishes the started
// service's backend, and the same request answers 200 from it in one client round trip.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "end-to-end run against a live backend")]
async fn a_wakeable_route_parks_until_a_reload_publishes_its_pool() -> Result<(), String> {
	let (tx, rx) = watch::channel(routing(true, None)?);
	let state: &'static ProxyState = proxy_on(rx, LONG_WAKE_SECS, None)?;

	let started: Instant = Instant::now();
	let request = spawn_get(state);
	sleep(SETTLE).await;
	assert!(!request.is_finished(), "the request must park while the pool is absent");
	let addr: SocketAddr = spawn_backend().await?;
	tx.send(routing(true, Some(addr))?).map_err(|err| format!("publish reload: {err:?}"))?;

	let answer: Answer = joined(request).await?;
	assert_eq!(answer.status, StatusCode::OK, "the woken service answers the parked request");
	assert_eq!(answer.body, "svc");
	assert!(started.elapsed() < LONG_WAKE, "the reload released the park, not the deadline");
	return Ok(());
}

// with != without: the same cold route without the flag answers 503 + Retry-After at once.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "end-to-end run against a live backend")]
async fn without_the_flag_a_cold_route_answers_503_at_once() -> Result<(), String> {
	let (_tx, rx) = watch::channel(routing(false, None)?);
	let state: &'static ProxyState = proxy_on(rx, LONG_WAKE_SECS, None)?;

	let started: Instant = Instant::now();
	let answer: Answer = get(state).await?;
	assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(answer.retry_after.as_deref(), Some(COLD_RETRY_AFTER));
	assert!(started.elapsed() < SETTLE, "a route without the flag must not park");
	return Ok(());
}

// A wake that no reload satisfies answers 503 at the deadline, advertising the wake budget.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "end-to-end run against a live backend")]
async fn a_wakeable_route_503s_at_the_wake_deadline() -> Result<(), String> {
	let (_tx, rx) = watch::channel(routing(true, None)?);
	let state: &'static ProxyState = proxy_on(rx, SHORT_WAKE_SECS, None)?;

	let started: Instant = Instant::now();
	let answer: Answer = get(state).await?;
	assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(answer.retry_after, Some(SHORT_WAKE_SECS.to_string()));
	assert!(started.elapsed() >= Duration::from_secs(SHORT_WAKE_SECS), "the park lasts until the deadline");
	return Ok(());
}

// A control peer that refuses the wake (over budget) ends the park with a 503 long before the deadline.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "end-to-end run against a live backend")]
async fn a_refused_wake_503s_promptly() -> Result<(), String> {
	let registry: &'static TunnelRegistry = Box::leak(Box::new(TunnelRegistry::new(MAX_REGISTRY_SESSIONS)));
	let (_tx, rx) = watch::channel(routing(true, None)?);
	let state: &'static ProxyState = proxy_on(rx, LONG_WAKE_SECS, Some(registry))?;

	let started: Instant = Instant::now();
	let request = spawn_get(state);
	sleep(SETTLE).await;
	assert!(!request.is_finished(), "the request must park until the refusal");
	registry.note_refusal("svc");

	let answer: Answer = joined(request).await?;
	assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(answer.retry_after, Some(LONG_WAKE_SECS.to_string()));
	assert!(started.elapsed() < LONG_WAKE, "the refusal ended the park, not the deadline");
	return Ok(());
}
