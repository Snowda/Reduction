// The HTTP path past an open circuit, against two live TLS h2 backends. The test kills one, then restarts it on its
// own port. A POST with no Idempotency-Key gets one attempt, so the skip past the open backend must not spend it.
// `failover = "pinned"` is the same run with the skip off: there an open circuit spends the attempt, as before.

mod support;

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ahash::AHashMap;
use arrayvec::ArrayString;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use reduction::acl::AccessControl;
use reduction::balancer::BackendPool;
use reduction::body::Body;
use reduction::circuit::CircuitState;
use reduction::config::{
	BackendConfig, CircuitBreakerConfig, ConfigDuration, FailoverMode, MAX_BACKEND_ID_LEN, NonZeroDuration, RetryConfig,
	RouteConfig, Stickiness, TimeoutConfig, TransportKind,
};
use reduction::proxy::handler::{ProxyState, ReloadableState, TestProxyStateParams, proxy_request};
use reduction::proxy::router::Router;
use reduction::tls::PeerIdentity;
use reduction::tls::identity::UID_OID_ARCS;
use reduction::transport::ConnectAddr;
use reduction::tunnel::revocation::RevocationSet;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::net::{TcpListener, TcpSocket};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::support::Context;

const POOL: &str = "remnant";
const HOME: &str = "remnant-a";
const SURVIVOR: &str = "remnant-b";
// The default `failure_threshold`: the failures a dead home costs before its circuit opens.
const FAILURE_THRESHOLD: u32 = 5;
const RECOVERY: Duration = Duration::from_secs(1);
const PAST_RECOVERY: Duration = Duration::from_millis(1300);
// A refused connect on Windows retries its SYN for about 2 s. This bound ends it sooner as a failure.
const CONNECT_MS: u64 = 1000;
const E2E_TIMEOUT: Duration = Duration::from_secs(15);
// Requests sent once the circuit has opened, and once the home is back.
const N: u32 = 20;
// Requests a dead home may fail before the gate gives up on the move.
const MOVE_BUDGET: u32 = 2 * FAILURE_THRESHOLD;
const DEVICE_SEARCH: u32 = 64;
const CLIENT_PORT: u16 = 40000;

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
		return rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes();
	}
}

fn install_crypto() {
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn server_tls() -> Result<Arc<rustls::ServerConfig>, String> {
	let key: rcgen::KeyPair = rcgen::KeyPair::generate().context("generate key")?;
	let params: rcgen::CertificateParams = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).context("params")?;
	let cert: rcgen::Certificate = params.self_signed(&key).context("self-sign")?;
	let key_der: PrivatePkcs8KeyDer<'static> = PrivatePkcs8KeyDer::from(key.serialize_der());
	let config: rustls::ServerConfig = rustls::ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key_der))
		.context("server config")?;
	return Ok(Arc::new(config));
}

fn client_tls() -> Arc<rustls::ClientConfig> {
	return Arc::new(
		rustls::ClientConfig::builder()
			.dangerous()
			.with_custom_certificate_verifier(Arc::new(NoVerify))
			.with_no_client_auth(),
	);
}

// Each POST body a backend took, in arrival order.
type Took = Arc<Mutex<Vec<String>>>;

// A TLS h2 backend that answers with `status` and keeps every body it read. `kill` closes its listener and its
// connections, so the backend refuses a dial. `restart` binds the same port again.
struct Backend {
	addr: SocketAddr,
	status: Arc<AtomicU16>,
	took: Took,
	tls: Arc<rustls::ServerConfig>,
	alive: CancellationToken,
}

impl Backend {
	async fn start() -> Result<Self, String> {
		let listener: TcpListener = bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
		let mut backend: Self = Self {
			addr: listener.local_addr().context("local addr")?,
			status: Arc::new(AtomicU16::new(StatusCode::OK.as_u16())),
			took: Arc::new(Mutex::new(Vec::new())),
			tls: server_tls()?,
			alive: CancellationToken::new(),
		};
		backend.serve(listener);
		return Ok(backend);
	}

	fn serve(&mut self, listener: TcpListener) {
		let acceptor: TlsAcceptor = TlsAcceptor::from(Arc::clone(&self.tls));
		let (status, took, alive) = (Arc::clone(&self.status), Arc::clone(&self.took), self.alive.clone());
		tokio::spawn(async move {
			loop {
				let tcp = tokio::select! {
					() = alive.cancelled() => return,
					accepted = listener.accept() => match accepted {
						Ok((tcp, _)) => tcp,
						Err(_) => return,
					},
				};
				tokio::spawn(serve_connection(acceptor.clone(), tcp, Arc::clone(&status), Arc::clone(&took), alive.clone()));
			}
		});
	}

	fn kill(&self) {
		self.alive.cancel();
	}

	fn restart(&mut self) -> Result<(), String> {
		let listener: TcpListener = bind(self.addr)?;
		self.alive = CancellationToken::new();
		self.serve(listener);
		return Ok(());
	}

	fn took(&self) -> Result<Vec<String>, String> {
		return Ok(self.took.lock().map_err(|err| format!("took lock: {err}"))?.clone());
	}
}

// SO_REUSEADDR, so a restart can bind the port its killed connections still hold in TIME_WAIT.
fn bind(addr: SocketAddr) -> Result<TcpListener, String> {
	let socket: TcpSocket = TcpSocket::new_v4().context("socket")?;
	socket.set_reuseaddr(true).context("reuseaddr")?;
	socket.bind(addr).context("bind")?;
	return socket.listen(64).context("listen");
}

async fn serve_connection(acceptor: TlsAcceptor, tcp: tokio::net::TcpStream, status: Arc<AtomicU16>, took: Took, alive: CancellationToken) {
	let Ok(tls) = acceptor.accept(tcp).await else { return };
	let service = service_fn(move |req: Request<Incoming>| {
		let (status, took) = (Arc::clone(&status), Arc::clone(&took));
		async move {
			let body: Bytes = req.into_body().collect().await.map_err(|err| format!("read body: {err}"))?.to_bytes();
			took.lock().map_err(|err| format!("took lock: {err}"))?.push(String::from_utf8_lossy(&body).into_owned());
			let code: u16 = status.load(Ordering::SeqCst);
			return Response::builder().status(code).body(Full::new(Bytes::new())).map_err(|err| format!("{code}: {err}"));
		}
	});
	let conn = http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls), service);
	// A kill drops the connection, which closes the TLS stream under the proxy's pooled sender.
	tokio::select! {
		() = alive.cancelled() => {},
		_ = conn => {},
	}
}

fn array<const CAP: usize>(s: &str) -> Result<ArrayString<CAP>, String> {
	return ArrayString::from(s).map_err(|err| format!("{s:?}: {err}"));
}

fn state(home: &Backend, survivor: &Backend, failover: FailoverMode) -> Result<&'static ProxyState, String> {
	let members: Vec<BackendConfig> = vec![
		BackendConfig::new(HOME, home.addr, 1.0, TransportKind::Tcp).map_err(|err| format!("{HOME}: {err:?}"))?,
		BackendConfig::new(SURVIVOR, survivor.addr, 1.0, TransportKind::Tcp).map_err(|err| format!("{SURVIVOR}: {err:?}"))?,
	];
	let mut backend_pools: AHashMap<ArrayString<MAX_BACKEND_ID_LEN>, BackendPool> = AHashMap::default();
	backend_pools.insert(array(POOL)?, BackendPool::new(members).map_err(|err| format!("pool: {err:?}"))?);
	let route: RouteConfig = RouteConfig {
		path_prefix: array("/")?,
		backend_id: Some(array(POOL)?),
		timeout: None,
		is_wakeable: false,
		stickiness: Stickiness::Identity,
		allows_spill_on_exhaustion: false,
		split: Vec::new(),
	};
	let reloadable: ReloadableState = ReloadableState {
		router: Router::new(&[route]),
		backend_pools,
		acl: AccessControl::new(vec![], vec![]),
	};
	let connect_ms: NonZeroU64 = NonZeroU64::new(CONNECT_MS).context("connect bound")?;
	let timeouts: TimeoutConfig = TimeoutConfig { connect: NonZeroDuration::from_millis(connect_ms), ..TimeoutConfig::default() };
	let circuit: CircuitBreakerConfig = CircuitBreakerConfig {
		failure_threshold: NonZeroU32::new(FAILURE_THRESHOLD).context("threshold")?,
		recovery_timeout: ConfigDuration::from_millis(u64::try_from(RECOVERY.as_millis()).context("recovery ms")?),
		failover,
		..CircuitBreakerConfig::default()
	};
	let retry: RetryConfig = RetryConfig {
		max_retries: 2,
		base_delay: ConfigDuration::from_millis(1),
		max_delay: ConfigDuration::from_millis(1),
		jitter: ConfigDuration::ZERO,
	};
	return ProxyState::for_test(TestProxyStateParams {
		circuit_breaker_config: circuit,
		retry_config: retry,
		..TestProxyStateParams::new(reloadable, RevocationSet::default(), client_tls(), timeouts)
	});
}

// A device leaf: CAS writes the `uid` attribute, and the CN holds the same value. The pool keys on this id.
fn device(uid: &str) -> Result<PeerIdentity, String> {
	let key: rcgen::KeyPair = rcgen::KeyPair::generate().context("generate key")?;
	let mut params: rcgen::CertificateParams = rcgen::CertificateParams::new(Vec::new()).context("params")?;
	params.distinguished_name.push(rcgen::DnType::CommonName, rcgen::DnValue::Utf8String(uid.to_owned()));
	params
		.distinguished_name
		.push(rcgen::DnType::CustomDnType(UID_OID_ARCS.to_vec()), rcgen::DnValue::Utf8String(uid.to_owned()));
	let cert: rcgen::Certificate = params.self_signed(&key).context("self-sign")?;
	return PeerIdentity::from_leaf_der(cert.der()).map_err(|err| format!("{err:?}"));
}

// One POST with no Idempotency-Key, so the proxy gives it exactly one attempt.
async fn post(state: &'static ProxyState, identity: &PeerIdentity, id: &str) -> Result<StatusCode, String> {
	let req: Request<Body> = Request::builder()
		.method("POST")
		.uri("/v1/traces")
		.body(Body::from(Bytes::from(id.to_owned())))
		.context("request")?;
	let peer: SocketAddr = SocketAddr::from(([127, 0, 0, 1], CLIENT_PORT));
	let addr: ConnectAddr = ConnectAddr(peer, Some(*identity));
	let resp: Response<Body> = timeout(E2E_TIMEOUT, proxy_request(state, Some(addr), None, req)).await.context("proxy")?;
	let status: StatusCode = resp.status();
	let _drained: Bytes = resp.into_body().collect().await.map_err(|err| format!("{id} body: {err}"))?.to_bytes();
	return Ok(status);
}

// The first device whose POST lands on HOME while both backends live.
async fn device_homed_on_home(rig: &Rig) -> Result<PeerIdentity, String> {
	for n in 0..DEVICE_SEARCH {
		let identity: PeerIdentity = device(&format!("dev-{n}"))?;
		let id: String = format!("home-{n}");
		assert_eq!(post(rig.state, &identity, &id).await?, StatusCode::OK, "{id}");
		if rig.home.took()?.contains(&id) {
			return Ok(identity);
		}
	}
	return Err(format!("no device of {DEVICE_SEARCH} picks {HOME}"));
}

struct Rig {
	home: Backend,
	survivor: Backend,
	state: &'static ProxyState,
	device: PeerIdentity,
}

async fn rig(failover: FailoverMode) -> Result<Rig, String> {
	install_crypto();
	let home: Backend = Backend::start().await?;
	let survivor: Backend = Backend::start().await?;
	let state: &'static ProxyState = state(&home, &survivor, failover)?;
	let mut rig: Rig = Rig { home, survivor, state, device: device("unset")? };
	rig.device = device_homed_on_home(&rig).await?;
	return Ok(rig);
}

// What the pinned device's POSTs did after its home died.
struct Outage {
	// POSTs that failed before the first one reached the survivor (all of MOVE_BUDGET if none did).
	failed_first: u32,
	// Of the N POSTs sent after that, the ids the proxy answered 200, and every other status it gave.
	answered: Vec<String>,
	refused: Vec<StatusCode>,
}

async fn kill_home(rig: &Rig, tag: &str) -> Result<Outage, String> {
	rig.home.kill();
	let mut failed_first: u32 = 0;
	while failed_first < MOVE_BUDGET {
		if post(rig.state, &rig.device, &format!("{tag}-move-{failed_first}")).await? == StatusCode::OK {
			break;
		}
		failed_first += 1;
	}
	let mut answered: Vec<String> = Vec::new();
	let mut refused: Vec<StatusCode> = Vec::new();
	for n in 0..N {
		let id: String = format!("{tag}-after-{n}");
		match post(rig.state, &rig.device, &id).await? {
			StatusCode::OK => answered.push(id),
			status => refused.push(status),
		}
	}
	return Ok(Outage { failed_first, answered, refused });
}

fn sent_after(tag: &str) -> Vec<String> {
	return (0..N).map(|n| format!("{tag}-after-{n}")).collect();
}

// The survivor took exactly `ids` of this tag's run, in order, and the dead home took none of them.
fn assert_took_exactly(backend: &Backend, tag: &str, ids: &[String]) -> Result<(), String> {
	let took: Vec<String> = backend.took()?.into_iter().filter(|id| id.starts_with(&format!("{tag}-after-"))).collect();
	assert_eq!(took, ids, "{tag}: what the backend took");
	return Ok(());
}

// The pinned caller: its home dies. Reselect moves it after at most FAILURE_THRESHOLD failures and then every POST
// reaches the survivor; pinned (the old behaviour) fails every POST and the survivor sees none.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_pinned_to_a_dead_backend_reaches_the_survivor_once_its_circuit_opens() -> Result<(), String> {
	let reselect: Rig = rig(FailoverMode::Reselect).await?;
	let moved: Outage = kill_home(&reselect, "reselect").await?;
	assert_eq!(reselect.state.circuit_breakers.state(HOME), CircuitState::Open, "the dead home's circuit opened");
	// Analytic: each POST to the dead home is one breaker failure, so the circuit opens on the threshold-th.
	assert_eq!(moved.failed_first, FAILURE_THRESHOLD, "failures before the move");
	assert_eq!(moved.answered, sent_after("reselect"), "every POST after the move is answered");
	assert!(moved.refused.is_empty(), "reselect refused {:?}", moved.refused);
	assert_took_exactly(&reselect.survivor, "reselect", &sent_after("reselect"))?;

	let pinned: Rig = rig(FailoverMode::Pinned).await?;
	let stuck: Outage = kill_home(&pinned, "pinned").await?;
	assert_eq!(pinned.state.circuit_breakers.state(HOME), CircuitState::Open, "control: the circuit opened here too");
	assert_eq!(stuck.failed_first, MOVE_BUDGET, "pinned: no POST reached the survivor");
	assert!(stuck.answered.is_empty(), "pinned: {} POSTs answered", stuck.answered.len());
	let spent: Vec<StatusCode> = vec![StatusCode::BAD_GATEWAY; usize::try_from(N).context("N")?];
	assert_eq!(stuck.refused, spent, "pinned: the open circuit spends the one attempt");
	assert_took_exactly(&pinned.survivor, "pinned", &[])?;
	return Ok(());
}

// Recovery: the restarted home takes its caller back once `recovery_timeout` has passed, and the survivor takes
// none of the caller's POSTs from then on. Both modes recover; only reselect served the outage.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_backend_takes_its_caller_back_after_the_recovery_timeout() -> Result<(), String> {
	for (failover, tag) in [(FailoverMode::Reselect, "reselect"), (FailoverMode::Pinned, "pinned")] {
		let mut rig: Rig = rig(failover).await?;
		let _outage: Outage = kill_home(&rig, tag).await?;
		rig.home.restart()?;
		sleep(PAST_RECOVERY).await;
		let back: String = format!("{tag}-back");
		let mut answered: Vec<String> = Vec::new();
		for n in 0..N {
			let id: String = format!("{back}-after-{n}");
			if post(rig.state, &rig.device, &id).await? == StatusCode::OK {
				answered.push(id);
			}
		}
		assert_eq!(answered, sent_after(&back), "{tag}: every POST after the restart is answered");
		assert_took_exactly(&rig.home, &back, &sent_after(&back))?;
		assert_took_exactly(&rig.survivor, &back, &[])?;
		assert_eq!(rig.state.circuit_breakers.state(HOME), CircuitState::Closed, "{tag}: the probe closed the circuit");
	}
	return Ok(());
}

// No resend: a home answering 503 sees each POST once, and the survivor never sees one the home answered. Once
// the 503s open the circuit, reselect sends the next POSTs to the survivor, and the home sees none of those.
#[tokio::test(flavor = "multi_thread")]
async fn a_backend_that_answered_503_saw_the_post_once_and_no_other_backend_saw_it() -> Result<(), String> {
	for failover in [FailoverMode::Reselect, FailoverMode::Pinned] {
		let rig: Rig = rig(failover).await?;
		rig.home.status.store(StatusCode::SERVICE_UNAVAILABLE.as_u16(), Ordering::SeqCst);
		let tag: String = format!("503-{failover:?}");
		let mut answers: Vec<StatusCode> = Vec::new();
		for n in 0..FAILURE_THRESHOLD + N {
			answers.push(post(rig.state, &rig.device, &format!("{tag}-after-{n}")).await?);
		}
		let ids: Vec<String> = (0..FAILURE_THRESHOLD + N).map(|n| format!("{tag}-after-{n}")).collect();
		let (refused, rest) = ids.split_at(usize::try_from(FAILURE_THRESHOLD).context("threshold")?);
		assert_took_exactly(&rig.home, &tag, refused)?;
		let on_survivor: &[String] = if failover == FailoverMode::Reselect { rest } else { &[] };
		assert_took_exactly(&rig.survivor, &tag, on_survivor)?;
		let first: &[StatusCode] = answers.get(..refused.len()).context("first answers")?;
		assert!(first.iter().all(|s| *s == StatusCode::SERVICE_UNAVAILABLE), "{tag}: the home's own 503s: {first:?}");
		let later_ok: usize = answers.iter().skip(refused.len()).filter(|s| **s == StatusCode::OK).count();
		assert_eq!(later_ok, on_survivor.len(), "{tag}: POSTs answered once the circuit opened");
	}
	return Ok(());
}
