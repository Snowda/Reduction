// Traffic splits through a live proxy: mTLS devices with a `uid`, the raw and hyper planes, scripted TLS
// backends that name their variant, and a routing reload published while a request is in flight.

mod support;

use std::future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use ahash::AHashMap;
use arrayvec::ArrayString;
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, CertifiedKey, DnType, DnValue, IsCa, Issuer, KeyPair, SanType};
use reduction::acl::AccessControl;
use reduction::balancer::BackendPool;
use reduction::config::{
	ConfigDuration,
	BackendConfig, BackendProtocol, CircuitBreakerConfig, ClientAuthPolicy, MAX_BACKEND_ID_LEN, RetryConfig, RouteConfig,
	SplitTarget, Stickiness, TimeoutConfig, TransportKind,
};
use reduction::proxy::handler::{ProxyState, ReloadableState, TestProxyStateParams};
use reduction::proxy::router::Router;
use reduction::proxy::server::serve;
use reduction::tls::identity::UID_OID_ARCS;
use reduction::transport::listener::Listener;
use reduction::transport::tcp::TcpListener as TlsListener;
use reduction::tunnel::revocation::RevocationSet;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::server::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::support::Context;

const HTTP1: &[u8] = b"http/1.1";
const READ_CHUNK: usize = 4096;
const MAX_FIELDS: usize = 64;
const STABLE: &str = "stable";
const CANARY: &str = "canary";
const BACKEND_HOST: &str = "split.internal";
const LOOPBACK_ANY: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
// How long `/slow` holds its reply: long enough to publish a reload while the request is in flight.
const SLOW_REPLY: Duration = Duration::from_millis(600);
const HIT_POLL: Duration = Duration::from_millis(5);
const RETRY_DELAY_MS: u64 = 10;
// Three retries: four attempts, more than the canary has members, so a retry would reach stable if it could.
const MAX_RETRIES: u32 = 3;
// Devices per check, and the 4-sigma binomial band for a share.
const LANE_DEVICES: u32 = 32;
const RETRY_DEVICES: u32 = 32;
const RELOAD_DEVICES: u32 = 200;
const SIGMAS: f64 = 4.0;
const MINORITY_SHARE: f64 = 0.1;
const STATUS_OK: u16 = 200;
const STATUS_UNAVAILABLE: u16 = 503;

// A CA that signs the proxy's server leaf and one `uid` leaf per device.
struct Pki {
	ca: CertifiedKey<KeyPair>,
	roots: Arc<RootCertStore>,
}

impl Pki {
	fn new() -> Result<Self, String> {
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		let key: KeyPair = KeyPair::generate().context("CA key")?;
		let mut params: CertificateParams = name_params("Split Test CA")?;
		params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		let cert: rcgen::Certificate = params.self_signed(&key).context("self-sign CA")?;
		let mut roots: RootCertStore = RootCertStore::empty();
		roots.add(cert.der().clone()).context("trust CA")?;
		return Ok(Self { ca: CertifiedKey { cert, signing_key: key }, roots: Arc::new(roots) });
	}

	fn sign(&self, params: &CertificateParams) -> Result<CertifiedKey<KeyPair>, String> {
		let key: KeyPair = KeyPair::generate().context("leaf key")?;
		let issuer: Issuer<'_, &KeyPair> = Issuer::from_ca_cert_der(self.ca.cert.der(), &self.ca.signing_key).context("issuer")?;
		let cert: rcgen::Certificate = params.signed_by(&key, &issuer).context("sign leaf")?;
		return Ok(CertifiedKey { cert, signing_key: key });
	}

	// A server leaf from this CA for the DNS name `host`.
	fn server_leaf(&self, host: &str) -> Result<CertifiedKey<KeyPair>, String> {
		let mut params: CertificateParams = name_params(host)?;
		params.subject_alt_names = vec![SanType::DnsName(Ia5String::try_from(host).context("SAN")?)];
		return self.sign(&params);
	}

	// A backend: the proxy checks it by the backend's `host`, and it asks for no client certificate.
	fn backend_config(&self) -> Result<Arc<ServerConfig>, String> {
		let leaf: CertifiedKey<KeyPair> = self.server_leaf(BACKEND_HOST)?;
		let mut config: ServerConfig = ServerConfig::builder()
			.with_no_client_auth()
			.with_single_cert(vec![leaf.cert.der().clone()], pkcs8(&leaf.signing_key))
			.context("backend server config")?;
		config.alpn_protocols = vec![HTTP1.to_vec()];
		return Ok(Arc::new(config));
	}

	// The proxy's upstream client: it trusts this CA and presents no certificate.
	fn upstream_config(&self) -> Arc<ClientConfig> {
		let mut config: ClientConfig =
			ClientConfig::builder().with_root_certificates(Arc::clone(&self.roots)).with_no_client_auth();
		config.alpn_protocols = vec![HTTP1.to_vec()];
		return Arc::new(config);
	}

	// The proxy's listener: a localhost leaf, and a client certificate from this CA required.
	fn proxy_config(&self) -> Result<Arc<ServerConfig>, String> {
		let leaf: CertifiedKey<KeyPair> = self.server_leaf("localhost")?;
		let verifier = WebPkiClientVerifier::builder(Arc::clone(&self.roots)).build().context("client verifier")?;
		let mut config: ServerConfig = ServerConfig::builder()
			.with_client_cert_verifier(verifier)
			.with_single_cert(vec![leaf.cert.der().clone()], pkcs8(&leaf.signing_key))
			.context("proxy server config")?;
		config.alpn_protocols = vec![HTTP1.to_vec()];
		return Ok(Arc::new(config));
	}

	// Device `n`: a leaf whose `uid` is its device id, as CAS issues it.
	fn device(&self, n: u32) -> Result<Arc<ClientConfig>, String> {
		let uid: String = format!("dev-{n:04}");
		let mut params: CertificateParams = name_params(&uid)?;
		params.distinguished_name.push(DnType::CustomDnType(UID_OID_ARCS.to_vec()), DnValue::Utf8String(uid));
		let leaf: CertifiedKey<KeyPair> = self.sign(&params)?;
		let mut config: ClientConfig = ClientConfig::builder()
			.with_root_certificates(Arc::clone(&self.roots))
			.with_client_auth_cert(vec![leaf.cert.der().clone()], pkcs8(&leaf.signing_key))
			.context("device client config")?;
		config.alpn_protocols = vec![HTTP1.to_vec()];
		return Ok(Arc::new(config));
	}
}

fn name_params(cn: &str) -> Result<CertificateParams, String> {
	let mut params: CertificateParams = CertificateParams::new(vec![]).context("cert params")?;
	params.distinguished_name.push(DnType::CommonName, DnValue::Utf8String(cn.to_owned()));
	return Ok(params);
}

fn pkcs8(key: &KeyPair) -> PrivateKeyDer<'static> {
	return PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
}

// A TLS HTTP/1.1 backend that answers each request with `status` and names its variant in `x-variant` and the
// body. `/slow` holds the reply for SLOW_REPLY. `hits` counts the requests it got.
struct Backend {
	addr: SocketAddr,
	hits: Arc<AtomicU32>,
}

async fn spawn_backend(pki: &Pki, variant: &'static str, status: u16) -> Result<Backend, String> {
	let acceptor: TlsAcceptor = TlsAcceptor::from(pki.backend_config()?);
	let listener: TcpListener = TcpListener::bind(LOOPBACK_ANY).await.context("bind backend")?;
	let addr: SocketAddr = listener.local_addr().context("backend address")?;
	let hits: Arc<AtomicU32> = Arc::new(AtomicU32::new(0));
	let counted: Arc<AtomicU32> = Arc::clone(&hits);
	tokio::spawn(async move {
		while let Ok((tcp, _)) = listener.accept().await {
			let acceptor: TlsAcceptor = acceptor.clone();
			let counted: Arc<AtomicU32> = Arc::clone(&counted);
			tokio::spawn(async move {
				if let Ok(tls) = acceptor.accept(tcp).await {
					answer(tls, variant, status, &counted).await;
				}
			});
		}
	});
	return Ok(Backend { addr, hits });
}

// Answer GET heads on one keep-alive connection until the proxy closes it.
async fn answer(mut tls: TlsStream<TcpStream>, variant: &str, status: u16, hits: &AtomicU32) {
	let reason: &str = if status == STATUS_OK { "OK" } else { "Service Unavailable" };
	let reply: String = format!("HTTP/1.1 {status} {reason}\r\ncontent-length: {}\r\nx-variant: {variant}\r\n\r\n{variant}", variant.len());
	let mut buf: Vec<u8> = Vec::new();
	loop {
		let Some(end) = find(&buf, b"\r\n\r\n") else {
			let mut chunk: [u8; READ_CHUNK] = [0; READ_CHUNK];
			match tls.read(&mut chunk).await {
				Ok(0) | Err(_) => return,
				Ok(n) => buf.extend_from_slice(&chunk[..n]),
			}
			continue;
		};
		let is_slow: bool = buf.starts_with(b"GET /slow ");
		buf.drain(..end + 4);
		hits.fetch_add(1, Ordering::SeqCst);
		if is_slow {
			sleep(SLOW_REPLY).await;
		}
		if tls.write_all(reply.as_bytes()).await.is_err() || tls.flush().await.is_err() {
			return;
		}
	}
}

fn pool_id(id: &str) -> Result<ArrayString<MAX_BACKEND_ID_LEN>, String> {
	return ArrayString::from(id).context(id);
}

// Each pool by name, its members named `<pool>-<index>`.
fn pools(members: &[(&str, &[&Backend])]) -> Result<AHashMap<ArrayString<MAX_BACKEND_ID_LEN>, BackendPool>, String> {
	return members
		.iter()
		.map(|(pool, backends)| -> Result<(ArrayString<MAX_BACKEND_ID_LEN>, BackendPool), String> {
			let configs: Vec<BackendConfig> = backends
				.iter()
				.enumerate()
				.map(|(i, backend)| -> Result<BackendConfig, String> {
					return BackendConfig::new(&format!("{pool}-{i}"), backend.addr, 1.0, TransportKind::Tcp)
						.context("backend")?
						.with_protocol(BackendProtocol::Http1)
						.with_host(BACKEND_HOST)
						.context("host");
				})
				.collect::<Result<Vec<BackendConfig>, String>>()?;
			return Ok((pool_id(pool)?, BackendPool::new(configs).context("backend pool")?));
		})
		.collect();
}

// `/` split over stable and canary with these weights, or, with no weights, a plain route to `plain`.
fn route(weights: Option<(f64, f64)>, plain: &str) -> Result<RouteConfig, String> {
	let split: Vec<SplitTarget> = match weights {
		Some((stable, canary)) => vec![
			SplitTarget { backend_id: pool_id(STABLE)?, weight: stable },
			SplitTarget { backend_id: pool_id(CANARY)?, weight: canary },
		],
		None => Vec::new(),
	};
	return Ok(RouteConfig {
		path_prefix: ArrayString::from("/").context("prefix")?,
		backend_id: if split.is_empty() { Some(pool_id(plain)?) } else { None },
		timeout: None,
		is_wakeable: false,
		stickiness: Stickiness::Identity,
		allows_spill_on_exhaustion: false,
		split,
	});
}

fn reloadable(route: RouteConfig, members: &[(&str, &[&Backend])]) -> Result<ReloadableState, String> {
	return Ok(ReloadableState {
		router: Router::new(&[route]),
		backend_pools: pools(members)?,
		acl: AccessControl::new(vec![], vec![]),
	});
}

// A proxy over the routing state on `routes`, reading `[listen]` client certificates from `pki`.
struct Proxy {
	addr: SocketAddr,
	state: &'static ProxyState,
	server: JoinHandle<io::Result<()>>,
}

async fn start_proxy(pki: &Pki, routes: watch::Receiver<ReloadableState>) -> Result<Proxy, String> {
	let pinned: ReloadableState = ReloadableState {
		router: Router::new(&[]),
		backend_pools: AHashMap::default(),
		acl: AccessControl::new(vec![], vec![]),
	};
	let state: &'static ProxyState = ProxyState::for_test(TestProxyStateParams {
		client_auth: ClientAuthPolicy::Required,
		reloadable_rx: Some(routes),
		// A canary that answers 503 must stay in rotation, so each request shows where its retries went.
		circuit_breaker_config: CircuitBreakerConfig { failure_threshold: NonZeroU32::MAX, ..CircuitBreakerConfig::default() },
		retry_config: RetryConfig {
			max_retries: MAX_RETRIES,
			base_delay: ConfigDuration::from_millis(RETRY_DELAY_MS),
			max_delay: ConfigDuration::from_millis(RETRY_DELAY_MS),
			jitter: ConfigDuration::ZERO,
		},
		..TestProxyStateParams::new(pinned, RevocationSet::default(), pki.upstream_config(), TimeoutConfig::default())
	})
	.context("ProxyState::for_test")?;
	let listener: TlsListener = TlsListener::bind(LOOPBACK_ANY, pki.proxy_config()?, None).await.context("bind proxy")?;
	let addr: SocketAddr = Listener::local_addr(&listener).context("proxy address")?;
	let server: JoinHandle<io::Result<()>> = tokio::spawn(serve(listener, state, None, future::pending()));
	return Ok(Proxy { addr, state, server });
}

struct Reply {
	status: u16,
	variant: String,
}

// One request on a fresh connection as `device`; the reply's status and the variant that served it.
async fn send(proxy: SocketAddr, device: &Arc<ClientConfig>, request: &[u8]) -> Result<Reply, String> {
	let tcp: TcpStream = TcpStream::connect(proxy).await.context("connect proxy")?;
	let name: ServerName<'static> = ServerName::try_from("localhost").context("server name")?;
	let mut tls = TlsConnector::from(Arc::clone(device)).connect(name, tcp).await.context("device TLS")?;
	tls.write_all(request).await.context("send request")?;
	tls.flush().await.context("flush request")?;
	let mut bytes: Vec<u8> = Vec::new();
	let reply: Reply = loop {
		if let Some(reply) = parse_reply(&bytes)? {
			break reply;
		}
		let mut chunk: [u8; READ_CHUNK] = [0; READ_CHUNK];
		match timeout(EXCHANGE_TIMEOUT, tls.read(&mut chunk)).await.context("reply")? {
			Ok(0) | Err(_) => return Err(format!("connection ended before a whole reply: {:?}", String::from_utf8_lossy(&bytes))),
			Ok(n) => bytes.extend_from_slice(&chunk[..n]),
		}
	};
	return Ok(reply);
}

// A whole reply at the front of `bytes`, or None while its head or body is short.
fn parse_reply(bytes: &[u8]) -> Result<Option<Reply>, String> {
	let mut fields: [httparse::Header<'_>; MAX_FIELDS] = [httparse::EMPTY_HEADER; MAX_FIELDS];
	let mut res: httparse::Response<'_, '_> = httparse::Response::new(&mut fields);
	let httparse::Status::Complete(head_len) = res.parse(bytes).context("reply head")? else {
		return Ok(None);
	};
	let field = |name: &str| -> Option<String> {
		return res.headers.iter().find(|f| f.name.eq_ignore_ascii_case(name)).map(|f| String::from_utf8_lossy(f.value).into_owned());
	};
	let body_len: usize = field("content-length").context("content-length")?.parse().context("length")?;
	if bytes.len() < head_len + body_len {
		return Ok(None);
	}
	return Ok(Some(Reply {
		status: res.code.context("status")?,
		variant: field("x-variant").unwrap_or_default(),
	}));
}

const ORIGIN_FORM: &[u8] = b"GET /x HTTP/1.1\r\nHost: front\r\nConnection: close\r\n\r\n";
// Absolute form: the raw plane hands it to hyper untouched.
const ABSOLUTE_FORM: &[u8] = b"GET http://front/x HTTP/1.1\r\nHost: front\r\nConnection: close\r\n\r\n";
const SLOW: &[u8] = b"GET /slow HTTP/1.1\r\nHost: front\r\nConnection: close\r\n\r\n";

fn band(p: f64, trials: u32) -> f64 {
	return SIGMAS * (p * (1.0 - p) / f64::from(trials)).sqrt();
}

// Check 8: each device sends one request the raw plane serves and one it hands to hyper. Both land on the same
// variant for every device, both variants serve someone, and both planes pooled an upstream connection, so
// each lane really ran.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "live proxy with mTLS devices and TLS backends")]
async fn both_lanes_send_each_device_to_one_variant() -> Result<(), String> {
	let pki: Pki = Pki::new()?;
	let stable: Backend = spawn_backend(&pki, STABLE, STATUS_OK).await?;
	let canary: Backend = spawn_backend(&pki, CANARY, STATUS_OK).await?;
	let (_routes_tx, routes) = watch::channel(reloadable(route(Some((1.0, 1.0)), STABLE)?, &[(STABLE, &[&stable]), (CANARY, &[&canary])])?);
	let proxy: Proxy = start_proxy(&pki, routes).await?;
	let mut on_canary: u32 = 0;
	for n in 0..LANE_DEVICES {
		let device: Arc<ClientConfig> = pki.device(n)?;
		let raw: Reply = send(proxy.addr, &device, ORIGIN_FORM).await.map_err(|err| format!("device {n} raw: {err}"))?;
		let handed: Reply = send(proxy.addr, &device, ABSOLUTE_FORM).await.map_err(|err| format!("device {n} hyper: {err}"))?;
		assert_eq!((raw.status, handed.status), (STATUS_OK, STATUS_OK), "device {n}");
		assert_eq!(raw.variant, handed.variant, "device {n}: the two lanes chose different variants");
		on_canary += u32::from(raw.variant == CANARY);
	}
	assert!(on_canary > 0 && on_canary < LANE_DEVICES, "control: a 50/50 split puts devices on both variants, got {on_canary}");
	let raw_conns: usize = [stable.addr, canary.addr].iter().map(|addr| proxy.state.conn_pool.pooled_raw_h1_conns(addr)).sum();
	let hyper_conns: usize = [stable.addr, canary.addr].iter().map(|addr| proxy.state.conn_pool.pooled_h1_conns(addr)).sum();
	assert!(raw_conns > 0 && hyper_conns > 0, "both planes carried requests: raw {raw_conns}, hyper {hyper_conns}");
	proxy.server.abort();
	return Ok(());
}

// The hits on each backend while `request` runs as `device`.
async fn hits_during(
	proxy: SocketAddr,
	device: &Arc<ClientConfig>,
	backends: &[&Backend],
) -> Result<(Reply, Vec<u32>), String> {
	let before: Vec<u32> = backends.iter().map(|b| b.hits.load(Ordering::SeqCst)).collect();
	let reply: Reply = send(proxy, device, ORIGIN_FORM).await?;
	let after: Vec<u32> = backends.iter().zip(before).map(|(b, was)| b.hits.load(Ordering::SeqCst) - was).collect();
	return Ok((reply, after));
}

// Check 9: both canary members answer 503. A device on the canary gets 503 after its retries, and no attempt
// of its reaches stable. The control puts the same three backends in one plain pool: there a retry does
// leave a failing member for stable, so the test can see a crossing.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "live proxy with mTLS devices and TLS backends")]
async fn retries_never_leave_the_variant() -> Result<(), String> {
	let pki: Pki = Pki::new()?;
	let stable: Backend = spawn_backend(&pki, STABLE, STATUS_OK).await?;
	let canary_a: Backend = spawn_backend(&pki, CANARY, STATUS_UNAVAILABLE).await?;
	let canary_b: Backend = spawn_backend(&pki, CANARY, STATUS_UNAVAILABLE).await?;
	let all: [&Backend; 3] = [&stable, &canary_a, &canary_b];
	let devices: Vec<Arc<ClientConfig>> = (0..RETRY_DEVICES).map(|n| pki.device(n)).collect::<Result<Vec<Arc<ClientConfig>>, String>>()?;

	let split: ReloadableState = reloadable(route(Some((1.0, 1.0)), STABLE)?, &[(STABLE, &[&stable]), (CANARY, &[&canary_a, &canary_b])])?;
	let (_split_tx, split_rx) = watch::channel(split);
	let proxy: Proxy = start_proxy(&pki, split_rx).await?;
	let mut refused: u32 = 0;
	for (n, device) in devices.iter().enumerate() {
		let (reply, hits): (Reply, Vec<u32>) = hits_during(proxy.addr, device, &all).await.map_err(|err| format!("device {n}: {err}"))?;
		if reply.status == STATUS_UNAVAILABLE {
			assert_eq!(hits[0], 0, "device {n}: a canary request reached stable");
			assert!(hits[1] + hits[2] > 1, "device {n}: the canary request was retried, {hits:?}");
			refused += 1;
		} else {
			assert_eq!((reply.status, reply.variant.as_str(), hits[1] + hits[2]), (STATUS_OK, STABLE, 0), "device {n}");
		}
	}
	assert!(refused > 0 && refused < RETRY_DEVICES, "control: devices landed on both variants, {refused} refused");
	proxy.server.abort();

	let mixed: ReloadableState = reloadable(route(None, "mixed")?, &[("mixed", &all)])?;
	let (_mixed_tx, mixed_rx) = watch::channel(mixed);
	let control: Proxy = start_proxy(&pki, mixed_rx).await?;
	let mut crossed: u32 = 0;
	for (n, device) in devices.iter().enumerate() {
		let (reply, hits): (Reply, Vec<u32>) = hits_during(control.addr, device, &all).await.map_err(|err| format!("device {n}: {err}"))?;
		crossed += u32::from(reply.status == STATUS_OK && hits[0] > 0 && hits[1] + hits[2] > 0);
	}
	assert!(crossed > 0, "control: in one plain pool a retry moves from a failing member to stable");
	control.server.abort();
	return Ok(());
}

// The indices of the devices that land on the canary, lowest first.
async fn canary_devices(proxy: SocketAddr, devices: &[Arc<ClientConfig>]) -> Result<Vec<usize>, String> {
	let mut on_canary: Vec<usize> = Vec::with_capacity(devices.len());
	for (n, device) in devices.iter().enumerate() {
		let reply: Reply = send(proxy, device, ORIGIN_FORM).await.map_err(|err| format!("device {n}: {err}"))?;
		assert_eq!(reply.status, STATUS_OK, "device {n}");
		if reply.variant == CANARY {
			on_canary.push(n);
		}
	}
	return Ok(on_canary);
}

fn share(on_canary: &[usize]) -> Result<f64, String> {
	let hits: u32 = u32::try_from(on_canary.len()).context("count")?;
	return Ok(f64::from(hits) / f64::from(RELOAD_DEVICES));
}

// Check 10: a reload from 90/10 to 10/90 inverts the canary share with no restart. A request in flight across
// the reload still completes. Rendezvous only adds devices to the variant whose weight grew, so every device
// on the canary before is on it after.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "live proxy with mTLS devices and TLS backends")]
async fn a_live_reload_inverts_the_share_and_keeps_requests_in_flight() -> Result<(), String> {
	let pki: Pki = Pki::new()?;
	let stable: Backend = spawn_backend(&pki, STABLE, STATUS_OK).await?;
	let canary: Backend = spawn_backend(&pki, CANARY, STATUS_OK).await?;
	let members: [(&str, &[&Backend]); 2] = [(STABLE, &[&stable]), (CANARY, &[&canary])];
	let (routes_tx, routes) = watch::channel(reloadable(route(Some((90.0, 10.0)), STABLE)?, &members)?);
	let proxy: Proxy = start_proxy(&pki, routes).await?;
	let devices: Vec<Arc<ClientConfig>> = (0..RELOAD_DEVICES).map(|n| pki.device(n)).collect::<Result<Vec<Arc<ClientConfig>>, String>>()?;

	let before: Vec<usize> = canary_devices(proxy.addr, &devices).await?;
	let before_share: f64 = share(&before)?;
	assert!((before_share - MINORITY_SHARE).abs() <= band(MINORITY_SHARE, RELOAD_DEVICES), "90/10: canary share {before_share}");

	let total_hits = || -> u32 { return stable.hits.load(Ordering::SeqCst) + canary.hits.load(Ordering::SeqCst) };
	let hits_before: u32 = total_hits();
	let slow_device: Arc<ClientConfig> = Arc::clone(&devices[0]);
	let addr: SocketAddr = proxy.addr;
	let in_flight: JoinHandle<Result<Reply, String>> = tokio::spawn(async move { return send(addr, &slow_device, SLOW).await });
	let waited: Instant = Instant::now();
	while total_hits() == hits_before {
		assert!(waited.elapsed() < EXCHANGE_TIMEOUT, "the slow request never reached a backend");
		sleep(HIT_POLL).await;
	}
	routes_tx.send(reloadable(route(Some((10.0, 90.0)), STABLE)?, &members)?).map_err(|err| format!("publish reload: {err}"))?;

	let after: Vec<usize> = canary_devices(proxy.addr, &devices).await?;
	let after_share: f64 = share(&after)?;
	let majority: f64 = 1.0 - MINORITY_SHARE;
	assert!((after_share - majority).abs() <= band(majority, RELOAD_DEVICES), "10/90: canary share {after_share}");
	assert!(before.iter().all(|n| after.binary_search(n).is_ok()), "a device left the canary when its weight grew");
	let slow: Reply = in_flight.await.context("in-flight task")??;
	assert_eq!(slow.status, STATUS_OK, "the request in flight across the reload completes");
	proxy.server.abort();
	return Ok(());
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
	return haystack.windows(needle.len()).position(|window| window == needle);
}
