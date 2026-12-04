// Failover under a real backend crash. Each backend is a child process of this test binary (it re-runs itself on
// `failover_backend_process`), so a kill is a real crash: no QUIC close, no stream reset. Three backends carry 16
// peers under paced load through UDP ingress, TCP ingress or the raw relay. The test kills the backend with the
// most peers, restarts it on the same port, and reads the record of what each process took. `failover = "pinned"`
// is the same run with the exclusion off.

mod support;

use std::collections::BTreeSet;
use std::env;
use std::io::{self, Write as IoWrite};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::num::{NonZeroU32, NonZeroU64};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ahash::{AHashMap, AHashSet};
use arrayvec::ArrayString;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
	ClientConfig as QuinnClientConfig, Connection, Endpoint, Incoming, RecvStream, SendStream,
	ServerConfig as QuinnServerConfig, TransportConfig, VarInt,
};
use reduction::acl::AccessControl;
use reduction::balancer::{BackendPool, MemberSet};
use reduction::balancer::admit::no_pressure;
use reduction::circuit::{CircuitBreakers, CircuitState};
use reduction::config::{
	ConfigDuration, NonZeroDuration,
	BackendConfig, CircuitBreakerConfig, FailoverMode, IngressConfig, IngressProtocol, MAX_BACKEND_ID_LEN,
	RawRelayAnnounce, RawRelayAuthzEntry, RawRelayConfig, RawRelayKey, RawRelayPoolConfig, ReductionConfig, RetryConfig,
	TimeoutConfig, TransportKind,
};
use reduction::health::HealthState;
use reduction::ingress::protocol::{self, Envelope};
use reduction::ingress::tcp::{self, TcpDropReason, TcpIngressCounters, TcpIngressParams};
use reduction::ingress::udp::{self, DropReason, IngressCounters, UdpIngressParams, WriterDrain};
use reduction::proxy::handler::{ProxyState, ReloadableState, TestProxyStateParams};
use reduction::proxy::raw_relay::accounting::RawDropReason;
use reduction::proxy::raw_relay::{RawRelay, RawRelayParams, run_raw_relay_handler};
use reduction::proxy::{ConnPool, RawRelayAuthz, Router};
use reduction::tls::PeerIdentity;
use reduction::tls::identity::{IdentitySource, SPKI_SHA256_LEN};
use reduction::transport::quic::{QuicStream, StreamType};
use reduction::tunnel::revocation::RevocationSet;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, interval, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::support::Context;

const HELPER_TEST: &str = "failover_backend_process";
const PORT_PREFIX: &str = "PORT ";
const DELIVERED_PREFIX: &str = "DELIVERED ";
const FREEZE: &str = "freeze";

const BACKEND_IDS: [&str; 3] = ["consumption-a", "consumption-b", "consumption-c"];
const PEERS: u8 = 16;
const FIRST_PEER_OCTET: u8 = 10;

const UDP_ROUND: Duration = Duration::from_millis(10);
const TCP_ROUND: Duration = Duration::from_millis(40);
const TCP_CONNECTION_LIMIT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(20);
// A start of three processes, or a TCP round through a dying backend, on a loaded machine.
const WAIT: Duration = Duration::from_secs(30);
// Detection is the 5 s QUIC idle limit plus a dial; a slow machine gets the rest.
const MOVE_LIMIT: Duration = Duration::from_secs(20);
const SETTLE: Duration = Duration::from_millis(500);
const OUTAGE_HOLD: Duration = Duration::from_secs(1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

const FAILURE_THRESHOLD: u32 = 2;
const RECOVERY_SECS: u64 = 2;
const HALF_OPEN_PROBES: u32 = 2;
const STALL_LIMIT_MS: u64 = 400;
// The stalled run never reaches a probe: the frozen backend's small window would take one and fake a recovery.
const STALL_RECOVERY_SECS: u64 = 600;
const FROZEN_WINDOW_BYTES: u32 = 16 * 1024;
// Zero in the start line: keep quinn's stream window.
const DEFAULT_WINDOW: u32 = 0;
// Over a frozen backend's windows, so the relay's write blocks past the stall limit.
const STALL_FLOOD_BYTES: usize = 2 * 1024 * 1024;
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;
const REPLY_READ_BYTES: usize = 8192;

const RAW_POOL: &str = "consumption-fleet";
const RELAY_ID: &str = "reduction-relay";
const RAW_MAX_CONCURRENT: u32 = 64;
const RAW_CHANNEL_DEPTH: usize = 64;
// Past the 5 s QUIC idle limit, so a stream on a dead backend ends as a transport error and not as an idle end.
const RAW_IDLE: Duration = Duration::from_secs(30);
const RAW_SWEEP: Duration = Duration::from_secs(60);
const REQUEST_SECS: u64 = 30;
const RESPONSE_IDLE_SECS: u64 = 60;

fn install_provider() {
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

// Accept any server certificate: each restart mints a new one, and the trust here is the loopback boundary.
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
		return vec![
			rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
			rustls::SignatureScheme::RSA_PSS_SHA256,
		];
	}
}

fn client_config() -> Arc<rustls::ClientConfig> {
	install_provider();
	return Arc::new(
		rustls::ClientConfig::builder()
			.dangerous()
			.with_custom_certificate_verifier(Arc::new(NoVerify))
			.with_no_client_auth(),
	);
}

fn quic_server_endpoint(port: u16, window_bytes: Option<u32>) -> Result<Endpoint, String> {
	install_provider();
	let key = rcgen::KeyPair::generate().context("server key")?;
	let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).context("server cert params")?;
	params.subject_alt_names = vec![rcgen::SanType::IpAddress(IpAddr::from([127, 0, 0, 1]))];
	let cert = params.self_signed(&key).context("self-sign server cert")?;
	let cert_der: CertificateDer<'static> = cert.der().clone();
	let key_der: PrivatePkcs8KeyDer<'static> = PrivatePkcs8KeyDer::from(key.serialize_der());
	let server_tls = rustls::ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![cert_der], PrivateKeyDer::Pkcs8(key_der))
		.context("server TLS config")?;
	let quic_crypto = QuicServerConfig::try_from(Arc::new(server_tls)).context("QUIC server crypto")?;
	let mut server_config: QuinnServerConfig = QuinnServerConfig::with_crypto(Arc::new(quic_crypto));
	if let Some(window_bytes) = window_bytes {
		let mut transport: TransportConfig = TransportConfig::default();
		transport.stream_receive_window(VarInt::from_u32(window_bytes));
		server_config.transport_config(Arc::new(transport));
	}
	return Endpoint::server(server_config, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
		.context("QUIC server endpoint");
}

// The child's only output: one line per delivered payload, read by the parent from the pipe.
fn report_delivered(payloads: impl Iterator<Item = Vec<u8>>) {
	let text: String = payloads
		.map(|payload| format!("{DELIVERED_PREFIX}{}\n", String::from_utf8_lossy(&payload)))
		.collect();
	let mut stdout = io::stdout().lock();
	let _ = stdout.write_all(text.as_bytes());
	let _ = stdout.flush();
}

// A stream on the frozen process stops reading here, for good; quinn's driver still answers the client.
async fn wait_unless_frozen(frozen: &AtomicBool) {
	while frozen.load(Ordering::Relaxed) {
		sleep(POLL).await;
	}
}

async fn serve_raw_bytes(send: &mut SendStream, recv: &mut RecvStream) {
	let Ok(bytes) = recv.read_to_end(MAX_CAPTURE_BYTES).await else {
		return;
	};
	report_delivered(bytes.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).map(<[u8]>::to_vec));
	if send.finish().is_ok() {
		let _ = send.stopped().await;
	}
}

async fn serve_stream(mut send: SendStream, mut recv: RecvStream, frozen: Arc<AtomicBool>) {
	let mut stream_type: [u8; 1] = [0u8; 1];
	if recv.read_exact(&mut stream_type).await.is_err() || stream_type[0] != StreamType::Raw.byte() {
		return;
	}
	if protocol::read_preamble(&mut recv).await.is_err() {
		return;
	}
	loop {
		wait_unless_frozen(&frozen).await;
		match protocol::read_frame(&mut recv).await {
			Ok(Envelope::Batch { datagrams }) => report_delivered(datagrams.into_iter().map(|d| d.payload)),
			Ok(Envelope::Open { .. }) => {
				wait_unless_frozen(&frozen).await;
				return serve_raw_bytes(&mut send, &mut recv).await;
			}
			Ok(_) => {}
			Err(_) => return,
		}
	}
}

async fn serve_connection(incoming: Incoming, frozen: Arc<AtomicBool>) {
	let Ok(connection) = incoming.await else {
		return;
	};
	while let Ok((send, recv)) = connection.accept_bi().await {
		tokio::spawn(serve_stream(send, recv, Arc::clone(&frozen)));
	}
}

// A plain thread: the crate does not enable tokio's stdin.
fn freeze_on_command(frozen: &AtomicBool) {
	io::stdin().lines().map_while(Result::ok).filter(|line| line == FREEZE).for_each(|_| {
		frozen.store(true, Ordering::Relaxed);
	});
}

// Not a test: the backend process the other tests start. The parent's first stdin line is `<port> <window>`,
// so a run with nothing on stdin has nothing to do.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "the backend child process of the failover tests"]
async fn failover_backend_process() -> Result<(), String> {
	let mut start: String = String::new();
	if io::stdin().read_line(&mut start).context("start line")? == 0 {
		return Ok(());
	}
	let (port, window) = start.trim().split_once(' ').context("start line shape")?;
	let port: u16 = port.parse().context("backend port")?;
	let window: Option<u32> = window.parse().ok().filter(|bytes| *bytes != DEFAULT_WINDOW);
	let endpoint: Endpoint = quic_server_endpoint(port, window)?;
	let bound: u16 = endpoint.local_addr().context("endpoint address")?.port();
	let frozen: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
	let command_frozen: Arc<AtomicBool> = Arc::clone(&frozen);
	thread::spawn(move || freeze_on_command(&command_frozen));
	// libtest leaves its "test name ... " on the current line, so the port starts a line of its own.
	let mut stdout = io::stdout().lock();
	write!(stdout, "\n{PORT_PREFIX}{bound}\n").context("announce port")?;
	stdout.flush().context("flush port")?;
	drop(stdout);
	while let Some(incoming) = endpoint.accept().await {
		tokio::spawn(serve_connection(incoming, Arc::clone(&frozen)));
	}
	return Ok(());
}

// One payload's identity, unique across a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Payload {
	peer: u8,
	seq: u64,
}

impl Payload {
	fn text(self) -> String {
		return format!("p{:02}-{:08}", self.peer, self.seq);
	}

	fn parse(text: &str) -> Option<Self> {
		let (peer, seq) = text.strip_prefix('p')?.split_once('-')?;
		return Some(Self { peer: peer.parse().ok()?, seq: seq.parse().ok()? });
	}
}

type Delivered = Arc<Mutex<Vec<Payload>>>;

struct Process {
	child: Child,
	stdin: ChildStdin,
	port: u16,
}

async fn read_port(lines: &mut Lines<BufReader<ChildStdout>>) -> Result<u16, String> {
	while let Some(line) = lines.next_line().await.context("backend stdout")? {
		if let Some(port) = line.strip_prefix(PORT_PREFIX) {
			return port.parse().context("backend port line");
		}
	}
	return Err(String::from("the backend exited before it announced a port"));
}

async fn start_process(port: u16, window: Option<u32>, delivered: &Delivered) -> Result<Process, String> {
	let mut child: Child = Command::new(env::current_exe().context("test binary path")?)
		.args([HELPER_TEST, "--exact", "--ignored", "--nocapture"])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.kill_on_drop(true)
		.spawn()
		.context("spawn backend process")?;
	let mut stdin: ChildStdin = child.stdin.take().context("backend stdin")?;
	let start: String = format!("{port} {}\n", window.unwrap_or(DEFAULT_WINDOW));
	stdin.write_all(start.as_bytes()).await.context("backend start line")?;
	let stdout: ChildStdout = child.stdout.take().context("backend stdout")?;
	let mut lines: Lines<BufReader<ChildStdout>> = BufReader::new(stdout).lines();
	let bound: u16 = timeout(WAIT, read_port(&mut lines)).await.context("backend start")??;
	let delivered: Delivered = Arc::clone(delivered);
	tokio::spawn(async move {
		while let Ok(Some(line)) = lines.next_line().await {
			let parsed: Option<Payload> = line.strip_prefix(DELIVERED_PREFIX).and_then(Payload::parse);
			if let (Some(payload), Ok(mut held)) = (parsed, delivered.lock()) {
				held.push(payload);
			}
		}
	});
	return Ok(Process { child, stdin, port: bound });
}

struct Backend {
	config: BackendConfig,
	process: Process,
	delivered: Delivered,
	window: Option<u32>,
}

impl Backend {
	async fn start(id: &str, window: Option<u32>) -> Result<Self, String> {
		let delivered: Delivered = Arc::new(Mutex::new(Vec::new()));
		let process: Process = start_process(0, window, &delivered).await?;
		let addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), process.port);
		let config: BackendConfig = BackendConfig::new(id, addr, 1.0, TransportKind::Quic).context("backend config")?;
		return Ok(Self { config, process, delivered, window });
	}

	async fn kill(&mut self) -> Result<(), String> {
		return self.process.child.kill().await.context("kill backend");
	}

	async fn restart(&mut self) -> Result<(), String> {
		self.process = start_process(self.process.port, self.window, &self.delivered).await?;
		return Ok(());
	}

	async fn freeze(&mut self) -> Result<(), String> {
		return self.process.stdin.write_all(format!("{FREEZE}\n").as_bytes()).await.context("freeze backend");
	}

	fn payloads(&self) -> Result<Vec<Payload>, String> {
		let held = self.delivered.lock().map_err(|_| String::from("delivered lock poisoned"))?;
		return Ok(held.clone());
	}

	fn landed(&self, peer: u8) -> Result<bool, String> {
		return Ok(self.payloads()?.iter().any(|p| p.peer == peer));
	}
}

const fn peer_ip(peer: u8) -> IpAddr {
	return IpAddr::V4(Ipv4Addr::new(127, 0, 0, FIRST_PEER_OCTET + peer));
}

fn all_peers() -> impl Iterator<Item = u8> {
	return 0..PEERS;
}

fn index_of(backends: &[Backend], id: &ArrayString<MAX_BACKEND_ID_LEN>) -> Result<usize, String> {
	return backends.iter().position(|b| b.config.id == *id).context("backend index");
}

// Each peer's first pick, and the pick the rendezvous ranking gives it with the victim gone.
struct Routes {
	victim: usize,
	homes: Vec<usize>,
	fallbacks: Vec<usize>,
}

impl Routes {
	fn build(backends: &[Backend]) -> Result<Self, String> {
		let pool: BackendPool =
			BackendPool::new(backends.iter().map(|b| b.config.clone()).collect()).context("rendezvous pool")?;
		let health: HealthState = HealthState::new();
		let mut homes: Vec<usize> = Vec::new();
		for peer in all_peers() {
			let picked: &BackendConfig = pool.select(peer_ip(peer), &health).context("home pick")?;
			homes.push(index_of(backends, &picked.id)?);
		}
		let victim: usize = (0..backends.len())
			.max_by_key(|index| homes.iter().filter(|home| **home == *index).count())
			.context("victim pick")?;
		let victim_id: ArrayString<MAX_BACKEND_ID_LEN> = backends.get(victim).context("victim backend")?.config.id;
		let excluded: MemberSet = pool.members_where(|member: &BackendConfig| member.id == victim_id);
		let mut fallbacks: Vec<usize> = Vec::new();
		for peer in all_peers() {
			let picked: &BackendConfig = pool
				.select_with_pressure_excluding(peer_ip(peer), &health, &no_pressure, &excluded)
				.context("fallback pick")?;
			fallbacks.push(index_of(backends, &picked.id)?);
		}
		return Ok(Self { victim, homes, fallbacks });
	}

	fn victim_peers(&self) -> Vec<u8> {
		return all_peers().filter(|peer| self.homes[usize::from(*peer)] == self.victim).collect();
	}

	fn is_victim_peer(&self, peer: u8) -> bool {
		return self.homes[usize::from(peer)] == self.victim;
	}
}

fn circuit_config(failover: FailoverMode, recovery_secs: u64) -> Result<CircuitBreakerConfig, String> {
	return Ok(CircuitBreakerConfig {
		failure_threshold: NonZeroU32::new(FAILURE_THRESHOLD).context("failure threshold")?,
		recovery_timeout: ConfigDuration::from_secs(recovery_secs),
		half_open_max_requests: NonZeroU32::new(HALF_OPEN_PROBES).context("half-open probes")?,
		stall_limit: NonZeroDuration::from_millis(NonZeroU64::new(STALL_LIMIT_MS).context("stall limit")?),
		failover,
	});
}

fn ingress_config(
	protocol: IngressProtocol,
	listen: SocketAddr,
	backends: &[BackendConfig],
) -> Result<IngressConfig, String> {
	return Ok(IngressConfig {
		id: ArrayString::from("failover").context("ingress id")?,
		protocol,
		listen,
		workers: NonZeroU32::new(1),
		recv_buffer_bytes: 8 * 1024 * 1024,
		max_datagram_bytes: 8192,
		backend_ids: backends.iter().map(|b| b.id).collect(),
		batch_max_datagrams: 512,
		batch_max_bytes: 61440,
		linger: ConfigDuration::from_millis(10),
		queue_depth_per_backend: 4096,
		max_connections: Some(256),
		idle_timeout: Some(NonZeroDuration::from_secs(NonZeroU64::new(60).context("idle timeout")?)),
	});
}

// The worker's reload arm disables itself when this sender drops; these tests never reload.
fn base_config() -> Result<ReductionConfig, String> {
	let toml_str: &str = r#"
[listen]
address = "127.0.0.1:8443"
transport = "quic"

[tls.server.manual]
cert_path = "certs/server.crt"
key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"

[tls.client]
cert_path = "certs/client.crt"
key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"

[[backends]]
id = "ingest"
address = "127.0.0.1:9000"
weight = 1.0
transport = "quic"

[[routes]]
path_prefix = "/"
backend_id = "ingest"
"#;
	return toml::from_str(toml_str).context("parse base config");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Path {
	Udp = 0,
	Tcp = 1,
	// One QUIC stream per payload from a device, relayed as bytes to its pick.
	Raw = 2,
}

// What the path counted: `seen` is received (UDP) or accepted (TCP, raw), and `seen == relayed + dropped` at rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tally {
	seen: u64,
	relayed: u64,
	dropped: u64,
	circuit_open: u64,
	resteered: u64,
}

impl Tally {
	const fn is_closed(self) -> bool {
		return self.seen == self.relayed + self.dropped;
	}
}

enum Ingress {
	Udp(&'static IngressCounters),
	Tcp(&'static TcpIngressCounters),
	Raw(&'static RawRelay),
}

impl Ingress {
	fn tally(&self) -> Tally {
		return match self {
			Self::Udp(c) => Tally {
				seen: c.received(),
				relayed: c.relayed(),
				dropped: c.total_dropped(),
				circuit_open: c.dropped(DropReason::CircuitOpen),
				resteered: c.resteered(),
			},
			Self::Tcp(c) => Tally {
				seen: c.accepted(),
				relayed: c.relayed(),
				dropped: c.total_dropped(),
				circuit_open: c.dropped(TcpDropReason::CircuitOpen),
				resteered: 0,
			},
			Self::Raw(relay) => Tally {
				seen: relay.counters.accepted(),
				relayed: relay.counters.relayed(),
				dropped: relay.counters.total_dropped(),
				circuit_open: relay.counters.dropped(RawDropReason::CircuitOpen),
				resteered: 0,
			},
		};
	}
}

// The ingress paths read breakers the test builds; the raw relay reads the set inside its ProxyState.
enum Breakers {
	Shared(Arc<CircuitBreakers>),
	Proxy(&'static ProxyState),
}

impl Breakers {
	fn get(&self) -> &CircuitBreakers {
		return match self {
			Self::Shared(circuit) => circuit,
			Self::Proxy(state) => &state.circuit_breakers,
		};
	}
}

fn free_port(protocol: IngressProtocol) -> Result<SocketAddr, String> {
	let loopback: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
	if protocol == IngressProtocol::Udp {
		return StdUdpSocket::bind(loopback).and_then(|s| s.local_addr()).context("free UDP port");
	}
	return StdTcpListener::bind(loopback).and_then(|s| s.local_addr()).context("free TCP port");
}

async fn spawn_ingress(
	protocol: IngressProtocol,
	listen: SocketAddr,
	backends: Vec<BackendConfig>,
	circuit: Arc<CircuitBreakers>,
	shutdown: CancellationToken,
) -> Result<Ingress, String> {
	let config: IngressConfig = ingress_config(protocol, listen, &backends)?;
	let health_rx: watch::Receiver<HealthState> = watch::channel(HealthState::new()).1;
	if protocol == IngressProtocol::Tcp {
		let counters: &'static TcpIngressCounters = tcp::spawn_tcp_ingress(TcpIngressParams {
			config,
			backends,
			acl: AccessControl::new(vec![], vec![]),
			requests_per_second: NonZeroU32::new(1_000_000),
			config_rx: watch::channel(base_config()?).1,
			conn_pool: Arc::new(ConnPool::new()),
			client_tls_config: client_config(),
			health_rx,
			circuit,
			connect_timeout: CONNECT_TIMEOUT,
			max_backends: 64,
			shutdown,
		})
		.await
		.context("TCP ingress")?;
		return Ok(Ingress::Tcp(counters));
	}
	let (_config_tx, config_rx) = watch::channel(base_config()?);
	let counters: &'static IngressCounters = udp::spawn_udp_ingress(UdpIngressParams {
		config,
		backends,
		acl: AccessControl::new(vec![], vec![]),
		requests_per_second: NonZeroU32::new(1_000_000),
		conn_pool: Arc::new(ConnPool::new()),
		client_tls_config: client_config(),
		health_rx,
		config_rx,
		circuit,
		retry: RetryConfig::default(),
		connect_timeout: CONNECT_TIMEOUT,
		max_backends: 64,
		shutdown,
		drain_limit: Duration::ZERO,
		writers_open: WriterDrain::default().holder(),
	})
	.context("UDP ingress")?;
	return Ok(Ingress::Udp(counters));
}

fn pool_name() -> Result<ArrayString<MAX_BACKEND_ID_LEN>, String> {
	return ArrayString::from(RAW_POOL).context("pool name");
}

fn raw_timeouts() -> Result<TimeoutConfig, String> {
	let secs = |n: u64| NonZeroU64::new(n).map(NonZeroDuration::from_secs).context("timeout");
	return Ok(TimeoutConfig {
		connect: secs(CONNECT_TIMEOUT.as_secs())?,
		handshake: secs(CONNECT_TIMEOUT.as_secs())?,
		request: secs(REQUEST_SECS)?,
		response_idle: secs(RESPONSE_IDLE_SECS)?,
	});
}

// One fleet pool over the backends, as `[[raw_relay_pool]]` names it.
fn raw_state(
	backends: Vec<BackendConfig>,
	config: CircuitBreakerConfig,
	shutdown: CancellationToken,
) -> Result<&'static ProxyState, String> {
	let mut backend_pools: AHashMap<ArrayString<MAX_BACKEND_ID_LEN>, BackendPool> = AHashMap::default();
	backend_pools.insert(pool_name()?, BackendPool::new(backends).context("raw pool")?);
	let reloadable: ReloadableState = ReloadableState {
		router: Router::new(&[]),
		backend_pools,
		acl: AccessControl::new(vec![], vec![]),
	};
	let defaults: TestProxyStateParams =
		TestProxyStateParams::new(reloadable, RevocationSet::default(), client_config(), raw_timeouts()?);
	return ProxyState::for_test(TestProxyStateParams { circuit_breaker_config: config, shutdown, ..defaults });
}

// Keyed by source IP, so the rendezvous ranking is the one `Routes` reads; announcing, as a Consumption pool is.
fn raw_relay() -> Result<&'static RawRelay, String> {
	let pool: ArrayString<MAX_BACKEND_ID_LEN> = pool_name()?;
	let fleet: RawRelayAuthzEntry =
		RawRelayAuthzEntry { backend_id: pool, allowed_cns: Vec::new(), allowed_spkis: Vec::new(), allows_fleet: true };
	let known: AHashSet<ArrayString<MAX_BACKEND_ID_LEN>> = [pool].into_iter().collect();
	let pools: [RawRelayPoolConfig; 1] = [RawRelayPoolConfig {
		pool: ArrayString::from(RAW_POOL).context("pool policy name")?,
		affinity: RawRelayKey::Ip,
		rate_key: RawRelayKey::Ip,
		announce: RawRelayAnnounce::Open,
	}];
	let relay: RawRelay = RawRelay::new(RawRelayParams {
		authz: RawRelayAuthz::new(&[fleet], &known).context("raw relay authz")?,
		limits: RawRelayConfig {
			max_concurrent: NonZeroU32::new(RAW_MAX_CONCURRENT).context("raw relay cap")?,
			max_per_identity: None,
		},
		pools: &pools,
		requests_per_second: None,
		relay_id: Some(ArrayString::from(RELAY_ID).context("relay id")?),
		idle_timeout: RAW_IDLE,
		bucket_sweep_interval: RAW_SWEEP,
	})
	.context("raw relay")?;
	return Ok(Box::leak(Box::new(relay)));
}

const fn peer_of(ip: IpAddr) -> Option<u8> {
	let IpAddr::V4(v4) = ip else {
		return None;
	};
	return v4.octets()[3].checked_sub(FIRST_PEER_OCTET);
}

// The identity a device leaf would prove: CN `dev-NN` and a key of its own.
fn device_identity(peer: u8) -> Result<PeerIdentity, String> {
	let name = ArrayString::from(&format!("dev-{peer:02}")).context("device name")?;
	return Ok(PeerIdentity {
		device_id: name,
		source: IdentitySource::CommonName,
		common_name: Some(name),
		dns_san: None,
		spki_sha256: [peer; SPKI_SHA256_LEN],
	});
}

// Stands in for the QUIC listener: it stamps each stream with the identity of the peer its source address names.
async fn accept_devices(endpoint: Endpoint, tx: mpsc::Sender<(QuicStream, SocketAddr)>) {
	while let Some(incoming) = endpoint.accept().await {
		let tx: mpsc::Sender<(QuicStream, SocketAddr)> = tx.clone();
		tokio::spawn(async move {
			let Ok(connection) = incoming.await else {
				return;
			};
			let remote: SocketAddr = connection.remote_address();
			let identity: Option<PeerIdentity> = peer_of(remote.ip()).and_then(|peer| device_identity(peer).ok());
			while let Ok((send, recv)) = connection.accept_bi().await {
				if tx.send((QuicStream::new(send, recv).with_peer_identity(identity), remote)).await.is_err() {
					return;
				}
			}
		});
	}
}

fn spawn_raw(
	backends: Vec<BackendConfig>,
	config: CircuitBreakerConfig,
	shutdown: CancellationToken,
) -> Result<(Ingress, Breakers, SocketAddr), String> {
	let state: &'static ProxyState = raw_state(backends, config, shutdown)?;
	let relay: &'static RawRelay = raw_relay()?;
	let endpoint: Endpoint = quic_server_endpoint(0, None)?;
	let listen: SocketAddr = endpoint.local_addr().context("device listener address")?;
	let (tx, rx) = mpsc::channel::<(QuicStream, SocketAddr)>(RAW_CHANNEL_DEPTH);
	tokio::spawn(accept_devices(endpoint, tx));
	tokio::spawn(run_raw_relay_handler(rx, state, relay));
	return Ok((Ingress::Raw(relay), Breakers::Proxy(state), listen));
}

async fn spawn_path(
	path: Path,
	backends: Vec<BackendConfig>,
	config: CircuitBreakerConfig,
	shutdown: CancellationToken,
) -> Result<(Ingress, Breakers, SocketAddr), String> {
	let protocol: IngressProtocol = match path {
		Path::Raw => return spawn_raw(backends, config, shutdown),
		Path::Udp => IngressProtocol::Udp,
		Path::Tcp => IngressProtocol::Tcp,
	};
	let listen: SocketAddr = free_port(protocol)?;
	let circuit: Arc<CircuitBreakers> = Arc::new(CircuitBreakers::new(&config));
	let ingress: Ingress = spawn_ingress(protocol, listen, backends, Arc::clone(&circuit), shutdown).await?;
	return Ok((ingress, Breakers::Shared(circuit), listen));
}

type Sent = Vec<Payload>;

// Each round sends one datagram from every peer's own source IP.
async fn send_udp(listen: SocketAddr, seq: Arc<AtomicU64>, stop: CancellationToken) -> Result<Sent, String> {
	let mut sockets: Vec<UdpSocket> = Vec::new();
	for peer in all_peers() {
		let socket: UdpSocket = UdpSocket::bind(SocketAddr::new(peer_ip(peer), 0)).await.context("bind peer")?;
		sockets.push(socket);
	}
	let mut sent: Sent = Vec::new();
	let mut tick = interval(UDP_ROUND);
	while !stop.is_cancelled() {
		tick.tick().await;
		let round: u64 = seq.fetch_add(1, Ordering::Relaxed);
		for (peer, socket) in all_peers().zip(&sockets) {
			let payload: Payload = Payload { peer, seq: round };
			socket.send_to(payload.text().as_bytes(), listen).await.context("send datagram")?;
			sent.push(payload);
		}
	}
	return Ok(sent);
}

async fn connect_peer(peer: u8, listen: SocketAddr) -> Result<TcpStream, String> {
	let socket: TcpSocket = TcpSocket::new_v4().context("peer socket")?;
	socket.bind(SocketAddr::new(peer_ip(peer), 0)).context("bind peer")?;
	return socket.connect(listen).await.context("connect");
}

// One line, then the client's FIN, then the relay's end. The ingress counters judge the connection, so only a
// failed connect is an error here.
async fn send_line(payload: Payload, listen: SocketAddr) -> Result<(), String> {
	let mut stream: TcpStream = connect_peer(payload.peer, listen).await?;
	let exchange = async move {
		let line: String = format!("{}\n", payload.text());
		if stream.write_all(line.as_bytes()).await.is_ok() && stream.shutdown().await.is_ok() {
			let mut rest: [u8; REPLY_READ_BYTES] = [0u8; REPLY_READ_BYTES];
			while let Ok(read) = stream.read(&mut rest).await {
				if read == 0 {
					break;
				}
			}
		}
	};
	let _ = timeout(TCP_CONNECTION_LIMIT, exchange).await;
	return Ok(());
}

async fn send_tcp_peer(
	peer: u8,
	listen: SocketAddr,
	seq: Arc<AtomicU64>,
	stop: CancellationToken,
) -> Result<Sent, String> {
	let mut sent: Sent = Vec::new();
	while !stop.is_cancelled() {
		let payload: Payload = Payload { peer, seq: seq.fetch_add(1, Ordering::Relaxed) };
		send_line(payload, listen).await?;
		sent.push(payload);
		sleep(TCP_ROUND).await;
	}
	return Ok(sent);
}

async fn join_peers(peers: Vec<JoinHandle<Result<Sent, String>>>) -> Result<Sent, String> {
	let mut sent: Sent = Vec::new();
	for peer in peers {
		sent.extend(peer.await.context("peer task")??);
	}
	return Ok(sent);
}

async fn send_tcp(listen: SocketAddr, seq: Arc<AtomicU64>, stop: CancellationToken) -> Result<Sent, String> {
	return join_peers(
		all_peers()
			.map(|peer| tokio::spawn(send_tcp_peer(peer, listen, Arc::clone(&seq), stop.clone())))
			.collect(),
	)
	.await;
}

// A device's QUIC connection from its own source IP; the endpoint lives as long as the connection.
struct Device {
	_endpoint: Endpoint,
	connection: Connection,
}

impl Device {
	async fn connect(peer: u8, listen: SocketAddr) -> Result<Self, String> {
		let mut endpoint: Endpoint = Endpoint::client(SocketAddr::new(peer_ip(peer), 0)).context("device endpoint")?;
		let crypto: QuicClientConfig = QuicClientConfig::try_from(client_config()).context("device QUIC crypto")?;
		endpoint.set_default_client_config(QuinnClientConfig::new(Arc::new(crypto)));
		let connecting = endpoint.connect(listen, "localhost").context("device connect")?;
		let connection: Connection = timeout(WAIT, connecting).await.context("device handshake")?.context("device handshake")?;
		return Ok(Self { _endpoint: endpoint, connection });
	}

	// The pool's routing header and one line, the device's FIN, then the relay's end. The relay's counters judge
	// the stream, so only a failed open is an error here.
	async fn send(&self, payload: Payload) -> Result<(), String> {
		let name: &[u8] = RAW_POOL.as_bytes();
		let len: [u8; 2] = u16::try_from(name.len()).context("routing header length")?.to_be_bytes();
		let bytes: Vec<u8> = [&len[..], name, format!("{}\n", payload.text()).as_bytes()].concat();
		let (mut send, mut recv) = self.connection.open_bi().await.context("open device stream")?;
		let exchange = async move {
			if send.write_all(&bytes).await.is_ok() && send.finish().is_ok() {
				let _ = recv.read_to_end(REPLY_READ_BYTES).await;
			}
		};
		let _ = timeout(TCP_CONNECTION_LIMIT, exchange).await;
		return Ok(());
	}
}

async fn send_raw_peer(peer: u8, listen: SocketAddr, seq: Arc<AtomicU64>, stop: CancellationToken) -> Result<Sent, String> {
	let device: Device = Device::connect(peer, listen).await?;
	let mut sent: Sent = Vec::new();
	while !stop.is_cancelled() {
		let payload: Payload = Payload { peer, seq: seq.fetch_add(1, Ordering::Relaxed) };
		device.send(payload).await?;
		sent.push(payload);
		sleep(TCP_ROUND).await;
	}
	return Ok(sent);
}

async fn send_raw(listen: SocketAddr, seq: Arc<AtomicU64>, stop: CancellationToken) -> Result<Sent, String> {
	return join_peers(
		all_peers()
			.map(|peer| tokio::spawn(send_raw_peer(peer, listen, Arc::clone(&seq), stop.clone())))
			.collect(),
	)
	.await;
}

async fn until<F>(what: &str, limit: Duration, mut holds: F) -> Result<(), String>
where
	F: FnMut() -> Result<bool, String>,
{
	let deadline: Instant = Instant::now() + limit;
	while !holds()? {
		if Instant::now() >= deadline {
			return Err(format!("timed out waiting until {what}"));
		}
		sleep(POLL).await;
	}
	return Ok(());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Fault {
	// SIGKILL-grade death, then a restart on the same port.
	Kill = 0,
	// Alive and answering QUIC, reading nothing, for the rest of the run.
	Freeze = 1,
}

struct Scenario {
	path: Path,
	failover: FailoverMode,
	fault: Fault,
}

struct Run {
	routes: Routes,
	landed: Vec<Vec<Payload>>,
	sent: Sent,
	tally: Tally,
	// Sequence number sampled once the breaker closed again; None when the run has no recovery.
	back_from: Option<u64>,
}

fn every_peer_landed(backends: &[Backend], peers: &[u8], choose: &[usize]) -> Result<bool, String> {
	for peer in peers {
		if !backends[choose[usize::from(*peer)]].landed(*peer)? {
			return Ok(false);
		}
	}
	return Ok(true);
}

async fn wait_for_outage(
	scenario: &Scenario,
	backends: &[Backend],
	routes: &Routes,
	ingress: &Ingress,
	circuit: &CircuitBreakers,
) -> Result<(), String> {
	let victim_id: String = backends[routes.victim].config.id.to_string();
	let victim_peers: Vec<u8> = routes.victim_peers();
	until("the breaker opens", MOVE_LIMIT, || Ok(circuit.state(&victim_id) == CircuitState::Open)).await?;
	if scenario.failover == FailoverMode::Pinned {
		return until("the open breaker drops traffic", MOVE_LIMIT, || Ok(ingress.tally().circuit_open > 0)).await;
	}
	return until("victim peers land on their next pick", MOVE_LIMIT, || {
		every_peer_landed(backends, &victim_peers, &routes.fallbacks)
	})
	.await;
}

// The restart, then the probe that closes the breaker, then each victim peer delivered at home again.
async fn recover(
	backends: &mut [Backend],
	routes: &Routes,
	circuit: &CircuitBreakers,
	seq: &AtomicU64,
) -> Result<u64, String> {
	let victim: usize = routes.victim;
	backends[victim].restart().await?;
	let victim_id: String = backends[victim].config.id.to_string();
	until("the breaker closes", MOVE_LIMIT, || Ok(circuit.state(&victim_id) == CircuitState::Closed)).await?;
	sleep(SETTLE).await;
	let back_from: u64 = seq.load(Ordering::Relaxed);
	let victim_peers: Vec<u8> = routes.victim_peers();
	let home: &Backend = &backends[victim];
	until("victim peers are back home", MOVE_LIMIT, || {
		let held: Vec<Payload> = home.payloads()?;
		return Ok(victim_peers.iter().all(|peer| held.iter().any(|p| p.peer == *peer && p.seq >= back_from)));
	})
	.await?;
	return Ok(back_from);
}

// Three backend processes and a live path over them.
struct Rig {
	backends: Vec<Backend>,
	routes: Routes,
	circuit: Breakers,
	ingress: Ingress,
	listen: SocketAddr,
	shutdown: CancellationToken,
}

async fn start_rig(path: Path, config: CircuitBreakerConfig, window: Option<u32>) -> Result<Rig, String> {
	let mut backends: Vec<Backend> = Vec::new();
	for id in BACKEND_IDS {
		backends.push(Backend::start(id, window).await?);
	}
	let routes: Routes = Routes::build(&backends)?;
	let shutdown: CancellationToken = CancellationToken::new();
	let configs: Vec<BackendConfig> = backends.iter().map(|b| b.config.clone()).collect();
	let (ingress, circuit, listen) = spawn_path(path, configs, config, shutdown.clone()).await?;
	return Ok(Rig { backends, routes, circuit, ingress, listen, shutdown });
}

// The fault under load, then its outage, then the recovery when the fault allows one.
async fn inject_fault(rig: &mut Rig, scenario: &Scenario, seq: &AtomicU64) -> Result<Option<u64>, String> {
	let victim: usize = rig.routes.victim;
	match scenario.fault {
		Fault::Kill => rig.backends[victim].kill().await?,
		Fault::Freeze => rig.backends[victim].freeze().await?,
	}
	wait_for_outage(scenario, &rig.backends, &rig.routes, &rig.ingress, rig.circuit.get()).await?;
	sleep(OUTAGE_HOLD).await;
	if scenario.fault == Fault::Freeze {
		return Ok(None);
	}
	return Ok(Some(recover(&mut rig.backends, &rig.routes, rig.circuit.get(), seq).await?));
}

async fn settled_tally(ingress: &Ingress, want: u64) -> Result<Tally, String> {
	until("the accounting closes", WAIT, || {
		let tally: Tally = ingress.tally();
		return Ok(tally.seen == want && tally.is_closed());
	})
	.await
	.map_err(|err| format!("{err}: sent {want}, {:?}", ingress.tally()))?;
	return Ok(ingress.tally());
}

async fn run_scenario(scenario: &Scenario) -> Result<Run, String> {
	let window: Option<u32> = (scenario.fault == Fault::Freeze).then_some(FROZEN_WINDOW_BYTES);
	let recovery_secs: u64 = if scenario.fault == Fault::Kill { RECOVERY_SECS } else { STALL_RECOVERY_SECS };
	let config: CircuitBreakerConfig = circuit_config(scenario.failover, recovery_secs)?;
	let mut rig: Rig = start_rig(scenario.path, config, window).await?;

	let seq: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
	let stop: CancellationToken = CancellationToken::new();
	let sender: JoinHandle<Result<Sent, String>> = match scenario.path {
		Path::Udp => tokio::spawn(send_udp(rig.listen, Arc::clone(&seq), stop.clone())),
		Path::Tcp => tokio::spawn(send_tcp(rig.listen, Arc::clone(&seq), stop.clone())),
		Path::Raw => tokio::spawn(send_raw(rig.listen, Arc::clone(&seq), stop.clone())),
	};
	let peers: Vec<u8> = all_peers().collect();
	until("every peer reaches its home", WAIT, || every_peer_landed(&rig.backends, &peers, &rig.routes.homes)).await?;
	let back_from: Option<u64> = inject_fault(&mut rig, scenario, &seq).await?;
	sleep(SETTLE).await;
	stop.cancel();
	let sent: Sent = sender.await.context("sender task")??;

	let want: u64 = u64::try_from(sent.len()).context("sent count")?;
	let tally: Tally = settled_tally(&rig.ingress, want).await?;
	sleep(SETTLE).await;
	rig.shutdown.cancel();
	let mut landed: Vec<Vec<Payload>> = Vec::new();
	for backend in &rig.backends {
		landed.push(backend.payloads()?);
	}
	return Ok(Run { routes: rig.routes, landed, sent, tally, back_from });
}

fn sent_by(run: &Run, peer: u8) -> Vec<u64> {
	return run.sent.iter().filter(|p| p.peer == peer).map(|p| p.seq).collect();
}

fn on_survivors(run: &Run, peer: u8) -> Vec<u64> {
	return run
		.landed
		.iter()
		.enumerate()
		.filter(|(index, _)| *index != run.routes.victim)
		.flat_map(|(_, payloads)| payloads.iter().filter(|p| p.peer == peer).map(|p| p.seq))
		.collect();
}

// Rendezvous moves only the victim's peers, a payload lands once, and non-victim traffic loses nothing.
fn assert_common(run: &Run) -> Result<(), String> {
	let mut unique: BTreeSet<Payload> = BTreeSet::new();
	for (index, payloads) in run.landed.iter().enumerate() {
		for payload in payloads {
			assert!(unique.insert(*payload), "{payload:?} landed twice");
			if !run.routes.is_victim_peer(payload.peer) {
				assert_eq!(index, run.routes.homes[usize::from(payload.peer)], "{payload:?} moved off its home");
			}
		}
	}
	let sent: BTreeSet<Payload> = run.sent.iter().copied().collect();
	assert!(unique.is_subset(&sent), "a backend holds a payload nobody sent");
	let lost: Vec<&Payload> = sent.difference(&unique).filter(|p| !run.routes.is_victim_peer(p.peer)).collect();
	assert!(lost.is_empty(), "a live backend's peers lost {} payloads: {:?}", lost.len(), lost.first());
	return assert_closed(run);
}

fn assert_closed(run: &Run) -> Result<(), String> {
	let sent: u64 = u64::try_from(run.sent.len()).context("sent count")?;
	assert_eq!(run.tally.seen, sent, "the ingress must count every message it was sent");
	assert_eq!(run.tally.seen, run.tally.relayed + run.tally.dropped, "seen == relayed + Σ dropped");
	return Ok(());
}

// Peers of the dead backend land exactly on their next pick and lose nothing from then on: only the window
// between the crash and its detection is lost, as `relayed` counts a write to QUIC and not an ack.
fn assert_moved(run: &Run) {
	assert_eq!(run.tally.circuit_open, 0, "a live survivor leaves no peer behind an open circuit");
	let landed: BTreeSet<Payload> = run.landed.iter().flatten().copied().collect();
	for peer in run.routes.victim_peers() {
		let fallback: usize = run.routes.fallbacks[usize::from(peer)];
		let on_fallback: BTreeSet<u64> =
			run.landed[fallback].iter().filter(|p| p.peer == peer).map(|p| p.seq).collect();
		let moved_at: Option<u64> = on_fallback.first().copied();
		assert!(moved_at.is_some(), "peer {peer} never reached its next pick");
		let survivors: usize = on_survivors(run, peer).len();
		assert_eq!(survivors, on_fallback.len(), "peer {peer} landed on a backend that is not its next pick");
		let missing: Vec<u64> = sent_by(run, peer)
			.into_iter()
			.filter(|seq| moved_at.is_some_and(|at| *seq >= at))
			.filter(|seq| !landed.contains(&Payload { peer, seq: *seq }))
			.collect();
		assert!(missing.is_empty(), "peer {peer} lost {} payloads after it moved: {:?}", missing.len(), missing.first());
	}
}

// With the exclusion off the victim's peers stay pinned: their traffic reaches no other backend and is dropped.
fn assert_pinned(run: &Run) {
	assert!(run.tally.circuit_open > 0, "an open circuit must drop pinned traffic, and count it");
	assert_eq!(run.tally.resteered, 0, "pinned failover moves nothing");
	run.routes.victim_peers().iter().for_each(|peer| {
		assert_eq!(on_survivors(run, *peer).len(), 0, "pinned peer {peer} reached a survivor");
	});
}

fn assert_back_home(run: &Run) -> Result<(), String> {
	let back_from: u64 = run.back_from.context("a recovery point")?;
	for peer in run.routes.victim_peers() {
		let strays: usize = on_survivors(run, peer).iter().filter(|seq| **seq >= back_from).count();
		assert_eq!(strays, 0, "peer {peer} stayed on a survivor after its home recovered");
		let at_home: usize =
			run.landed[run.routes.victim].iter().filter(|p| p.peer == peer && p.seq >= back_from).count();
		assert!(at_home > 0, "peer {peer} never came back to its home");
	}
	return Ok(());
}

async fn kill_and_recover(path: Path) -> Result<(), String> {
	let reselect: Run = run_scenario(&Scenario { path, failover: FailoverMode::Reselect, fault: Fault::Kill }).await?;
	assert_common(&reselect)?;
	assert_moved(&reselect);
	assert_back_home(&reselect)?;

	let pinned: Run = run_scenario(&Scenario { path, failover: FailoverMode::Pinned, fault: Fault::Kill }).await?;
	assert_common(&pinned)?;
	assert_pinned(&pinned);
	assert_back_home(&pinned)?;
	return Ok(());
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "integration_tests"), ignore = "spawns backend child processes")]
async fn udp_peers_of_a_killed_backend_move_and_recovery_moves_them_back() -> Result<(), String> {
	return kill_and_recover(Path::Udp).await;
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "integration_tests"), ignore = "spawns backend child processes")]
async fn tcp_peers_of_a_killed_backend_move_and_recovery_moves_them_back() -> Result<(), String> {
	return kill_and_recover(Path::Tcp).await;
}

// Streams on the dead backend's open connection fail at the 5 s QUIC idle limit and count as drops. After that the
// relay reads a stream only past its header until a dial succeeds, so a dead pick costs a redial and no bytes.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "integration_tests"), ignore = "spawns backend child processes")]
async fn raw_relay_devices_of_a_killed_backend_move_and_recovery_moves_them_back() -> Result<(), String> {
	return kill_and_recover(Path::Raw).await;
}

// A frozen backend answers QUIC, so no dial fails and no connection dies: only the write stall limit sees it.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "integration_tests"), ignore = "spawns backend child processes")]
async fn udp_peers_of_a_stalled_backend_move_and_the_writer_stops_waiting() -> Result<(), String> {
	let path: Path = Path::Udp;
	let reselect: Run = run_scenario(&Scenario { path, failover: FailoverMode::Reselect, fault: Fault::Freeze }).await?;
	assert_common(&reselect)?;
	assert_moved(&reselect);
	assert!(reselect.tally.resteered > 0, "the batch blocked at the stall limit must move");

	let pinned: Run = run_scenario(&Scenario { path, failover: FailoverMode::Pinned, fault: Fault::Freeze }).await?;
	assert_common(&pinned)?;
	assert_pinned(&pinned);
	return Ok(());
}

// One connection blocks on a frozen backend: the relay ends at the stall limit, counted as a drop, and the
// peer's next connection reaches its next pick.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "integration_tests"), ignore = "spawns backend child processes")]
async fn a_tcp_write_blocked_past_the_stall_limit_opens_the_breaker_and_the_peer_moves() -> Result<(), String> {
	let config: CircuitBreakerConfig = circuit_config(FailoverMode::Reselect, STALL_RECOVERY_SECS)?;
	let mut rig: Rig = start_rig(Path::Tcp, config, Some(FROZEN_WINDOW_BYTES)).await?;
	let Rig { backends, routes, circuit, ingress, listen, shutdown } = &mut rig;
	let listen: SocketAddr = *listen;
	let peer: u8 = *routes.victim_peers().first().context("a victim peer")?;
	backends[routes.victim].freeze().await?;

	let mut flooding: TcpStream = connect_peer(peer, listen).await?;
	let flood: Vec<u8> = vec![0u8; STALL_FLOOD_BYTES];
	// The relay tears this connection down at the stall limit, so the write's end says nothing.
	let _ = timeout(WAIT, flooding.write_all(&flood)).await;
	let victim_id: String = backends[routes.victim].config.id.to_string();
	until("the stall opens the breaker", WAIT, || Ok(circuit.get().state(&victim_id) == CircuitState::Open)).await?;

	send_line(Payload { peer, seq: 0 }, listen).await?;
	let fallback: &Backend = &backends[routes.fallbacks[usize::from(peer)]];
	until("the peer's next connection lands on its next pick", WAIT, || fallback.landed(peer)).await?;
	until("both connections settle", WAIT, || {
		let tally: Tally = ingress.tally();
		return Ok(tally.seen == 2 && tally.relayed == 1 && tally.dropped == 1);
	})
	.await
	.map_err(|err| format!("{err}: {:?}", ingress.tally()))?;
	shutdown.cancel();
	return Ok(());
}
