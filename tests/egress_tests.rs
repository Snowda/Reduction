// Tests of the full gateway: a config with `[egress]` goes through validation and `spawn_egress`, and a
// raw CONNECT client checks each verdict on the wire. The loopback tunnel runs with and without the
// `allow_private_cidrs` exception. Thus only the internal-range check decides between 200 and 403.

use std::fs;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rcgen::{BasicConstraints, Certificate, CertificateParams, CertifiedKey, DnType, DnValue, IsCa, Issuer, KeyPair, SanType};
use reduction::config::ReductionConfig;
use reduction::egress::spawn_egress;
use reduction::error::Result as ReductionResult;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tempfile::TempDir;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

// Bounds every network step, so a broken gateway fails the test and does not stop it.
const STEP_TIMEOUT: Duration = Duration::from_secs(15);
// The longest response head a test reads before it gives up on the terminator.
const MAX_HEAD_LEN: usize = 4096;
const HEAD_END: &[u8] = b"\r\n\r\n";
const PAYLOAD: &[u8] = b"egress end to end";
const LOOPBACK_EXCEPTIONS: &str = "allow_private_cidrs = [\"127.0.0.1/32\", \"::1/128\"]";
// How often, and how many times, a test asks again for a verdict that a reload changes.
const RELOAD_POLL: Duration = Duration::from_millis(20);
const RELOAD_ATTEMPTS: u32 = 100;
const ONE_PER_SECOND: &str = "[ratelimit]\nrequests_per_second = 1\n";

// The main listener with no proxy pool: an empty fleet, or a gateway when `[egress]` follows.
const EGRESS_ONLY_TOML: &str = r#"
[listen]
address = "127.0.0.1:8443"
transport = "quic"

[tls.server.manual]
cert_path = "certs/server.crt"
key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
"#;

// The smallest config the main proxy accepts. The egress section is appended to it.
const BASE_TOML: &str = r#"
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
id = "svc"
address = "10.0.0.1:8080"
weight = 1.0
transport = "quic"

[[routes]]
path_prefix = "/"
backend_id = "svc"
"#;

struct Head {
	status: u16,
	text: String,
}

struct Running {
	addr: SocketAddr,
	config_tx: watch::Sender<ReductionConfig>,
	shutdown: CancellationToken,
	serve_loop: JoinHandle<ReductionResult<()>>,
}

async fn free_port() -> Result<SocketAddr, String> {
	let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| format!("bind: {err}"))?;
	let addr: SocketAddr = listener.local_addr().map_err(|err| format!("local addr: {err}"))?;
	drop(listener);
	return Ok(addr);
}

fn parse(raw: &str) -> Result<ReductionConfig, String> {
	let config: ReductionConfig = toml::from_str(raw).map_err(|err| format!("parse: {err}"))?;
	config.validate().map_err(|err| format!("validate: {err}"))?;
	return Ok(config);
}

// `sections` holds top-level tables, such as `[ratelimit]`, that go between the base and `[egress]`.
fn config_with(sections: &str, egress: Option<&str>) -> Result<ReductionConfig, String> {
	let section: String = egress.map_or_else(String::new, |body| format!("[egress]\n{body}\n"));
	return parse(&format!("{BASE_TOML}\n{sections}\n{section}"));
}

fn config(egress: Option<&str>) -> Result<ReductionConfig, String> {
	return config_with("", egress);
}

fn egress_at(addr: SocketAddr, body: &str) -> String {
	return format!("listen = \"{addr}\"\n{body}");
}

async fn start_config(addr: SocketAddr, config: ReductionConfig) -> Result<Running, String> {
	let (config_tx, config_rx): (watch::Sender<ReductionConfig>, watch::Receiver<ReductionConfig>) = watch::channel(config);
	let shutdown: CancellationToken = CancellationToken::new();
	let serve_loop: JoinHandle<ReductionResult<()>> = spawn_egress(config_rx, shutdown.clone())
		.await
		.map_err(|err| format!("spawn_egress: {err}"))?
		.ok_or("an [egress] section must start the gateway")?;
	return Ok(Running { addr, config_tx, shutdown, serve_loop });
}

async fn start_with(sections: &str, egress_body: &str) -> Result<Running, String> {
	let addr: SocketAddr = free_port().await?;
	return start_config(addr, config_with(sections, Some(&egress_at(addr, egress_body)))?).await;
}

async fn start(egress_body: &str) -> Result<Running, String> {
	return start_with("", egress_body).await;
}

// The reload task applies a sent config a moment later, so ask again until the verdict is `want`.
async fn status_after_reload(gateway: SocketAddr, authority: &str, want: u16) -> Result<u16, String> {
	let mut status: u16 = connect(gateway, authority).await?.0.status;
	let mut attempts: u32 = 1;
	while status != want && attempts < RELOAD_ATTEMPTS {
		sleep(RELOAD_POLL).await;
		status = connect(gateway, authority).await?.0.status;
		attempts += 1;
	}
	return Ok(status);
}

async fn echo_server() -> Result<SocketAddr, String> {
	let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| format!("bind echo: {err}"))?;
	let addr: SocketAddr = listener.local_addr().map_err(|err| format!("echo addr: {err}"))?;
	tokio::spawn(async move {
		while let Ok((mut stream, _)) = listener.accept().await {
			tokio::spawn(async move {
				let (mut read, mut write) = stream.split();
				let _ = copy(&mut read, &mut write).await;
			});
		}
	});
	return Ok(addr);
}

// Read one byte at a time up to the blank line. Thus the head never takes a tunnel byte.
async fn read_head(stream: &mut TcpStream) -> Result<Head, String> {
	let mut head: Vec<u8> = Vec::new();
	while !head.ends_with(HEAD_END) {
		if head.len() >= MAX_HEAD_LEN {
			return Err("response head has no terminator".to_owned());
		}
		let byte: u8 = timeout(STEP_TIMEOUT, stream.read_u8())
			.await
			.map_err(|_| "head read timed out".to_owned())?
			.map_err(|err| format!("head read: {err}"))?;
		head.push(byte);
	}
	let text: String = String::from_utf8(head).map_err(|err| format!("head utf8: {err}"))?;
	let status: u16 =
		text.split(' ').nth(1).and_then(|code| code.parse::<u16>().ok()).ok_or_else(|| format!("no status in '{text}'"))?;
	return Ok(Head { status, text });
}

async fn connect(gateway: SocketAddr, authority: &str) -> Result<(Head, TcpStream), String> {
	let mut stream: TcpStream = TcpStream::connect(gateway).await.map_err(|err| format!("connect gateway: {err}"))?;
	let request: String = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
	stream.write_all(request.as_bytes()).await.map_err(|err| format!("write request: {err}"))?;
	let head: Head = read_head(&mut stream).await?;
	return Ok((head, stream));
}

async fn echo_through(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
	stream.write_all(PAYLOAD).await.map_err(|err| format!("write payload: {err}"))?;
	let mut echoed: Vec<u8> = vec![0; PAYLOAD.len()];
	timeout(STEP_TIMEOUT, stream.read_exact(&mut echoed))
		.await
		.map_err(|_| "echo read timed out".to_owned())?
		.map_err(|err| format!("echo read: {err}"))?;
	return Ok(echoed);
}

fn loopback_body(echo: SocketAddr, extra: &str) -> String {
	return format!("allow_hosts = [\"localhost\"]\nallow_ports = [{}]\n{extra}", echo.port());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn an_allowed_host_tunnels_end_to_end_and_shutdown_stops_the_gateway() -> Result<(), String> {
	let echo: SocketAddr = echo_server().await?;
	let running: Running = start(&loopback_body(echo, LOOPBACK_EXCEPTIONS)).await?;
	let (head, mut tunnel) = connect(running.addr, &format!("localhost:{}", echo.port())).await?;
	assert_eq!(head.status, 200, "an allowlisted, excepted target opens: {}", head.text);
	assert_eq!(echo_through(&mut tunnel).await?, PAYLOAD, "bytes cross the tunnel unchanged both ways");
	drop(tunnel);

	running.shutdown.cancel();
	let served: ReductionResult<()> = timeout(STEP_TIMEOUT, running.serve_loop)
		.await
		.map_err(|_| "the serve loop outlived shutdown".to_owned())?
		.map_err(|err| format!("serve loop join: {err}"))?;
	served.map_err(|err| format!("serve loop: {err}"))?;
	assert!(TcpStream::connect(running.addr).await.is_err(), "a stopped gateway no longer accepts");
	return Ok(());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn the_internal_range_check_alone_turns_the_tunnel_into_a_403() -> Result<(), String> {
	let echo: SocketAddr = echo_server().await?;
	let authority: String = format!("localhost:{}", echo.port());
	let excepted: Running = start(&loopback_body(echo, LOOPBACK_EXCEPTIONS)).await?;
	let guarded: Running = start(&loopback_body(echo, "")).await?;
	let (open, _) = connect(excepted.addr, &authority).await?;
	let (refused, _) = connect(guarded.addr, &authority).await?;
	assert_eq!([open.status, refused.status], [200, 403], "only the exception differs: {} / {}", open.text, refused.text);
	return Ok(());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn a_name_for_a_private_address_is_refused_even_when_allowlisted() -> Result<(), String> {
	let running: Running = start("allow_hosts = [\"localhost\", \"10.0.0.1\"]").await?;
	let (loopback, _) = connect(running.addr, "localhost:443").await?;
	let (private, _) = connect(running.addr, "10.0.0.1:443").await?;
	assert_eq!(loopback.status, 403, "localhost resolves to loopback: {}", loopback.text);
	assert_eq!(private.status, 403, "10.0.0.1 is RFC 1918 space: {}", private.text);
	return Ok(());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn unlisted_hosts_and_ports_are_forbidden() -> Result<(), String> {
	let running: Running = start("allow_hosts = [\"github.com\", \"*.crates.io\"]").await?;
	let (host, _) = connect(running.addr, "gitlab.com:443").await?;
	let (bare_suffix, _) = connect(running.addr, "crates.io:443").await?;
	let (port, _) = connect(running.addr, "github.com:22").await?;
	assert_eq!(
		[host.status, bare_suffix.status, port.status],
		[403, 403, 403],
		"unlisted host, wildcard's bare suffix, unlisted port: {} / {} / {}",
		host.text,
		bare_suffix.text,
		port.text
	);
	return Ok(());
}

#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn without_an_egress_section_nothing_listens() -> Result<(), String> {
	let config: ReductionConfig = config(None)?;
	let (_config_tx, config_rx): (watch::Sender<ReductionConfig>, watch::Receiver<ReductionConfig>) = watch::channel(config);
	let spawned: Option<JoinHandle<ReductionResult<()>>> = spawn_egress(config_rx, CancellationToken::new()).await.map_err(|err| format!("spawn_egress: {err}"))?;
	assert!(spawned.is_none(), "no [egress] section starts no gateway");
	return Ok(());
}

// A routable listen address with no `[access]` allow list makes an open proxy, so validation refuses it.
#[test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
fn a_public_listener_without_an_access_list_fails_validation() {
	let refused: Result<ReductionConfig, String> = config(Some("listen = \"0.0.0.0:3128\"\nallow_hosts = [\"github.com\"]"));
	assert!(refused.is_err(), "an open egress proxy must not validate");
	let fenced: String = format!("{BASE_TOML}\n[access]\nallow = [\"10.0.0.0/8\"]\n[egress]\nlisten = \"0.0.0.0:3128\"\nallow_hosts = [\"github.com\"]\n");
	let parsed: Result<ReductionConfig, String> = toml::from_str(&fenced).map_err(|err| format!("parse: {err}"));
	assert!(parsed.is_ok_and(|config| config.validate().is_ok()), "an access list makes the same listener valid");
}

// One gateway, one request before and one after a reload: only the reloaded exception opens the tunnel.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn a_reloaded_allowlist_changes_the_verdict_without_a_restart() -> Result<(), String> {
	let echo: SocketAddr = echo_server().await?;
	let authority: String = format!("localhost:{}", echo.port());
	let running: Running = start(&loopback_body(echo, "")).await?;
	let (before, _) = connect(running.addr, &authority).await?;
	assert_eq!(before.status, 403, "loopback is internal before the reload: {}", before.text);

	let reloaded: ReductionConfig = config(Some(&egress_at(running.addr, &loopback_body(echo, LOOPBACK_EXCEPTIONS))))?;
	running.config_tx.send(reloaded).map_err(|_| "the gateway dropped its config receiver".to_owned())?;
	assert_eq!(status_after_reload(running.addr, &authority, 200).await?, 200, "the reloaded exception admits loopback");
	let (_, mut tunnel) = connect(running.addr, &authority).await?;
	assert_eq!(echo_through(&mut tunnel).await?, PAYLOAD, "the reloaded gateway still splices");
	return Ok(());
}

// A reload that drops `[egress]` cannot stop the listener, so the gateway refuses even a host it allowed.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn a_reload_without_the_egress_section_refuses_every_tunnel() -> Result<(), String> {
	let echo: SocketAddr = echo_server().await?;
	let authority: String = format!("localhost:{}", echo.port());
	let running: Running = start(&loopback_body(echo, LOOPBACK_EXCEPTIONS)).await?;
	let (before, _) = connect(running.addr, &authority).await?;
	assert_eq!(before.status, 200, "{}", before.text);

	running.config_tx.send(config(None)?).map_err(|_| "the gateway dropped its config receiver".to_owned())?;
	assert_eq!(status_after_reload(running.addr, &authority, 403).await?, 403, "no section, no allowed host");
	return Ok(());
}

// The same two requests with and without `[ratelimit]`: only the limit turns the second into a 429.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn the_ratelimit_section_alone_refuses_a_burst() -> Result<(), String> {
	let body: &str = "allow_hosts = [\"github.com\"]";
	let limited: Running = start_with(ONE_PER_SECOND, body).await?;
	let open: Running = start(body).await?;
	let limited_statuses: [u16; 2] =
		[connect(limited.addr, "gitlab.com:443").await?.0.status, connect(limited.addr, "gitlab.com:443").await?.0.status];
	let open_statuses: [u16; 2] =
		[connect(open.addr, "gitlab.com:443").await?.0.status, connect(open.addr, "gitlab.com:443").await?.0.status];
	assert_eq!(limited_statuses, [403, 429], "the second request in the same second is over the limit");
	assert_eq!(open_statuses, [403, 403], "without a limit both reach the allowlist");
	return Ok(());
}

// One gateway, no restart. A reload that adds 1 rps turns a repeat request into a 429. A reload that removes the
// limit brings back the allowlist verdict. Before the first reload, all three requests reach the allowlist.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn a_reloaded_ratelimit_section_takes_effect_without_a_restart() -> Result<(), String> {
	let body: &str = "allow_hosts = [\"github.com\"]";
	let running: Running = start(body).await?;
	let before: [u16; 3] = [
		connect(running.addr, "gitlab.com:443").await?.0.status,
		connect(running.addr, "gitlab.com:443").await?.0.status,
		connect(running.addr, "gitlab.com:443").await?.0.status,
	];
	assert_eq!(before, [403, 403, 403], "control: without a limit every request reaches the allowlist");

	let limited: ReductionConfig = config_with(ONE_PER_SECOND, Some(&egress_at(running.addr, body)))?;
	running.config_tx.send(limited).map_err(|_| "the gateway dropped its config receiver".to_owned())?;
	assert_eq!(status_after_reload(running.addr, "gitlab.com:443", 429).await?, 429, "the reloaded limit refuses a repeat");

	running.config_tx.send(config(Some(&egress_at(running.addr, body)))?).map_err(|_| "the gateway dropped its config receiver".to_owned())?;
	assert_eq!(status_after_reload(running.addr, "gitlab.com:443", 403).await?, 403, "a reload without the limit lifts it");
	let after: [u16; 2] =
		[connect(running.addr, "gitlab.com:443").await?.0.status, connect(running.addr, "gitlab.com:443").await?.0.status];
	assert_eq!(after, [403, 403], "the lifted limit stays lifted");
	running.shutdown.cancel();
	return Ok(());
}

// With no proxy pool the config is still valid, and with `[egress]` the gateway starts.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn an_egress_only_config_needs_no_backends_or_routes() -> Result<(), String> {
	let empty_fleet: ReductionConfig = parse(EGRESS_ONLY_TOML)?;
	assert!(empty_fleet.egress.is_none() && empty_fleet.main_listener().is_some(), "an empty fleet keeps its listener");

	let echo: SocketAddr = echo_server().await?;
	let addr: SocketAddr = free_port().await?;
	let egress_only: ReductionConfig =
		parse(&format!("{EGRESS_ONLY_TOML}\n[egress]\n{}\n", egress_at(addr, &loopback_body(echo, LOOPBACK_EXCEPTIONS))))?;
	assert!(egress_only.backends.is_empty() && egress_only.routes.is_empty(), "the config has no proxy pool");
	let running: Running = start_config(addr, egress_only).await?;
	let (head, mut tunnel) = connect(running.addr, &format!("localhost:{}", echo.port())).await?;
	assert_eq!(head.status, 200, "{}", head.text);
	assert_eq!(echo_through(&mut tunnel).await?, PAYLOAD);
	return Ok(());
}

// With no [listen] and no [tls] the config is a pure gateway. An empty config serves nothing and is refused.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn a_config_with_only_egress_runs_the_gateway() -> Result<(), String> {
	let empty: Result<ReductionConfig, String> = parse("");
	assert!(empty.as_ref().is_err_and(|err| err.contains("no [egress]")), "no proxy and no gateway: {empty:?}");

	let echo: SocketAddr = echo_server().await?;
	let addr: SocketAddr = free_port().await?;
	let gateway_only: ReductionConfig =
		parse(&format!("[egress]\n{}\n", egress_at(addr, &loopback_body(echo, LOOPBACK_EXCEPTIONS))))?;
	assert!(gateway_only.main_listener().is_none(), "the config has no [listen] and no [tls]");
	let running: Running = start_config(addr, gateway_only).await?;
	let (head, mut tunnel) = connect(running.addr, &format!("localhost:{}", echo.port())).await?;
	assert_eq!(head.status, 200, "{}", head.text);
	assert_eq!(echo_through(&mut tunnel).await?, PAYLOAD);
	return Ok(());
}

// The remote leaf carries this IP SAN, so the inner names the remote by its address.
const REMOTE_NAME: &str = "127.0.0.1";
const REMOTE_IP: [u8; 4] = [127, 0, 0, 1];

// PEM files for a paired uplink: one CA, the remote leaf and the inner leaf. They live as long as `dir`.
struct UplinkPki {
	dir: TempDir,
	ca: PathBuf,
}

impl UplinkPki {
	fn new() -> Result<Self, String> {
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		let dir: TempDir = TempDir::new().map_err(|err| format!("temp dir: {err}"))?;
		let ca_key: KeyPair = KeyPair::generate().map_err(|err| format!("CA key: {err}"))?;
		let mut ca_params: CertificateParams = CertificateParams::new(Vec::new()).map_err(|err| format!("CA params: {err}"))?;
		ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		ca_params.distinguished_name.push(DnType::CommonName, DnValue::Utf8String("uplink test CA".to_owned()));
		let ca_cert: Certificate = ca_params.self_signed(&ca_key).map_err(|err| format!("CA cert: {err}"))?;
		let ca: CertifiedKey<KeyPair> = CertifiedKey { cert: ca_cert, signing_key: ca_key };
		let pki: Self = Self { ca: dir.path().join("ca.crt"), dir };
		fs::write(&pki.ca, ca.cert.pem()).map_err(|err| format!("write CA: {err}"))?;
		pki.leaf(&ca, "remote", vec![SanType::IpAddress(IpAddr::from(REMOTE_IP))])?;
		pki.leaf(&ca, "inner", Vec::new())?;
		return Ok(pki);
	}

	fn leaf(&self, ca: &CertifiedKey<KeyPair>, name: &str, sans: Vec<SanType>) -> Result<(), String> {
		let key: KeyPair = KeyPair::generate().map_err(|err| format!("{name} key: {err}"))?;
		let mut params: CertificateParams = CertificateParams::new(Vec::new()).map_err(|err| format!("{name} params: {err}"))?;
		params.distinguished_name.push(DnType::CommonName, DnValue::Utf8String(name.to_owned()));
		params.subject_alt_names = sans;
		let issuer: Issuer<'_, &KeyPair> =
			Issuer::from_ca_cert_der(ca.cert.der(), &ca.signing_key).map_err(|err| format!("issuer: {err}"))?;
		let cert: Certificate = params.signed_by(&key, &issuer).map_err(|err| format!("{name} cert: {err}"))?;
		fs::write(self.path(name, "crt"), cert.pem()).map_err(|err| format!("write {name} cert: {err}"))?;
		fs::write(self.path(name, "key"), key.serialize_pem()).map_err(|err| format!("write {name} key: {err}"))?;
		return Ok(());
	}

	fn path(&self, name: &str, ext: &str) -> PathBuf {
		return self.dir.path().join(format!("{name}.{ext}"));
	}

	// One table's certificate keys, as TOML literal strings so a Windows path keeps its backslashes.
	fn keys(&self, name: &str) -> String {
		let literal = |path: &Path| return format!("'{}'", path.display());
		return format!(
			"cert_path = {}\nkey_path = {}\nca_cert_path = {}\n",
			literal(&self.path(name, "crt")),
			literal(&self.path(name, "key")),
			literal(&self.ca)
		);
	}
}

fn free_udp_port() -> Result<SocketAddr, String> {
	let socket: UdpSocket = UdpSocket::bind("127.0.0.1:0").map_err(|err| format!("bind udp: {err}"))?;
	return socket.local_addr().map_err(|err| format!("udp addr: {err}"));
}

// Both ends come from config files through `spawn_egress`. The inner has no loopback exception, so
// the inner alone refuses the echo, and only the remote's dial through the uplink reaches it.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "integration test: run with --features integration_tests")]
async fn a_configured_uplink_carries_the_tunnel_to_the_remote_gateway() -> Result<(), String> {
	let echo: SocketAddr = echo_server().await?;
	let authority: String = format!("localhost:{}", echo.port());
	let pki: UplinkPki = UplinkPki::new()?;
	let quic: SocketAddr = free_udp_port()?;

	let remote_body: String =
		format!("{}\n[egress.uplink_listener]\nlisten = \"{quic}\"\n{}", loopback_body(echo, LOOPBACK_EXCEPTIONS), pki.keys("remote"));
	let _remote: Running = start(&remote_body).await?;
	let alone: Running = start(&loopback_body(echo, "")).await?;
	let inner_body: String = format!(
		"{}\n[egress.uplink]\naddress = \"{quic}\"\nserver_name = \"{REMOTE_NAME}\"\n{}",
		loopback_body(echo, ""),
		pki.keys("inner")
	);
	let inner: Running = start(&inner_body).await?;

	let (refused, _) = connect(alone.addr, &authority).await?;
	let (head, mut tunnel) = connect(inner.addr, &authority).await?;
	assert_eq!([refused.status, head.status], [403, 200], "only the uplink differs: {} / {}", refused.text, head.text);
	assert_eq!(echo_through(&mut tunnel).await?, PAYLOAD, "bytes cross both gateways unchanged");
	return Ok(());
}
