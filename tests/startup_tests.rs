// Tests of the real binary: they start `reduction` with a config file, so every startup step runs as in
// production. A device redials the QUIC `[listen]` listener and resumes on a ticket of the loaded files.

mod support;

use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use http::StatusCode;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, Endpoint, VarInt};
use rcgen::{BasicConstraints, Certificate, CertificateParams, CertifiedKey, DnType, DnValue, IsCa, Issuer, KeyPair, SanType};
use reduction::health_endpoint::{PROBE_TIMEOUT, probe_readyz};
use reduction::tls::{ReloadingServerVerifier, build_client_config};
use reduction::transport::quic::StreamType;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tempfile::TempDir;
use tokio::process::{Child, Command};
use tokio::time::{Instant, sleep, timeout};

use support::Context;

// The proxy's own startup, from process spawn to a 200 on /readyz.
const STARTUP_WAIT: Duration = Duration::from_secs(30);
const READY_POLL: Duration = Duration::from_millis(100);
// Time for the listener's tickets to reach the device after a handshake.
const TICKET_WAIT: Duration = Duration::from_millis(300);
const CLOSE_CODE: u32 = 0;
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
// The server leaf carries the loopback IP SAN, so the device names the proxy by its address.
const SERVER_NAME: &str = "127.0.0.1";
// The route needs a backend. The device opens no stream, so the proxy never dials it.
const UNUSED_BACKEND: &str = "127.0.0.1:9";
// A refusal reply is a status line, a few headers and a short body.
const MAX_REPLY_BYTES: usize = 4096;

// PEM files for one CA, the proxy's server leaf and a device leaf. They live as long as `dir`.
struct Pki {
	dir: TempDir,
}

impl Pki {
	fn new() -> Result<Self, String> {
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		let pki: Self = Self { dir: TempDir::new().context("temp dir")? };
		let key: KeyPair = KeyPair::generate().context("CA key")?;
		let mut params: CertificateParams = CertificateParams::new(Vec::new()).context("CA params")?;
		params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		params.distinguished_name.push(DnType::CommonName, DnValue::Utf8String("startup test CA".to_owned()));
		let cert: Certificate = params.self_signed(&key).context("CA cert")?;
		let ca: CertifiedKey<KeyPair> = CertifiedKey { cert, signing_key: key };
		fs::write(pki.path("ca", "crt"), ca.cert.pem()).context("write CA")?;
		pki.leaf(&ca, "server", vec![SanType::IpAddress(LOOPBACK)])?;
		pki.leaf(&ca, "device-1", Vec::new())?;
		return Ok(pki);
	}

	fn leaf(&self, ca: &CertifiedKey<KeyPair>, name: &str, sans: Vec<SanType>) -> Result<(), String> {
		let key: KeyPair = KeyPair::generate().context("leaf key")?;
		let mut params: CertificateParams = CertificateParams::new(Vec::new()).context("leaf params")?;
		params.distinguished_name.push(DnType::CommonName, DnValue::Utf8String(name.to_owned()));
		params.subject_alt_names = sans;
		let issuer: Issuer<'_, &KeyPair> = Issuer::from_ca_cert_der(ca.cert.der(), &ca.signing_key).context("issuer")?;
		let cert: Certificate = params.signed_by(&key, &issuer).context("leaf cert")?;
		fs::write(self.path(name, "crt"), cert.pem()).context("write leaf cert")?;
		fs::write(self.path(name, "key"), key.serialize_pem()).context("write leaf key")?;
		return Ok(());
	}

	fn path(&self, name: &str, ext: &str) -> PathBuf {
		return self.dir.path().join(format!("{name}.{ext}"));
	}
}

// A TOML literal string, so a Windows path keeps its backslashes.
fn literal(path: &Path) -> String {
	return format!("'{}'", path.display());
}

// A port the OS gave out and took back. The proxy binds it a moment later.
fn free_udp_port() -> Result<u16, String> {
	return Ok(UdpSocket::bind((LOOPBACK, 0)).context("free UDP port")?.local_addr().context("UDP addr")?.port());
}

fn free_tcp_port() -> Result<u16, String> {
	return Ok(StdTcpListener::bind((LOOPBACK, 0)).context("free TCP port")?.local_addr().context("TCP addr")?.port());
}

// The proxy process, its `[listen]` address and the address of one `[[listeners]]` entry.
// Its log goes to a file in the PKI directory, for a failed test to read.
struct Proxy {
	child: Child,
	quic: SocketAddr,
	managed: SocketAddr,
	log: PathBuf,
}

impl Proxy {
	fn log(&self) -> String {
		return fs::read_to_string(&self.log).unwrap_or_default();
	}
}

// The pools after the base sections: one service on a route and a managed listener, or none at all.
#[derive(Clone, Copy)]
enum Fleet {
	OneService,
	Empty,
}

impl Fleet {
	fn toml(self, managed: SocketAddr) -> String {
		return match self {
			Self::OneService => format!(
				"[[backends]]\nid = \"api\"\naddress = \"{UNUSED_BACKEND}\"\nweight = 1.0\ntransport = \"tcp\"\nscheme = \"http\"\n\n\
				[[routes]]\npath_prefix = \"/api\"\nbackend_id = \"api\"\n\n\
				[[listeners]]\nid = \"svc\"\naddress = \"{managed}\"\nbackend_id = \"api\"\n"
			),
			Self::Empty => String::new(),
		};
	}
}

async fn start_proxy(pki: &Pki, fleet: Fleet) -> Result<Proxy, String> {
	let quic: SocketAddr = SocketAddr::new(LOOPBACK, free_udp_port()?);
	let managed: SocketAddr = SocketAddr::new(LOOPBACK, free_udp_port()?);
	let health: SocketAddr = SocketAddr::new(LOOPBACK, free_tcp_port()?);
	let config: String = format!(
		"[listen]\naddress = \"{quic}\"\ntransport = \"quic\"\n\n\
		[tls.server.manual]\ncert_path = {}\nkey_path = {}\nca_cert_path = {}\n\n\
		[health_endpoint]\nenabled = true\nlisten = \"{health}\"\n\n{}",
		literal(&pki.path("server", "crt")),
		literal(&pki.path("server", "key")),
		literal(&pki.path("ca", "crt")),
		fleet.toml(managed),
	);
	let config_path: PathBuf = pki.dir.path().join("reduction.toml");
	fs::write(&config_path, config).context("write config")?;
	let log: PathBuf = pki.dir.path().join("reduction.log");
	let child: Child = Command::new(env!("CARGO_BIN_EXE_reduction"))
		.arg(&config_path)
		.stdout(Stdio::null())
		.stderr(Stdio::from(File::create(&log).context("log file")?))
		.kill_on_drop(true)
		.spawn()
		.context("spawn reduction")?;
	let mut proxy: Proxy = Proxy { child, quic, managed, log };
	let deadline: Instant = Instant::now() + STARTUP_WAIT;
	while Instant::now() < deadline {
		if let Ok(Some(status)) = proxy.child.try_wait() {
			return Err(format!("the proxy exited with {status}; its log:\n{}", proxy.log()));
		}
		if probe_readyz(health, PROBE_TIMEOUT).await.is_ok_and(|status: StatusCode| return status == StatusCode::OK) {
			return Ok(proxy);
		}
		sleep(READY_POLL).await;
	}
	return Err(format!("the proxy was not ready within {STARTUP_WAIT:?}; its log:\n{}", proxy.log()));
}

// The real verifier with a count of its checks. A resumed handshake checks no server cert.
#[derive(Debug)]
struct CountingVerifier {
	inner: Arc<ReloadingServerVerifier>,
	checks: AtomicU32,
}

impl ServerCertVerifier for CountingVerifier {
	fn verify_server_cert(
		&self,
		end_entity: &CertificateDer<'_>,
		intermediates: &[CertificateDer<'_>],
		server_name: &ServerName<'_>,
		ocsp_response: &[u8],
		now: UnixTime,
	) -> Result<ServerCertVerified, TlsError> {
		self.checks.fetch_add(1, Ordering::SeqCst);
		return self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);
	}

	fn verify_tls12_signature(
		&self,
		message: &[u8],
		cert: &CertificateDer<'_>,
		dss: &DigitallySignedStruct,
	) -> Result<HandshakeSignatureValid, TlsError> {
		return self.inner.verify_tls12_signature(message, cert, dss);
	}

	fn verify_tls13_signature(
		&self,
		message: &[u8],
		cert: &CertificateDer<'_>,
		dss: &DigitallySignedStruct,
	) -> Result<HandshakeSignatureValid, TlsError> {
		return self.inner.verify_tls13_signature(message, cert, dss);
	}

	fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
		return self.inner.supported_verify_schemes();
	}
}

// A device as Molt dials: its own leaf, the CA, and rustls's default resumption.
struct Device {
	endpoint: Endpoint,
	verifier: Arc<CountingVerifier>,
}

fn device(pki: &Pki) -> Result<Device, String> {
	let (mut tls, _identity, trust) =
		build_client_config(&pki.path("device-1", "crt"), &pki.path("device-1", "key"), &pki.path("ca", "crt")).context("device TLS")?;
	let verifier: Arc<CountingVerifier> = Arc::new(CountingVerifier { inner: trust, checks: AtomicU32::new(0) });
	let checked: Arc<dyn ServerCertVerifier> = Arc::<CountingVerifier>::clone(&verifier);
	tls.dangerous().set_certificate_verifier(checked);
	tls.resumption = Resumption::default();
	let crypto: QuicClientConfig = QuicClientConfig::try_from(Arc::new(tls)).context("device QUIC")?;
	let mut endpoint: Endpoint = Endpoint::client(SocketAddr::new(LOOPBACK, 0)).context("device endpoint")?;
	endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
	return Ok(Device { endpoint, verifier });
}

// One connection that waits for its tickets and then closes, so the next dial is a redial.
async fn dial_and_close(device: &Device, addr: SocketAddr) -> Result<(), String> {
	let connecting = device.endpoint.connect(addr, SERVER_NAME).context("connect")?;
	let connection: Connection = connecting.await.context("handshake")?;
	sleep(TICKET_WAIT).await;
	connection.close(VarInt::from_u32(CLOSE_CODE), b"redial");
	return Ok(());
}

// A managed listener binds when its supervisor sees the route table, which can be after /readyz.
// A dial before that gets no reply, so it checks no server cert.
async fn dial_once_bound(device: &Device, addr: SocketAddr) -> Result<(), String> {
	let deadline: Instant = Instant::now() + STARTUP_WAIT;
	while Instant::now() < deadline {
		if dial_and_close(device, addr).await.is_ok() {
			return Ok(());
		}
		sleep(READY_POLL).await;
	}
	return Err(format!("the managed listener at {addr} took no handshake within {STARTUP_WAIT:?}"));
}

// Two dials to `addr`, then the count of server-cert checks: 1 when the redial resumed.
async fn checks_over_redial(device: &Device, proxy: &Proxy, addr: SocketAddr) -> Result<(), String> {
	dial_once_bound(device, addr).await?;
	dial_and_close(device, addr).await?;
	let checks: u32 = device.verifier.checks.load(Ordering::SeqCst);
	if checks != 1 {
		return Err(format!("server-cert checks over two dials to {addr}: {checks}, want 1 (the redial resumes); proxy log:\n{}", proxy.log()));
	}
	return Ok(());
}

// Startup hands the reloadable files to the QUIC listener, so the redial resumes and checks no server cert.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "spawns the reduction binary")]
async fn a_device_redial_resumes_on_the_started_quic_listener() -> Result<(), String> {
	let pki: Pki = Pki::new()?;
	let proxy: Proxy = start_proxy(&pki, Fleet::OneService).await?;
	return checks_over_redial(&device(&pki)?, &proxy, proxy.quic).await;
}

// One HTTP/1.1 request on a new QUIC stream, then the status line of the reply.
async fn status_line(device: &Device, addr: SocketAddr, path: &str) -> Result<String, String> {
	let connection: Connection = device.endpoint.connect(addr, SERVER_NAME).context("connect")?.await.context("handshake")?;
	let (mut send, mut recv) = connection.open_bi().await.context("open stream")?;
	let request: String = format!("GET {path} HTTP/1.1\r\nhost: {SERVER_NAME}\r\nconnection: close\r\n\r\n");
	send.write_all(&[StreamType::Http.byte()]).await.context("stream type")?;
	send.write_all(request.as_bytes()).await.context("request")?;
	// No finish: hyper drops a connection whose read side ends. `connection: close` ends the reply instead.
	let reply: Vec<u8> = timeout(STARTUP_WAIT, recv.read_to_end(MAX_REPLY_BYTES)).await.context("reply wait")?.context("reply")?;
	connection.close(VarInt::from_u32(CLOSE_CODE), b"done");
	let text: String = String::from_utf8_lossy(&reply).into_owned();
	return Ok(text.lines().next().unwrap_or_default().to_owned());
}

// A host with no service installed: no pools at all. The proxy starts and answers 404 on every path.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "spawns the reduction binary")]
async fn an_empty_fleet_starts_and_answers_404() -> Result<(), String> {
	let pki: Pki = Pki::new()?;
	let proxy: Proxy = start_proxy(&pki, Fleet::Empty).await?;
	let device: Device = device(&pki)?;
	let root: String = status_line(&device, proxy.quic, "/").await?;
	let api: String = status_line(&device, proxy.quic, "/api").await?;
	if !root.starts_with("HTTP/1.1 404") || !api.starts_with("HTTP/1.1 404") {
		return Err(format!("status lines '{root}' and '{api}', want 404 for both; proxy log:\n{}", proxy.log()));
	}
	return Ok(());
}

// The managed listener inherits the reloadable files from startup, so a redial there resumes as well.
#[tokio::test]
#[cfg_attr(not(feature = "integration_tests"), ignore = "spawns the reduction binary")]
async fn a_device_redial_resumes_on_a_started_managed_listener() -> Result<(), String> {
	let pki: Pki = Pki::new()?;
	let proxy: Proxy = start_proxy(&pki, Fleet::OneService).await?;
	return checks_over_redial(&device(&pki)?, &proxy, proxy.managed).await;
}
