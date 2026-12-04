// The client side of the raw-plane differential tests: TLS configs, one HTTP/1.1 exchange with the proxy, and
// the parse that splits what came back into normalized responses.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::support::Context;

pub const READ_CHUNK: usize = 4096;
pub const MAX_FIELDS: usize = 64;
pub const HTTP1: &[u8] = b"http/1.1";

pub fn install_crypto() {
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

// A self-signed localhost server that offers `alpn`.
pub fn server_config(alpn: &[u8]) -> Result<Arc<rustls::ServerConfig>, String> {
	install_crypto();
	let key: rcgen::KeyPair = rcgen::KeyPair::generate().context("generate key")?;
	let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).context("cert params")?;
	let cert: rcgen::Certificate = params.self_signed(&key).context("self-sign")?;
	let key_der: PrivatePkcs8KeyDer<'static> = PrivatePkcs8KeyDer::from(key.serialize_der());
	let mut config: rustls::ServerConfig = rustls::ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key_der))
		.context("server config")?;
	config.alpn_protocols = vec![alpn.to_vec()];
	return Ok(Arc::new(config));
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

// A client that trusts any certificate and offers `alpn`.
pub fn client_config(alpn: &[u8]) -> Arc<rustls::ClientConfig> {
	install_crypto();
	let mut config: rustls::ClientConfig = rustls::ClientConfig::builder()
		.dangerous()
		.with_custom_certificate_verifier(Arc::new(NoVerify))
		.with_no_client_auth();
	config.alpn_protocols = vec![alpn.to_vec()];
	return Arc::new(config);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
	Open,
	Closed,
}

// What one exchange saw. `first_byte` is the time from the sent request to the first byte back, if any came.
pub struct Exchanged {
	pub bytes: Vec<u8>,
	pub ending: Ending,
	pub first_byte: Option<Duration>,
}

// Send `request` on a fresh client connection; everything the proxy sent back, and whether it then closed.
pub async fn exchange(proxy: SocketAddr, request: &[u8], window: Duration) -> Result<Exchanged, String> {
	let tcp: TcpStream = TcpStream::connect(proxy).await.context("connect proxy")?;
	let name: ServerName<'static> = ServerName::try_from("localhost").context("server name")?;
	let mut tls = TlsConnector::from(client_config(HTTP1))
		.connect(name, tcp)
		.await
		.context("client TLS")?;
	tls.write_all(request).await.context("send request")?;
	tls.flush().await.context("flush request")?;
	let sent: Instant = Instant::now();
	let mut seen: Exchanged = Exchanged {
		bytes: Vec::new(),
		ending: Ending::Open,
		first_byte: None,
	};
	loop {
		let mut chunk: [u8; READ_CHUNK] = [0; READ_CHUNK];
		match timeout(window, tls.read(&mut chunk)).await {
			Err(_) => return Ok(seen),
			Ok(Ok(0) | Err(_)) => {
				seen.ending = Ending::Closed;
				return Ok(seen);
			}
			Ok(Ok(n)) => {
				seen.first_byte.get_or_insert_with(|| sent.elapsed());
				seen.bytes.extend_from_slice(&chunk[..n]);
			}
		}
	}
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
	return haystack.windows(needle.len()).position(|window| window == needle);
}

// Field names folded, fields sorted by name with same-name order kept, a Date value checked and masked.
// Order across names carries no meaning (RFC 9110 5.3), and hyper's HeaderMap does not keep it either.
pub fn normalize_fields(fields: &[httparse::Header<'_>]) -> Result<Vec<(String, String)>, String> {
	let mut pairs: Vec<(String, String)> = Vec::with_capacity(fields.len());
	for field in fields {
		let name: String = field.name.to_ascii_lowercase();
		let mut value: String = String::from_utf8_lossy(field.value).into_owned();
		if name == "date" {
			httpdate::parse_http_date(&value).context("date is an IMF-fixdate")?;
			value = "*".to_owned();
		}
		pairs.push((name, value));
	}
	pairs.sort_by(|a, b| a.0.cmp(&b.0));
	return Ok(pairs);
}

// The bytes a chunked body spans, chunk lines and trailers included.
fn chunked_len(body: &[u8]) -> Result<usize, String> {
	let mut at: usize = 0;
	loop {
		let line_end: usize = at + find(&body[at..], b"\r\n").context("chunk size line")?;
		let text: &str = str::from_utf8(&body[at..line_end]).context("chunk size text")?;
		let size: usize = usize::from_str_radix(text.split(';').next().unwrap_or("").trim(), 16).context("chunk size")?;
		at = line_end + 2;
		if size > 0 {
			at += size + 2;
			continue;
		}
		loop {
			let end: usize = at + find(&body[at..], b"\r\n").context("trailer line")?;
			let is_blank: bool = end == at;
			at = end + 2;
			if is_blank {
				return Ok(at);
			}
		}
	}
}

// One response as the client saw it; the body keeps its exact framing bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct Message {
	pub status_line: String,
	pub fields: Vec<(String, String)>,
	pub body: String,
}

// Split the client's bytes into responses by their own framing; whatever does not parse is returned raw.
pub fn split_responses(mut bytes: &[u8], is_head: bool) -> Result<(Vec<Message>, String), String> {
	let mut messages: Vec<Message> = Vec::new();
	loop {
		let mut fields: [httparse::Header<'_>; MAX_FIELDS] = [httparse::EMPTY_HEADER; MAX_FIELDS];
		let mut res: httparse::Response<'_, '_> = httparse::Response::new(&mut fields);
		let Ok(httparse::Status::Complete(head_len)) = res.parse(bytes) else {
			return Ok((messages, String::from_utf8_lossy(bytes).into_owned()));
		};
		let code: u16 = res.code.context("status code")?;
		let has_body: bool = !(is_head || code < 200 || code == 204 || code == 304);
		let field = |name: &str| -> Option<&[u8]> {
			return res.headers.iter().find(|f| f.name.eq_ignore_ascii_case(name)).map(|f| f.value);
		};
		let rest: &[u8] = &bytes[head_len..];
		let body_len: usize = if !has_body {
			0
		} else if field("transfer-encoding").is_some() {
			chunked_len(rest)?
		} else if let Some(value) = field("content-length") {
			str::from_utf8(value).context("length text")?.parse::<usize>().context("length")?.min(rest.len())
		} else {
			rest.len()
		};
		let status_line: String = String::from_utf8_lossy(&bytes[..find(bytes, b"\r\n").context("status line")?]).into_owned();
		messages.push(Message {
			status_line,
			fields: normalize_fields(res.headers)?,
			body: String::from_utf8_lossy(&rest[..body_len]).into_owned(),
		});
		bytes = &rest[body_len..];
		if bytes.is_empty() {
			return Ok((messages, String::new()));
		}
	}
}

pub fn field(fields: &[(String, String)], name: &str) -> Vec<String> {
	return fields.iter().filter(|(n, _)| n == name).map(|(_, v)| v.to_owned()).collect();
}
