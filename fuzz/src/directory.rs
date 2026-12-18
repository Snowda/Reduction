//! An ACME directory behind TLS 1.3 that answers one request with the fuzz bytes, read through `AcmeHttp`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
use rcgen::{CertificateParams, CertifiedKey, KeyPair};
use reduction::resolve::Resolver;
use reduction::tls::acme::AcmeHttp;
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::fixture;

const TLS_HOST: &str = "localhost";
const HEAD_END: &[u8] = b"\r\n\r\n";
const CONTENT_LENGTH: &str = "content-length";
// The directory closes after its reply, so the client must finish well inside this.
const ANSWER_WAIT: Duration = Duration::from_secs(5);

/// What the client made of the reply: refused, or a status with its body (None if the body read failed).
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
	Refused,
	Accepted { status: StatusCode, body: Option<Bytes> },
}

pub struct Directory {
	runtime: Runtime,
	client: AcmeHttp,
	acceptor: TlsAcceptor,
	// Holds the trusted root's PEM file for the client's lifetime.
	_root: NamedTempFile,
}

/// One exchange: a new directory replies with `reply` and closes. Err is a harness fault or a hang.
pub fn answer(directory: &Directory, reply: &[u8]) -> Result<Answer, String> {
	return directory.runtime.block_on(exchange(&directory.client, directory.acceptor.clone(), reply.to_vec()));
}

static DIRECTORY: OnceLock<Result<Directory, String>> = OnceLock::new();

/// The client and the TLS acceptor, built once per process. Err says why they could not start.
pub fn get() -> Result<&'static Directory, &'static str> {
	return DIRECTORY.get_or_init(|| return start()).as_ref().map_err(String::as_str);
}

fn start() -> Result<Directory, String> {
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
	let runtime: Runtime = Builder::new_current_thread().enable_all().build().map_err(|e| format!("directory runtime: {e}"))?;
	let key: KeyPair = KeyPair::generate().map_err(|e| format!("directory key: {e}"))?;
	let issued: CertifiedKey<KeyPair> = CertificateParams::new(vec![TLS_HOST.to_owned()])
		.and_then(|params| return params.self_signed(&key))
		.map(|cert| return CertifiedKey { cert, signing_key: key })
		.map_err(|e| format!("directory cert: {e}"))?;
	let root: NamedTempFile = NamedTempFile::new().map_err(|e| format!("root file: {e}"))?;
	std::fs::write(root.path(), issued.cert.pem()).map_err(|e| format!("root file: {e}"))?;
	let client: AcmeHttp = AcmeHttp::with_roots(root.path(), &Resolver::System).map_err(|e| format!("directory client: {e}"))?;
	let key_der: PrivateKeyDer<'static> = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()));
	let shared: Arc<ServerConfig> = fixture::tls_server(issued.cert.der().clone(), key_der)?;
	let mut server: ServerConfig = ServerConfig::clone(&shared);
	// HTTP/1.1 only, so the reply bytes are an HTTP/1.1 response and not HTTP/2 frames.
	server.alpn_protocols = vec![b"http/1.1".to_vec()];
	return Ok(Directory { runtime, client, acceptor: TlsAcceptor::from(Arc::new(server)), _root: root });
}

// Accept one TLS connection, read the request head, write `reply` and close.
async fn serve_once(listener: TcpListener, acceptor: TlsAcceptor, reply: Vec<u8>) {
	let Ok((tcp, _)) = listener.accept().await else { return };
	let Ok(mut tls) = acceptor.accept(tcp).await else { return };
	let mut head: Vec<u8> = Vec::new();
	while !head.windows(HEAD_END.len()).any(|window| return window == HEAD_END) {
		if !matches!(tls.read_buf(&mut head).await, Ok(read) if read > 0) {
			return;
		}
	}
	let _ = tls.write_all(&reply).await;
	let _ = tls.shutdown().await;
}

async fn exchange(client: &AcmeHttp, acceptor: TlsAcceptor, reply: Vec<u8>) -> Result<Answer, String> {
	let listener: TcpListener =
		TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await.map_err(|e| format!("bind: {e}"))?;
	let port: u16 = listener.local_addr().map_err(|e| format!("directory addr: {e}"))?.port();
	tokio::spawn(serve_once(listener, acceptor, reply));
	let req: Request<BodyWrapper<Bytes>> = Request::get(format!("https://{TLS_HOST}:{port}/directory"))
		.body(BodyWrapper::default())
		.map_err(|e| format!("request: {e}"))?;
	let answered = async move {
		let Ok(response) = AcmeHttp::request(client, req).await else {
			return Answer::Refused;
		};
		let BytesResponse { parts, mut body } = response;
		return Answer::Accepted { status: parts.status, body: body.into_bytes().await.ok() };
	};
	return timeout(ANSWER_WAIT, answered).await.map_err(|_| return format!("no answer within {ANSWER_WAIT:?}"));
}

// A reply the client must accept: one HTTP/1.1 head with a final status, a Content-Length header alone, and
// exactly that many body bytes. Returns the status and the body.
fn plain(reply: &[u8]) -> Option<(u16, &[u8])> {
	let mut headers: [httparse::Header<'_>; 1] = [httparse::EMPTY_HEADER; 1];
	let mut head: httparse::Response<'_, '_> = httparse::Response::new(&mut headers);
	let Ok(httparse::Status::Complete(head_len)) = head.parse(reply) else { return None };
	let (version, code) = (head.version?, head.code?);
	let [header] = head.headers else { return None };
	let body: &[u8] = reply.get(head_len..)?;
	let length: usize = std::str::from_utf8(header.value).ok().filter(|v| return v.bytes().all(|b| return b.is_ascii_digit()))?.parse().ok()?;
	let is_plain: bool = version == 1
		&& (200..600).contains(&code)
		&& code != 204
		&& code != 304
		&& header.name.eq_ignore_ascii_case(CONTENT_LENGTH)
		&& length == body.len();
	return is_plain.then_some((code, body));
}

/// The invariant: the client accepts a plain reply with its status and body. Any other accepted reply names a status
/// written in the reply and carries no more body than the reply held. A refusal is fine.
pub fn check(reply: &[u8], answer: &Result<Answer, String>) -> Result<(), String> {
	let answer: &Answer = answer.as_ref().map_err(String::clone)?;
	if let Some((code, body)) = plain(reply) {
		let expected: Answer =
			Answer::Accepted { status: StatusCode::from_u16(code).map_err(|e| e.to_string())?, body: Some(Bytes::copy_from_slice(body)) };
		return if *answer == expected { Ok(()) } else { Err(format!("a plain reply must be read as {expected:?}, got {answer:?}")) };
	}
	let Answer::Accepted { status, body } = answer else { return Ok(()) };
	if !reply.windows(3).any(|digits| return digits == status.as_str().as_bytes()) {
		return Err(format!("status {status} is not in the reply"));
	}
	if body.as_ref().is_some_and(|body| return body.len() > reply.len()) {
		return Err(format!("a {}-byte body from a {}-byte reply", body.as_ref().map_or(0, Bytes::len), reply.len()));
	}
	return Ok(());
}

#[cfg(test)]
mod tests {
	use super::*;

	const DIRECTORY_JSON: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";

	#[test]
	fn a_plain_reply_is_read_with_its_status_and_body() -> Result<(), String> {
		let answer: Result<Answer, String> = answer(get()?, DIRECTORY_JSON);
		assert_eq!(answer, Ok(Answer::Accepted { status: StatusCode::OK, body: Some(Bytes::from_static(b"{}")) }), "the control reply");
		return check(DIRECTORY_JSON, &answer);
	}

	#[test]
	fn the_oracle_flags_an_answer_the_reply_does_not_hold() {
		let invented: Result<Answer, String> = Ok(Answer::Accepted { status: StatusCode::IM_A_TEAPOT, body: None });
		let too_long: Result<Answer, String> = Ok(Answer::Accepted { status: StatusCode::OK, body: Some(Bytes::from_static(b"0123")) });
		assert!(check(b"HTTP/1.1 200 OK\r\n\r\n", &invented).is_err(), "418 is not in the reply");
		assert!(check(b"200", &too_long).is_err(), "a 4-byte body from a 3-byte reply");
		assert!(check(DIRECTORY_JSON, &Ok(Answer::Refused)).is_err(), "a plain reply must not be refused");
		assert!(check(b"garbage", &Ok(Answer::Refused)).is_ok(), "refusing garbage is fine");
		assert!(check(b"", &Err("hang".to_owned())).is_err(), "a hang fails");
	}
}
