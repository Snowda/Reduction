// Write a refusal the way hyper's server encodes a buffered body, in the connection's reused buffer.
use std::io::Write;

use http::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite};

use super::super::outcome::Refusal;
use super::client::{ClientIo, Disposition};
use super::fields::ClientClose;
use super::response::{DateField, RequestMethod};

// The reason hyper writes for a status with no canonical phrase.
const NO_REASON: &str = "<none>";

fn write_head(refusal: Refusal, method: RequestMethod, out: &mut Vec<u8>) {
	let status: StatusCode = refusal.status();
	out.extend_from_slice(b"HTTP/1.1 ");
	out.extend_from_slice(status.as_str().as_bytes());
	out.push(b' ');
	out.extend_from_slice(status.canonical_reason().unwrap_or(NO_REASON).as_bytes());
	out.extend_from_slice(b"\r\n");
	// Writes into a Vec cannot fail.
	if let Some(after) = refusal.retry_after() {
		let _ = write!(out, "retry-after: {}\r\n", after.as_secs());
	}
	// A known length is always written, except a zero for HEAD (hyper's implicit-zero rule).
	let body_len: usize = refusal.message().len();
	if body_len > 0 || method != RequestMethod::Head {
		let _ = write!(out, "content-length: {body_len}\r\n");
	}
}

pub async fn write_refusal<IO: AsyncRead + AsyncWrite + Unpin>(
	client: &mut ClientIo<IO>,
	refusal: Refusal,
	method: RequestMethod,
	close: ClientClose,
) -> Disposition {
	client.out.clear();
	write_head(refusal, method, &mut client.out);
	client.end_head(close, DateField::Absent);
	if method != RequestMethod::Head {
		client.out.extend_from_slice(refusal.message().as_bytes());
	}
	if client.send_out().await.is_err() || close == ClientClose::Close {
		return Disposition::Close;
	}
	return Disposition::KeepAlive;
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use crate::body::Body;
	use bytes::Bytes;
	use http::Response;
	use http_body_util::BodyExt;

	use super::*;
	use crate::test_support::Fail;

	// Every (status, message) the proxy refuses with, plus the Retry-After shapes (503 and the 429 below).
	const REFUSALS: [(StatusCode, &str); 12] = [
		(StatusCode::REQUEST_TIMEOUT, "request body timed out"),
		(StatusCode::FORBIDDEN, "access denied"),
		(StatusCode::FORBIDDEN, "client identity required"),
		(StatusCode::FORBIDDEN, "client certificate lacks a uid attribute"),
		(StatusCode::FORBIDDEN, "revoked"),
		(StatusCode::FORBIDDEN, "caller not admitted to this backend"),
		(StatusCode::NOT_FOUND, "no route matched"),
		(StatusCode::SERVICE_UNAVAILABLE, "queue full"),
		(StatusCode::BAD_GATEWAY, "backend error"),
		(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
		(StatusCode::BAD_REQUEST, "failed to read request body"),
		(StatusCode::BAD_GATEWAY, ""),
	];
	const RETRY_AFTERS: [(u64, &str); 3] =
		[(5, "server is shutting down"), (5, "backend unavailable"), (30, "backend waking; retry shortly")];
	// A status with no canonical reason phrase.
	const UNNAMED_STATUS: u16 = 599;

	// The bytes the raw plane wrote for a whole `Response` before refusals skipped it: the oracle for this writer.
	async fn response_bytes(response: Response<Body>, method: RequestMethod) -> Result<Vec<u8>, Fail> {
		let (parts, body) = response.into_parts();
		let bytes: Bytes = body.collect().await.map_err(|err| fail!("collect: {err:?}"))?.to_bytes();
		let mut out: Vec<u8> = Vec::new();
		out.extend_from_slice(b"HTTP/1.1 ");
		out.extend_from_slice(parts.status.as_str().as_bytes());
		out.push(b' ');
		out.extend_from_slice(parts.status.canonical_reason().unwrap_or(NO_REASON).as_bytes());
		out.extend_from_slice(b"\r\n");
		parts.headers.iter().for_each(|(name, value)| {
			out.extend_from_slice(name.as_str().as_bytes());
			out.extend_from_slice(b": ");
			out.extend_from_slice(value.as_bytes());
			out.extend_from_slice(b"\r\n");
		});
		if !bytes.is_empty() || method != RequestMethod::Head {
			out.extend_from_slice(b"content-length: ");
			out.extend_from_slice(bytes.len().to_string().as_bytes());
			out.extend_from_slice(b"\r\n");
		}
		return Ok(out);
	}

	#[tokio::test]
	async fn every_refusal_heads_match_the_response_it_replaces() -> Result<(), Fail> {
		let unnamed: StatusCode = StatusCode::from_u16(UNNAMED_STATUS).map_err(|err| fail!("{err:?}"))?;
		let plain = REFUSALS.iter().map(|(status, message)| Refusal::new(*status, *message));
		let delayed = RETRY_AFTERS.iter().map(|(secs, message)| Refusal::unavailable(Duration::from_secs(*secs), *message));
		let mut refusals: Vec<Refusal> = plain.chain(delayed).collect();
		refusals.push(Refusal::rate_limited(Duration::from_millis(250)));
		refusals.push(Refusal::new(unnamed, "no canonical reason"));
		for refusal in refusals {
			for method in [RequestMethod::Other, RequestMethod::Head] {
				let mut out: Vec<u8> = Vec::new();
				write_head(refusal, method, &mut out);
				let expected: Vec<u8> = response_bytes(refusal.into_response(), method).await?;
				assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(&expected), "{refusal:?}");
			}
		}
		return Ok(());
	}

	#[test]
	fn heads_match_hyper_for_error_responses() {
		let refusal: Refusal = Refusal::unavailable(Duration::from_secs(5), "draining");
		let mut out: Vec<u8> = Vec::new();
		write_head(refusal, RequestMethod::Other, &mut out);
		assert_eq!(
			String::from_utf8_lossy(&out),
			"HTTP/1.1 503 Service Unavailable\r\nretry-after: 5\r\ncontent-length: 8\r\n"
		);
		let mut head_out: Vec<u8> = Vec::new();
		write_head(Refusal::new(StatusCode::SERVICE_UNAVAILABLE, ""), RequestMethod::Head, &mut head_out);
		assert!(!String::from_utf8_lossy(&head_out).contains("content-length"), "no implicit zero for HEAD");
	}
}
