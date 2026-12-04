// The raw plane's HTTP/2 upstream. The parsed client head goes to a pooled h2 stream. The client gets the
// response in the bytes hyper's h1 server writes (Server::encode_headers, then its body encoder).
use std::fmt::Write;
use std::mem;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use arrayvec::ArrayString;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, DATE, HOST};
use http::request::Parts;
use http::response::Parts as ResponseParts;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;
use tracing::debug;

use super::super::headers::strip_hop_by_hop_headers;
use super::client::{ClientIo, Disposition};
use super::deadline::Deadline;
use super::fields::{ClientClose, is_hop_by_hop, is_nominated, is_proxy_owned, parse_digits};
use super::relay::{Abort, Encoder, RelayLimits, emit_data};
use super::response::{DateField, Encode, RequestMethod};
use super::upstream::Lane;
use crate::config::BackendConfig;
use crate::error::{ReductionError, Result};
use crate::proxy::handler::ProxyState;
use crate::proxy::pool::{H2Body, H2Sender};

// Decimal digits of u64::MAX, the longest content-length the h2 path writes.
const U64_DIGITS: usize = decimal_digits(u64::MAX);
const DECIMAL_RADIX: u64 = 10;

const fn decimal_digits(value: u64) -> usize {
	let mut rest: u64 = value;
	let mut digits: usize = 1;
	while rest >= DECIMAL_RADIX {
		rest /= DECIMAL_RADIX;
		digits += 1;
	}
	return digits;
}

type Polled = Option<std::result::Result<Frame<Bytes>, h2::Error>>;

// What hyper's dispatcher knows of the response body when it writes the head (dispatch.rs poll_write).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyLength {
	// The stream already ended with the head.
	Ended,
	Known(u64),
	Unknown,
}

// The upstream head without Host, rebuilt from on each request: the kept client fields, then the peer's.
#[derive(Default)]
pub struct H2Template {
	pub headers: HeaderMap,
	pub uri: Uri,
}

// The same fields write_template keeps, as http values; None where one fails http's checks (then hyper serves).
pub fn write_h2_template(
	target: &str,
	fields: &[httparse::Header<'_>],
	peer: &HeaderMap,
	out: &mut H2Template,
) -> Option<()> {
	out.uri = Uri::try_from(target).ok()?;
	out.headers.clear();
	fields
		.iter()
		.filter(|field: &&httparse::Header<'_>| {
			return !is_hop_by_hop(field.name) && !is_proxy_owned(field.name) && !is_nominated(field.name, fields);
		})
		.try_for_each(|field: &httparse::Header<'_>| {
			let name: HeaderName = HeaderName::from_bytes(field.name.as_bytes()).ok()?;
			let value: HeaderValue = HeaderValue::from_bytes(field.value).ok()?;
			out.headers.append(name, value);
			return Some(());
		})?;
	peer.iter().for_each(|(name, value): (&HeaderName, &HeaderValue)| {
		out.headers.append(name, value.clone());
	});
	return Some(());
}

// One attempt's head: the template plus this backend's Host. No retry follows the last attempt, so it takes
// the fields and does not copy them.
pub fn attempt_head(template: &mut H2Template, method: &Method, backend: &BackendConfig, is_last: bool) -> Result<Parts> {
	let host: HeaderValue = HeaderValue::from_str(&backend.host)
		.map_err(|e| ReductionError::Forward(format!("invalid host header: {e}").into()))?;
	let (mut head, ()): (Parts, ()) = Request::new(()).into_parts();
	head.method = method.clone();
	if is_last {
		head.uri = mem::take(&mut template.uri);
		head.headers = mem::take(&mut template.headers);
	} else {
		head.uri = template.uri.clone();
		head.headers = template.headers.clone();
	}
	head.headers.insert(HOST, host);
	return Ok(head);
}

// Acquire a pooled stream, then send and await the head before the time-to-headers budget ends.
pub async fn forward_h2(
	state: &ProxyState,
	backend: &BackendConfig,
	(remaining, lane): (Duration, &mut Lane<'_, '_>),
	head: Parts,
	body: Bytes,
) -> Result<Response<H2Body>> {
	let mut sender: H2Sender = state
		.conn_pool
		.acquire_h2(
			backend,
			&state.tls_connector,
			state.timeouts.connect.get(),
			state.timeouts.handshake.get(),
		)
		.await?;
	let response: Response<H2Body> = lane
		.deadline
		.bound(Instant::now() + remaining, sender.send_buffered(head, body))
		.await
		.ok_or_else(|| ReductionError::Forward("send request: timed out".into()))?
		.map_err(|e| ReductionError::Forward(format!("send request: {e}").into()))?;
	let (mut parts, body): (ResponseParts, H2Body) = response.into_parts();
	strip_hop_by_hop_headers(&mut parts.headers);
	return Ok(Response::from_parts(parts, body));
}

// Limited's size hint over the body's own: the cap limits an exact length.
fn body_length(body: &H2Body, cap: u64) -> BodyLength {
	if body.is_end_stream() {
		return BodyLength::Ended;
	}
	return match body.size_hint().exact() {
		Some(len) => BodyLength::Known(len.min(cap)),
		None if cap == 0 => BodyLength::Known(0),
		None => BodyLength::Unknown,
	};
}

fn push_field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
	out.extend_from_slice(name.as_bytes());
	out.extend_from_slice(b": ");
	out.extend_from_slice(value);
	out.extend_from_slice(b"\r\n");
}

// Whether a backend field goes into the client head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keep {
	Write,
	Skip,
}

// hyper's rule for one Content-Length field under `length`; `encode` takes the framing the field gives.
fn length_field(
	length: BodyLength,
	method: RequestMethod,
	encode: &mut Option<Encode>,
	value: &[u8],
) -> std::result::Result<Keep, Abort> {
	return match length {
		BodyLength::Known(len) if encode.is_none() => {
			*encode = Some(Encode::Length(len));
			Ok(Keep::Write)
		}
		BodyLength::Known(_) => Ok(Keep::Skip),
		BodyLength::Unknown => match (*encode, parse_digits(value)) {
			(None, Some(len)) => {
				*encode = Some(Encode::Length(len));
				Ok(Keep::Write)
			}
			(Some(Encode::Length(prev)), Some(len)) if prev == len => Ok(Keep::Skip),
			_ => Err(Abort::Framing),
		},
		BodyLength::Ended if method == RequestMethod::Head => {
			*encode = Some(Encode::Empty);
			Ok(Keep::Write)
		}
		BodyLength::Ended => Ok(Keep::Skip),
	};
}

// The framing hyper picks when no field gave one, and the field it adds for it.
fn added_framing(
	length: BodyLength,
	(can_have_body, is_bodyless_status): (bool, bool),
	out: &mut Vec<u8>,
) -> std::result::Result<Encode, Abort> {
	return match length {
		BodyLength::Unknown if can_have_body => {
			out.extend_from_slice(b"transfer-encoding: chunked\r\n");
			Ok(Encode::Chunked)
		}
		BodyLength::Unknown => Ok(Encode::Empty),
		BodyLength::Ended | BodyLength::Known(0) => {
			if can_have_body {
				out.extend_from_slice(b"content-length: 0\r\n");
			}
			Ok(Encode::Empty)
		}
		BodyLength::Known(_) if is_bodyless_status => Ok(Encode::Empty),
		BodyLength::Known(len) => {
			let mut digits: ArrayString<U64_DIGITS> = ArrayString::new();
			write!(digits, "{len}").map_err(|_| Abort::Framing)?;
			push_field(out, "content-length", digits.as_bytes());
			Ok(Encode::Length(len))
		}
	};
}

fn write_status_line(status: StatusCode, out: &mut Vec<u8>) {
	out.clear();
	out.extend_from_slice(b"HTTP/1.1 ");
	out.extend_from_slice(status.as_str().as_bytes());
	out.push(b' ');
	out.extend_from_slice(status.canonical_reason().unwrap_or("<none>").as_bytes());
	out.extend_from_slice(b"\r\n");
}

// Server::encode_headers: the status line, then every field in map order. Content-Length follows hyper's rule
// for `length`, then hyper's own length or chunked field. The caller ends the head.
fn write_head(
	head: &ResponseParts,
	method: RequestMethod,
	length: BodyLength,
	out: &mut Vec<u8>,
) -> std::result::Result<(Encode, DateField), Abort> {
	let is_bodyless_status: bool = matches!(head.status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
	let can_have_body: bool = method != RequestMethod::Head && !is_bodyless_status;
	write_status_line(head.status, out);
	let mut encode: Option<Encode> = None;
	let mut date: DateField = DateField::Absent;
	head.headers
		.iter()
		.try_for_each(|(name, value): (&HeaderName, &HeaderValue)| {
			if *name == CONTENT_LENGTH && length_field(length, method, &mut encode, value.as_bytes())? == Keep::Skip {
				return Ok(());
			}
			if *name == DATE {
				date = DateField::Present;
			}
			push_field(out, name.as_str(), value.as_bytes());
			return Ok(());
		})?;
	let encode: Encode = match encode {
		Some(encode) => encode,
		None => added_framing(length, (can_have_body, is_bodyless_status), out)?,
	};
	return Ok((if can_have_body { encode } else { Encode::Empty }, date));
}

// The next frame if h2 holds it already, so the head and a ready body leave in one write.
fn ready_frame(body: &mut H2Body) -> Option<Polled> {
	let mut cx: Context<'_> = Context::from_waker(Waker::noop());
	return match Pin::new(body).poll_frame(&mut cx) {
		Poll::Ready(frame) => Some(frame),
		Poll::Pending => None,
	};
}

async fn pump<IO: AsyncRead + AsyncWrite + Unpin>(
	client: &mut ClientIo<IO>,
	body: &mut H2Body,
	(encoder, allowance): (&mut Encoder, &mut u64),
	(idle_timeout, idle): (Duration, &mut Deadline<'_>),
) -> std::result::Result<(), Abort> {
	loop {
		let frame: Polled = match ready_frame(body) {
			Some(frame) => frame,
			None => {
				client.send_out().await.map_err(|_| Abort::Short)?;
				idle.bound(Instant::now() + idle_timeout, body.frame()).await.ok_or(Abort::Short)?
			}
		};
		match frame {
			None => {
				encoder.finish(&mut client.out)?;
				return client.send_out().await.map_err(|_| Abort::Short);
			}
			Some(Err(e)) => {
				debug!(error = %e, "upstream HTTP/2 body failed");
				return Err(Abort::Short);
			}
			// hyper writes trailers only under a Trailer field, and that field is hop-by-hop here.
			Some(Ok(frame)) => {
				if let Ok(data) = frame.into_data() {
					emit_data(encoder, allowance, &data, &mut client.out)?;
				}
				// hyper ends a sized body at its last byte, without a wait for END_STREAM.
				if encoder.is_complete() {
					return client.send_out().await.map_err(|_| Abort::Short);
				}
			}
		}
	}
}

// Write the head, then the body framed as hyper would; a failed body ends the client connection mid-message.
pub async fn relay_h2<IO: AsyncRead + AsyncWrite + Unpin>(
	client: &mut ClientIo<IO>,
	response: Response<H2Body>,
	method: RequestMethod,
	(close, limits): (ClientClose, RelayLimits),
	idle: &mut Deadline<'_>,
) -> Disposition {
	let (head, mut body): (ResponseParts, H2Body) = response.into_parts();
	let length: BodyLength = body_length(&body, limits.max_body_bytes);
	let (encode, date): (Encode, DateField) = match write_head(&head, method, length, &mut client.out) {
		Ok(framing) => framing,
		Err(abort) => {
			debug!(?abort, "upstream HTTP/2 head has no valid framing");
			client.out.clear();
			return Disposition::Close;
		}
	};
	client.end_head(close, date);
	let mut encoder: Encoder = Encoder::new(encode);
	let mut allowance: u64 = limits.max_body_bytes;
	// hyper does not poll a body its encoder has no room for (no body, or a zero length).
	let ended: std::result::Result<(), Abort> = if encode == Encode::Empty || encoder.is_complete() {
		client.send_out().await.map_err(|_| Abort::Short)
	} else {
		pump(client, &mut body, (&mut encoder, &mut allowance), (limits.idle_timeout, idle)).await
	};
	if let Err(abort) = ended {
		debug!(?abort, "raw HTTP/2 relay stopped before the body ended");
		return Disposition::Close;
	}
	if close == ClientClose::Close {
		return Disposition::Close;
	}
	return Disposition::KeepAlive;
}

#[cfg(test)]
mod tests {
	use std::net::SocketAddr;
	use std::pin::pin;
	use std::result::Result;

	use h2::server::{self, SendResponse};
	use h2::{Reason, RecvStream, SendStream};
	use tokio::io::{AsyncReadExt, DuplexStream, duplex};
	use tokio::net::TcpListener;
	use tokio::time::{Sleep, sleep};
	use tokio_rustls::TlsAcceptor;

	use super::super::deadline::unarmed;
	use super::super::testutil::{BACKEND_HOST, PEER, backend_config, refused_addr, server_config, state};
	use super::*;
	use crate::config::BackendProtocol;

	#[test]
	fn u64_digits_counts_the_decimal_digits_of_u64_max() {
		assert_eq!(U64_DIGITS, u64::MAX.to_string().len(), "18446744073709551615 has 20 digits");
		assert_eq!([decimal_digits(0), decimal_digits(9), decimal_digits(10)], [1, 1, 2], "a digit is added at each power of ten");
	}
	use crate::proxy::pool::Shard;
	use crate::test_support::LOOPBACK_ANY;
	use crate::test_support::Fail;

	const ODD_STATUS: u16 = 599;
	const BUDGET: Duration = Duration::from_secs(5);
	const SHORT_BUDGET: Duration = Duration::from_millis(200);
	const IDLE_TIMEOUT: Duration = Duration::from_millis(200);
	// Longer than any case, so a held stream stays open while the case runs.
	const HOLD: Duration = Duration::from_secs(30);
	const CHUNK_GAP: Duration = Duration::from_millis(20);
	const BODY_CAP: u64 = 64;
	const OVER_CAP: usize = 100;
	const PIPE_BYTES: usize = 64 * 1024;
	// The echo backend copies the Host it got into this field.
	const SEEN_HOST: &str = "x-seen-host";

	type Head = (String, Encode, DateField);

	fn response(status: u16, fields: &[(&'static str, &'static str)]) -> Result<ResponseParts, Fail> {
		let mut head: Response<()> = Response::new(());
		*head.status_mut() = StatusCode::from_u16(status).map_err(|err| fail!("{err:?}"))?;
		fields.iter().for_each(|&(name, value): &(&'static str, &'static str)| {
			head.headers_mut().append(name, HeaderValue::from_static(value));
		});
		return Ok(head.into_parts().0);
	}

	// The head bytes and framing for one case, or the abort.
	fn written(
		status: u16,
		fields: &[(&'static str, &'static str)],
		method: RequestMethod,
		length: BodyLength,
	) -> Result<std::result::Result<Head, Abort>, Fail> {
		let mut out: Vec<u8> = Vec::new();
		return Ok(write_head(&response(status, fields)?, method, length, &mut out)
			.map(|(encode, date): (Encode, DateField)| (String::from_utf8_lossy(&out).into_owned(), encode, date)));
	}

	// The same, for a case that must produce a head.
	fn head(status: u16, fields: &[(&'static str, &'static str)], method: RequestMethod, length: BodyLength) -> Result<Head, Fail> {
		return written(status, fields, method, length)?.map_err(|abort: Abort| fail!("{abort:?}"));
	}

	fn h2_backend(addr: SocketAddr) -> Result<BackendConfig, Fail> {
		return Ok(backend_config(addr)?.with_protocol(BackendProtocol::H2));
	}

	#[test]
	fn a_known_length_keeps_the_backend_field_and_frames_by_it() -> Result<(), Fail> {
		let known: Head = head(200, &[("content-length", "5"), ("x-a", "1")], RequestMethod::Other, BodyLength::Known(5))?;
		let want: Head = ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\nx-a: 1\r\n".to_owned(), Encode::Length(5), DateField::Absent);
		assert_eq!(known, want);
		let added: Head = head(200, &[], RequestMethod::Other, BodyLength::Known(3))?;
		assert_eq!((added.0.as_str(), added.1), ("HTTP/1.1 200 OK\r\ncontent-length: 3\r\n", Encode::Length(3)), "hyper adds it");
		return Ok(());
	}

	#[test]
	fn an_unknown_length_is_chunked_unless_a_valid_field_gives_one() -> Result<(), Fail> {
		let chunked: Head = head(200, &[], RequestMethod::Other, BodyLength::Unknown)?;
		assert_eq!((chunked.0.as_str(), chunked.1), ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n", Encode::Chunked));
		let twice: [(&'static str, &'static str); 2] = [("content-length", "5"), ("content-length", "5")];
		let agreed: Head = head(200, &twice, RequestMethod::Other, BodyLength::Unknown)?;
		assert_eq!((agreed.0.matches("content-length").count(), agreed.1), (1, Encode::Length(5)), "{}", agreed.0);
		let headless: Head = head(200, &[], RequestMethod::Head, BodyLength::Unknown)?;
		assert_eq!((headless.0.as_str(), headless.1), ("HTTP/1.1 200 OK\r\n", Encode::Empty), "HEAD is never chunked");
		let refused: [&[(&'static str, &'static str)]; 2] =
			[&[("content-length", "abc")], &[("content-length", "5"), ("content-length", "6")]];
		refused.into_iter().try_for_each(|fields: &[(&'static str, &'static str)]| -> Result<(), Fail> {
			let outcome: std::result::Result<Head, Abort> = written(200, fields, RequestMethod::Other, BodyLength::Unknown)?;
			assert_eq!(outcome.map(|(text, _, _)| text), Err(Abort::Framing), "{fields:?}: hyper refuses the head");
			return Ok(());
		})?;
		return Ok(());
	}

	#[test]
	fn an_ended_body_drops_the_length_except_for_head() -> Result<(), Fail> {
		let ended: Head = head(200, &[("content-length", "7")], RequestMethod::Other, BodyLength::Ended)?;
		assert_eq!((ended.0.as_str(), ended.1), ("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n", Encode::Empty));
		let headed: Head = head(200, &[("content-length", "42")], RequestMethod::Head, BodyLength::Ended)?;
		assert_eq!((headed.0.as_str(), headed.1), ("HTTP/1.1 200 OK\r\ncontent-length: 42\r\n", Encode::Empty));
		let bare_head: Head = head(200, &[], RequestMethod::Head, BodyLength::Ended)?;
		assert_eq!(bare_head.0, "HTTP/1.1 200 OK\r\n", "no implicit zero on a HEAD reply");
		return Ok(());
	}

	#[test]
	fn bodyless_statuses_carry_no_body_or_added_length() -> Result<(), Fail> {
		let no_content: Head = head(204, &[], RequestMethod::Other, BodyLength::Ended)?;
		assert_eq!((no_content.0.as_str(), no_content.1), ("HTTP/1.1 204 No Content\r\n", Encode::Empty));
		let not_modified: Head = head(304, &[], RequestMethod::Other, BodyLength::Known(9))?;
		assert_eq!((not_modified.0.as_str(), not_modified.1), ("HTTP/1.1 304 Not Modified\r\n", Encode::Empty));
		let declared: Head = head(204, &[("content-length", "4")], RequestMethod::Other, BodyLength::Known(4))?;
		assert_eq!(declared.1, Encode::Empty, "hyper trusts the field but never sends a 204 body");
		return Ok(());
	}

	#[test]
	fn the_reason_is_canonical_and_a_date_is_noticed() -> Result<(), Fail> {
		let odd: Head = head(ODD_STATUS, &[("date", "x")], RequestMethod::Other, BodyLength::Known(0))?;
		assert!(odd.0.starts_with("HTTP/1.1 599 <none>\r\n"), "{}", odd.0);
		assert_eq!(odd.2, DateField::Present, "the caller then adds no Date");
		return Ok(());
	}

	#[test]
	fn the_template_keeps_end_to_end_fields_then_the_peers() -> Result<(), Fail> {
		let fields: [httparse::Header<'_>; 5] = [
			httparse::Header { name: "Host", value: b"client" },
			httparse::Header { name: "Connection", value: b"keep-alive, X-Hop" },
			httparse::Header { name: "X-Hop", value: b"1" },
			httparse::Header { name: "X-Forwarded-For", value: b"6.6.6.6" },
			httparse::Header { name: "Content-Type", value: b"text/plain" },
		];
		let mut peer: HeaderMap = HeaderMap::new();
		peer.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
		let mut template: H2Template = H2Template::default();
		write_h2_template("/a?b=1", &fields, &peer, &mut template).ok_or("valid fields")?;
		let kept: Vec<(&str, &[u8])> = template
			.headers
			.iter()
			.map(|(name, value): (&HeaderName, &HeaderValue)| (name.as_str(), value.as_bytes()))
			.collect();
		assert_eq!(kept, [("content-type", &b"text/plain"[..]), ("x-forwarded-for", &b"1.2.3.4"[..])]);
		assert_eq!(template.uri, "/a?b=1");
		let bad: [httparse::Header<'_>; 1] = [httparse::Header { name: "x-bad", value: b"a\x01b" }];
		assert!(write_h2_template("/", &bad, &peer, &mut template).is_none(), "a value http refuses goes to hyper");
		return Ok(());
	}

	#[test]
	fn each_attempt_adds_host_and_only_the_last_takes_the_template() -> Result<(), Fail> {
		let mut template: H2Template = H2Template {
			headers: HeaderMap::new(),
			uri: Uri::from_static("/x"),
		};
		template.headers.insert("x-kept", HeaderValue::from_static("1"));
		let backend: BackendConfig = h2_backend(PEER.0)?;
		let first: Parts = attempt_head(&mut template, &Method::GET, &backend, false).map_err(|err| fail!("{err}"))?;
		assert_eq!(first.headers.get(HOST).map(HeaderValue::as_bytes), Some(BACKEND_HOST.as_bytes()));
		assert_eq!((first.uri.path(), first.headers.len()), ("/x", 2));
		assert_eq!(template.headers.len(), 1, "a retry may follow, so the template stays whole");
		let last: Parts = attempt_head(&mut template, &Method::GET, &backend, true).map_err(|err| fail!("{err}"))?;
		assert_eq!((last.uri.path(), last.headers.len()), ("/x", 2));
		assert!(template.headers.is_empty(), "the last attempt took the fields");
		let bad: BackendConfig = backend.with_host("bad\u{1}host").map_err(|err| fail!("{err:?}"))?;
		let refused: Result<Parts, ReductionError> = attempt_head(&mut template, &Method::GET, &bad, false);
		assert!(matches!(&refused, Err(ReductionError::Forward(msg)) if msg.starts_with("invalid host header")), "{refused:?}");
		return Ok(());
	}

	fn reply(fields: &[(&'static str, &'static str)]) -> Response<()> {
		let mut head: Response<()> = Response::new(());
		fields.iter().for_each(|&(name, value): &(&'static str, &'static str)| {
			head.headers_mut().append(name, HeaderValue::from_static(value));
		});
		return head;
	}

	// Keep a stream open, unanswered or unfinished, past the end of the case.
	async fn hold<T>(held: T) {
		sleep(HOLD).await;
		drop(held);
	}

	// The request body back, with the Host the proxy sent and a hop-by-hop field the proxy must strip.
	async fn echo(mut request: Request<RecvStream>, mut respond: SendResponse<Bytes>) -> Result<(), h2::Error> {
		let host: HeaderValue = request.headers_mut().remove(HOST).unwrap_or(HeaderValue::from_static("none"));
		let mut body: RecvStream = request.into_body();
		let mut echoed: Vec<u8> = Vec::new();
		while let Some(chunk) = body.data().await {
			let chunk: Bytes = chunk?;
			body.flow_control().release_capacity(chunk.len())?;
			echoed.extend_from_slice(&chunk);
		}
		let mut head: Response<()> = reply(&[("proxy-authenticate", "Basic")]);
		head.headers_mut().insert(SEEN_HOST, host);
		respond.send_response(head, false)?.send_data(Bytes::from(echoed), true)?;
		return Ok(());
	}

	// What the scripted backend does after a response head.
	#[derive(Debug, Clone, Copy)]
	enum Step {
		Data(&'static [u8]),
		// Data with END_STREAM.
		Last(&'static [u8]),
		Gap,
		Trailers,
		Reset,
		Hold,
	}

	type Script = (&'static [(&'static str, &'static str)], &'static [Step]);

	// Each path's head fields and the steps after the head; no steps ends the stream with the head.
	fn script(path: &str) -> Script {
		return match path {
			"/known" => (&[("content-length", "5")], &[Step::Last(b"hello")]),
			"/sized-open" => (&[("content-length", "3")], &[Step::Data(b"abc"), Step::Hold]),
			"/stall-body" => (&[("content-length", "10")], &[Step::Data(b"abc"), Step::Hold]),
			"/stream" => (&[], &[Step::Data(b"ab"), Step::Gap, Step::Last(b"cd")]),
			"/trailers" => (&[], &[Step::Data(b"x"), Step::Trailers]),
			"/reset" => (&[], &[Step::Data(b"ab"), Step::Gap, Step::Reset]),
			"/big" => (&[], &[Step::Last(&[b'x'; OVER_CAP])]),
			_ => (&[], &[]),
		};
	}

	async fn play(mut stream: SendStream<Bytes>, steps: &[Step]) -> Result<(), h2::Error> {
		for step in steps {
			match *step {
				Step::Data(bytes) => stream.send_data(Bytes::from_static(bytes), false)?,
				Step::Last(bytes) => stream.send_data(Bytes::from_static(bytes), true)?,
				Step::Gap => sleep(CHUNK_GAP).await,
				Step::Trailers => {
					let mut trailers: HeaderMap = HeaderMap::new();
					trailers.insert("x-t", HeaderValue::from_static("t"));
					stream.send_trailers(trailers)?;
				}
				Step::Reset => stream.send_reset(Reason::INTERNAL_ERROR),
				Step::Hold => {
					hold(stream).await;
					return Ok(());
				}
			}
		}
		return Ok(());
	}

	// The scripted backend's answer to one request, chosen by its path. A HEAD gets its head alone.
	async fn answer(request: Request<RecvStream>, mut respond: SendResponse<Bytes>) -> Result<(), h2::Error> {
		if request.method() == Method::HEAD {
			respond.send_response(reply(&[("content-length", "5")]), true)?;
			return Ok(());
		}
		if request.uri().path() == "/echo" {
			return echo(request, respond).await;
		}
		let (fields, steps): Script = match request.uri().path() {
			"/refuse" => {
				respond.send_reset(Reason::REFUSED_STREAM);
				return Ok(());
			}
			"/stall-head" => {
				hold(respond).await;
				return Ok(());
			}
			path => script(path),
		};
		let stream: SendStream<Bytes> = respond.send_response(reply(fields), steps.is_empty())?;
		return play(stream, steps).await;
	}

	// A TLS backend that speaks h2 with prior knowledge, as the pool dials it; `answer` gives each reply.
	async fn spawn_h2_backend() -> Result<SocketAddr, Fail> {
		let acceptor: &'static TlsAcceptor = Box::leak(Box::new(TlsAcceptor::from(server_config()?)));
		let listener: TcpListener = TcpListener::bind(LOOPBACK_ANY)
			.await
			.map_err(|err| fail!("bind backend: {err:?}"))?;
		let addr: SocketAddr = listener.local_addr().map_err(|err| fail!("backend address: {err:?}"))?;
		tokio::spawn(async move {
			while let Ok((tcp, _)) = listener.accept().await {
				tokio::spawn(async move {
					let Ok(tls) = acceptor.accept(tcp).await else {
						return;
					};
					let Ok(mut conn) = server::handshake(tls).await else {
						return;
					};
					while let Some(Ok((request, respond))) = conn.accept().await {
						tokio::spawn(answer(request, respond));
					}
				});
			}
		});
		return Ok(addr);
	}

	struct Fixture {
		state: &'static ProxyState,
		backend: BackendConfig,
	}

	fn fixture_at(addr: SocketAddr) -> Result<Fixture, Fail> {
		return Ok(Fixture {
			state: state(addr)?,
			backend: h2_backend(addr)?,
		});
	}

	async fn forward(fixture: &Fixture, (method, path, body): (Method, &str, Bytes), remaining: Duration) -> Result<Response<H2Body>, Fail> {
		let mut template: H2Template = H2Template {
			headers: HeaderMap::new(),
			uri: Uri::try_from(path).map_err(|err| fail!("{err:?}"))?,
		};
		let head: Parts = attempt_head(&mut template, &method, &fixture.backend, true).map_err(|err| fail!("{err}"))?;
		let timer: Pin<&mut Sleep> = pin!(unarmed());
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let mut lane: Lane<'_, '_> = Lane {
			shard: Shard::FIRST,
			deadline: &mut deadline,
		};
		return forward_h2(fixture.state, &fixture.backend, (remaining, &mut lane), head, body)
			.await
			.map_err(|err| fail!("{err}"));
	}

	async fn forward_err(fixture: &Fixture, path: &str, remaining: Duration) -> Result<Fail, Fail> {
		return match forward(fixture, (Method::GET, path, Bytes::new()), remaining).await {
			Ok(response) => Err(fail!("{path}: expected an error, got {}", response.status())),
			Err(err) => Ok(err),
		};
	}

	async fn relay_into(
		client: &mut ClientIo<DuplexStream>,
		response: Response<H2Body>,
		(method, close): (RequestMethod, ClientClose),
	) -> (Disposition, Duration) {
		let limits: RelayLimits = RelayLimits {
			idle_timeout: IDLE_TIMEOUT,
			max_body_bytes: BODY_CAP,
		};
		let timer: Pin<&mut Sleep> = pin!(unarmed());
		let mut idle: Deadline<'_> = Deadline::new(timer);
		let start: Instant = Instant::now();
		let disposition: Disposition = relay_h2(client, response, method, (close, limits), &mut idle).await;
		return (disposition, start.elapsed());
	}

	// What the client got, without the Date field (counted in `dates`, since its value moves).
	struct Relayed {
		text: String,
		dates: usize,
		disposition: Disposition,
		elapsed: Duration,
	}

	async fn relayed(fixture: &Fixture, path: &str, (method, close): (RequestMethod, ClientClose)) -> Result<Relayed, Fail> {
		let wire: Method = if method == RequestMethod::Head { Method::HEAD } else { Method::GET };
		let response: Response<H2Body> = forward(fixture, (wire, path, Bytes::new()), BUDGET).await?;
		let (mut peer, proxy_side): (DuplexStream, DuplexStream) = duplex(PIPE_BYTES);
		let mut client: ClientIo<DuplexStream> = ClientIo::new(proxy_side);
		let (disposition, elapsed): (Disposition, Duration) = relay_into(&mut client, response, (method, close)).await;
		drop(client);
		let mut bytes: Vec<u8> = Vec::new();
		peer.read_to_end(&mut bytes).await.map_err(|err| fail!("read client side: {err:?}"))?;
		let raw: String = String::from_utf8_lossy(&bytes).into_owned();
		return Ok(Relayed {
			dates: raw.matches("\r\ndate: ").count(),
			text: raw.split_inclusive("\r\n").filter(|line: &&str| !line.starts_with("date: ")).collect(),
			disposition,
			elapsed,
		});
	}

	#[tokio::test]
	async fn forward_h2_sends_host_and_body_and_strips_hop_by_hop_fields() -> Result<(), Fail> {
		let fixture: Fixture = fixture_at(spawn_h2_backend().await?)?;
		let response: Response<H2Body> = forward(&fixture, (Method::POST, "/echo", Bytes::from_static(b"ping")), BUDGET).await?;
		assert_eq!(response.headers().get(SEEN_HOST).map(HeaderValue::as_bytes), Some(BACKEND_HOST.as_bytes()));
		assert!(response.headers().get("proxy-authenticate").is_none(), "the backend sent it; hop-by-hop fields stop here");
		let body: Bytes = response.into_body().collect().await.map_err(|err| fail!("collect: {err}"))?.to_bytes();
		assert_eq!(&body[..], b"ping", "the buffered request body reaches the backend whole");
		return Ok(());
	}

	#[tokio::test]
	async fn forward_h2_errors_name_the_step_that_failed() -> Result<(), Fail> {
		let fixture: Fixture = fixture_at(spawn_h2_backend().await?)?;
		let start: Instant = Instant::now();
		let stalled: Fail = forward_err(&fixture, "/stall-head", SHORT_BUDGET).await?;
		let waited: Duration = start.elapsed();
		assert!(stalled.text().contains("send request: timed out"), "{stalled}");
		assert!(waited >= SHORT_BUDGET && waited < BUDGET, "the head budget, not the case budget, ends it: {waited:?}");
		let refused: Fail = forward_err(&fixture, "/refuse", BUDGET).await?;
		assert!(refused.text().contains("send request: ") && !refused.text().contains("timed out"), "{refused}");
		let undialable: Fail = forward_err(&fixture_at(refused_addr().await?)?, "/known", BUDGET).await?;
		assert!(!undialable.text().contains("send request"), "a failed dial fails before any send: {undialable}");
		return Ok(());
	}

	#[tokio::test]
	async fn a_complete_body_is_framed_like_hyper_and_keeps_the_client() -> Result<(), Fail> {
		let fixture: Fixture = fixture_at(spawn_h2_backend().await?)?;
		let chunked: &str = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
		let cases: [(&str, RequestMethod, String); 5] = [
			("/known", RequestMethod::Other, "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello".to_owned()),
			("/known", RequestMethod::Head, "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n".to_owned()),
			("/empty", RequestMethod::Other, "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_owned()),
			("/stream", RequestMethod::Other, format!("{chunked}2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n")),
			("/trailers", RequestMethod::Other, format!("{chunked}1\r\nx\r\n0\r\n\r\n")),
		];
		for (path, method, want) in cases {
			let got: Relayed = relayed(&fixture, path, (method, ClientClose::KeepAlive)).await?;
			assert_eq!(got.text, want, "{path} {method:?}");
			assert_eq!((got.dates, got.disposition), (1, Disposition::KeepAlive), "{path} {method:?}");
		}
		return Ok(());
	}

	#[tokio::test]
	async fn a_client_close_is_announced_and_a_sized_body_ends_at_its_last_byte() -> Result<(), Fail> {
		let fixture: Fixture = fixture_at(spawn_h2_backend().await?)?;
		let closing: Relayed = relayed(&fixture, "/known", (RequestMethod::Other, ClientClose::Close)).await?;
		assert_eq!(closing.text, "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello");
		assert_eq!(closing.disposition, Disposition::Close);
		let open: Relayed = relayed(&fixture, "/sized-open", (RequestMethod::Other, ClientClose::KeepAlive)).await?;
		assert_eq!(open.text, "HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc");
		assert_eq!(open.disposition, Disposition::KeepAlive);
		assert!(open.elapsed < IDLE_TIMEOUT, "no wait for END_STREAM after the last byte: {:?}", open.elapsed);
		return Ok(());
	}

	#[tokio::test]
	async fn a_body_that_fails_midway_closes_the_client_after_what_was_sent() -> Result<(), Fail> {
		let fixture: Fixture = fixture_at(spawn_h2_backend().await?)?;
		let keep: (RequestMethod, ClientClose) = (RequestMethod::Other, ClientClose::KeepAlive);
		let stalled: Relayed = relayed(&fixture, "/stall-body", keep).await?;
		assert_eq!(stalled.text, "HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc");
		assert_eq!(stalled.disposition, Disposition::Close);
		assert!(stalled.elapsed >= IDLE_TIMEOUT && stalled.elapsed < BUDGET, "the idle timeout ends it: {:?}", stalled.elapsed);
		let reset: Relayed = relayed(&fixture, "/reset", keep).await?;
		assert_eq!(reset.text, "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n", "no last chunk after a reset");
		assert_eq!(reset.disposition, Disposition::Close);
		let big: Relayed = relayed(&fixture, "/big", keep).await?;
		assert!(!big.text.contains('x') && !big.text.contains("0\r\n\r\n"), "nothing past the cap is sent: {}", big.text);
		assert_eq!(big.disposition, Disposition::Close);
		return Ok(());
	}

	#[tokio::test]
	async fn a_client_that_left_ends_the_relay() -> Result<(), Fail> {
		let fixture: Fixture = fixture_at(spawn_h2_backend().await?)?;
		let response: Response<H2Body> = forward(&fixture, (Method::GET, "/stream", Bytes::new()), BUDGET).await?;
		let (peer, proxy_side): (DuplexStream, DuplexStream) = duplex(PIPE_BYTES);
		drop(peer);
		let mut client: ClientIo<DuplexStream> = ClientIo::new(proxy_side);
		let (disposition, elapsed): (Disposition, Duration) =
			relay_into(&mut client, response, (RequestMethod::Other, ClientClose::KeepAlive)).await;
		assert_eq!(disposition, Disposition::Close, "a failed client write is never kept alive");
		assert!(elapsed < IDLE_TIMEOUT, "the write error ends it, not the idle timeout: {elapsed:?}");
		return Ok(());
	}
}
