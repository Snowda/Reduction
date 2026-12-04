// Parse a backend's response head and write the client's head from it. Framing follows hyper exactly:
// Client::decoder for how the body is read, then Server::encode for how it is sent on.
use std::mem;

use http::StatusCode;

use super::super::policy::RetryAfterField;
use super::fields::{MAX_HEADERS, has_token, is_hop_by_hop, is_nominated, parse_digits};
use crate::error::{ReductionError, Result};

const HTTP_10_MINOR: u8 = 0;
const SWITCHING_PROTOCOLS: u16 = StatusCode::SWITCHING_PROTOCOLS.as_u16();

// How the backend delimits the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decode {
	Empty,
	Length(u64),
	Chunked,
	UntilClose,
}

// How the client's copy is delimited: no body, exact length, re-chunked, or until the proxy closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encode {
	Empty,
	Length(u64),
	Chunked,
	UntilClose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reuse {
	KeepAlive,
	Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateField {
	Present,
	Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestMethod {
	Head,
	Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseFacts {
	pub status: StatusCode,
	pub decode: Decode,
	pub encode: Encode,
	pub upstream: Reuse,
	pub date: DateField,
	pub retry_after: RetryAfterField,
}

pub enum ParsedHead {
	Final(ResponseFacts),
	Informational,
	Partial,
}

// Content-Length as hyper reads it: absent, every value agreeing (comma lists allowed), or invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Length {
	Absent,
	Valid(u64),
	Invalid,
}

struct FieldScan<'b> {
	length: Length,
	// The first Content-Length field, which hyper writes on verbatim.
	first_length: Option<&'b [u8]>,
	transfer_encoding: Option<&'b [u8]>,
	has_close: bool,
	has_keep_alive: bool,
	date: DateField,
	retry_after: RetryAfterField,
}

fn forward_error(message: &str) -> ReductionError {
	return ReductionError::Forward(format!("parse response head: {message}").into());
}

// headers::content_length_parse_all_values, one field at a time.
fn merge_length(length: Length, value: &[u8]) -> Length {
	let Ok(text) = str::from_utf8(value) else {
		return Length::Invalid;
	};
	return text.split(',').fold(length, |acc: Length, item: &str| {
		return match (acc, parse_digits(item.trim().as_bytes())) {
			(Length::Invalid, _) | (_, None) => Length::Invalid,
			(Length::Absent, Some(n)) => Length::Valid(n),
			(Length::Valid(prev), Some(n)) if prev == n => Length::Valid(n),
			(Length::Valid(_), Some(_)) => Length::Invalid,
		};
	});
}

fn scan<'b>(fields: &[httparse::Header<'b>]) -> FieldScan<'b> {
	let empty: FieldScan<'b> = FieldScan {
		length: Length::Absent,
		first_length: None,
		transfer_encoding: None,
		has_close: false,
		has_keep_alive: false,
		date: DateField::Absent,
		retry_after: RetryAfterField::Absent,
	};
	return fields.iter().fold(empty, |mut found: FieldScan<'b>, field: &httparse::Header<'b>| {
		let name: &str = field.name;
		if name.eq_ignore_ascii_case("content-length") {
			found.length = merge_length(found.length, field.value);
			found.first_length.get_or_insert(field.value);
		} else if name.eq_ignore_ascii_case("transfer-encoding") {
			found.transfer_encoding = Some(field.value);
		} else if name.eq_ignore_ascii_case("connection") {
			found.has_close |= has_token(field.value, "close");
			found.has_keep_alive |= has_token(field.value, "keep-alive");
		} else if name.eq_ignore_ascii_case("date") {
			found.date = DateField::Present;
		} else if name.eq_ignore_ascii_case("retry-after") {
			found.retry_after = RetryAfterField::Present;
		}
		return found;
	});
}

// headers::is_chunked_ on the last Transfer-Encoding field: its last coding must be chunked.
fn is_chunked(value: &[u8]) -> bool {
	return str::from_utf8(value).is_ok_and(|text: &str| {
		return text
			.rsplit(',')
			.next()
			.is_some_and(|coding: &str| coding.trim().eq_ignore_ascii_case("chunked"));
	});
}

// Client::decoder (status 1xx and 101 are handled by the caller).
fn decode(status: StatusCode, method: RequestMethod, minor: u8, found: &FieldScan<'_>) -> Result<Decode> {
	if matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED) || method == RequestMethod::Head {
		return Ok(Decode::Empty);
	}
	if let Some(coding) = found.transfer_encoding {
		if minor == HTTP_10_MINOR {
			return Err(forward_error("HTTP/1.0 cannot have Transfer-Encoding"));
		}
		return Ok(if is_chunked(coding) { Decode::Chunked } else { Decode::UntilClose });
	}
	return match found.length {
		Length::Valid(0) => Ok(Decode::Empty),
		Length::Valid(n) => Ok(Decode::Length(n)),
		Length::Invalid => Err(forward_error("invalid Content-Length")),
		Length::Absent => Ok(Decode::UntilClose),
	};
}

// Whether the client head keeps the backend's first Content-Length field where it stands, as hyper does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LengthField {
	InPlace,
	Omit,
}

// The client's framing and its length field, as Server::encode_headers derives them.
fn encode(
	decoded: Decode,
	status: StatusCode,
	method: RequestMethod,
	minor: u8,
	found: &FieldScan<'_>,
) -> Result<(Encode, LengthField)> {
	return match decoded {
		// hyper fails a HEAD reply with two length fields after the head is half-written; one is sent here.
		Decode::Empty if method == RequestMethod::Head => Ok((Encode::Empty, LengthField::InPlace)),
		// RFC 9110 forbids a length on 204/304. Release hyper echoes the backend's (debug hyper asserts).
		Decode::Empty if matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED) => {
			Ok((Encode::Empty, LengthField::Omit))
		}
		Decode::Empty => Ok((Encode::Empty, LengthField::InPlace)),
		Decode::Length(n) => Ok((Encode::Length(n), LengthField::InPlace)),
		Decode::Chunked | Decode::UntilClose => match found.first_length {
			// A length beside a transfer coding: hyper sends the decoded body under that one length.
			Some(value) => match (found.length, parse_digits(value)) {
				(Length::Valid(n), Some(first)) if n == first => Ok((Encode::Length(n), LengthField::InPlace)),
				_ => Err(forward_error("conflicting Content-Length beside Transfer-Encoding")),
			},
			None if minor == HTTP_10_MINOR => Ok((Encode::UntilClose, LengthField::Omit)),
			None => Ok((Encode::Chunked, LengthField::Omit)),
		},
	};
}

const fn reuse(minor: u8, found: &FieldScan<'_>) -> Reuse {
	let is_keep_alive: bool = if minor == HTTP_10_MINOR {
		found.has_keep_alive && !found.has_close
	} else {
		!found.has_close
	};
	return if is_keep_alive { Reuse::KeepAlive } else { Reuse::Close };
}

// Status line, then the backend's fields in place minus hop-by-hop and extra lengths, then any chunked
// coding. The caller adds Connection, Date and the blank line.
fn write_head(
	minor: u8,
	status: StatusCode,
	reason: &str,
	fields: &[httparse::Header<'_>],
	framing: (Encode, LengthField),
	out: &mut Vec<u8>,
) {
	out.clear();
	out.extend_from_slice(if minor == HTTP_10_MINOR { b"HTTP/1.0 " } else { b"HTTP/1.1 " });
	out.extend_from_slice(status.as_str().as_bytes());
	out.push(b' ');
	out.extend_from_slice(reason.as_bytes());
	out.extend_from_slice(b"\r\n");
	let mut is_length_due: bool = framing.1 == LengthField::InPlace;
	fields
		.iter()
		.filter(|field: &&httparse::Header<'_>| {
			if field.name.eq_ignore_ascii_case("content-length") {
				return mem::replace(&mut is_length_due, false);
			}
			return !is_hop_by_hop(field.name) && !is_nominated(field.name, fields);
		})
		.for_each(|field: &httparse::Header<'_>| {
			out.extend_from_slice(field.name.as_bytes());
			out.extend_from_slice(b": ");
			out.extend_from_slice(field.value);
			out.extend_from_slice(b"\r\n");
		});
	if framing.0 == Encode::Chunked {
		out.extend_from_slice(b"transfer-encoding: chunked\r\n");
	}
}

// Parse one response head from `buf`: the outcome and the bytes it spans. A final head's client copy is in `out`.
pub fn parse_response(buf: &[u8], method: RequestMethod, out: &mut Vec<u8>) -> Result<(ParsedHead, usize)> {
	let mut fields: [httparse::Header<'_>; MAX_HEADERS] = [httparse::EMPTY_HEADER; MAX_HEADERS];
	let mut res: httparse::Response<'_, '_> = httparse::Response::new(&mut fields);
	let len: usize = match res.parse(buf) {
		Ok(httparse::Status::Complete(len)) => len,
		Ok(httparse::Status::Partial) => return Ok((ParsedHead::Partial, 0)),
		Err(e) => return Err(forward_error(&e.to_string())),
	};
	let (Some(code), Some(minor)) = (res.code, res.version) else {
		return Err(forward_error("incomplete status line"));
	};
	let status: StatusCode = StatusCode::from_u16(code).map_err(|e| forward_error(&e.to_string()))?;
	if code == SWITCHING_PROTOCOLS {
		return Err(forward_error("unrequested protocol switch"));
	}
	if status.is_informational() {
		return Ok((ParsedHead::Informational, len));
	}
	let found: FieldScan<'_> = scan(res.headers);
	let decoded: Decode = decode(status, method, minor, &found)?;
	let framing: (Encode, LengthField) = encode(decoded, status, method, minor, &found)?;
	write_head(minor, status, res.reason.unwrap_or(""), res.headers, framing, out);
	return Ok((
		ParsedHead::Final(ResponseFacts {
			status,
			decode: decoded,
			encode: framing.0,
			upstream: reuse(minor, &found),
			date: found.date,
			retry_after: found.retry_after,
		}),
		len,
	));
}

#[cfg(test)]
mod tests {
	use std::result::Result;

	use super::*;
	use crate::test_support::Fail;

	fn final_head(head: &[u8], method: RequestMethod) -> Result<(ResponseFacts, String), Fail> {
		let mut out: Vec<u8> = Vec::new();
		return match parse_response(head, method, &mut out) {
			Ok((ParsedHead::Final(facts), len)) if len == head.len() => Ok((facts, String::from_utf8_lossy(&out).into_owned())),
			Ok((_, len)) => Err(fail!("not a complete final head (len {len})")),
			Err(err) => Err(fail!("{err}")),
		};
	}

	#[test]
	fn a_sized_response_keeps_its_length_and_drops_hop_fields() -> Result<(), Fail> {
		let (facts, head) = final_head(
			b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\n\
			Keep-Alive: timeout=5\r\nContent-Length: 5\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n",
			RequestMethod::Other,
		)?;
		assert_eq!(facts.decode, Decode::Length(5));
		assert_eq!(facts.encode, Encode::Length(5));
		assert_eq!(facts.upstream, Reuse::KeepAlive);
		assert_eq!(facts.date, DateField::Present);
		assert_eq!(
			head,
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n",
			"the length stays where the backend put it"
		);
		return Ok(());
	}

	// F15: the breaker reads Retry-After from a raw head as hyper's path reads it from the HeaderMap, any case.
	#[test]
	fn a_retry_after_field_is_noticed_and_kept() -> Result<(), Fail> {
		let (held, head) = final_head(b"HTTP/1.1 503 Service Unavailable\r\nretry-AFTER: 1\r\nContent-Length: 0\r\n\r\n", RequestMethod::Other)?;
		assert_eq!(held.retry_after, RetryAfterField::Present);
		assert!(head.contains("retry-AFTER: 1\r\n"), "the client still gets the field: {head}");
		let (bare, _) = final_head(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n", RequestMethod::Other)?;
		assert_eq!(bare.retry_after, RetryAfterField::Absent);
		return Ok(());
	}

	#[test]
	fn framing_matches_hyper_for_every_delimiter() -> Result<(), Fail> {
		let cases: [(&[u8], RequestMethod, Decode, Encode, &str); 8] = [
			(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", RequestMethod::Other, Decode::Chunked, Encode::Chunked, "transfer-encoding: chunked\r\n"),
			(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", RequestMethod::Other, Decode::UntilClose, Encode::Chunked, "transfer-encoding: chunked\r\n"),
			(b"HTTP/1.1 200 OK\r\n\r\n", RequestMethod::Other, Decode::UntilClose, Encode::Chunked, "transfer-encoding: chunked\r\n"),
			(b"HTTP/1.0 200 OK\r\n\r\n", RequestMethod::Other, Decode::UntilClose, Encode::UntilClose, "HTTP/1.0 200 OK\r\n"),
			(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", RequestMethod::Other, Decode::Empty, Encode::Empty, "Content-Length: 0\r\n"),
			(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", RequestMethod::Other, Decode::Empty, Encode::Empty, "No Content\r\n"),
			(b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n", RequestMethod::Head, Decode::Empty, Encode::Empty, "Content-Length: 42\r\n"),
			(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n", RequestMethod::Other, Decode::Chunked, Encode::Length(3), "Content-Length: 3\r\n"),
		];
		cases.into_iter().try_for_each(|(raw, method, decoded, encoded, tail)| -> Result<(), Fail> {
			let (facts, head) = final_head(raw, method)?;
			let label: String = String::from_utf8_lossy(raw).into_owned();
			assert_eq!((facts.decode, facts.encode), (decoded, encoded), "{label}");
			assert!(head.ends_with(tail), "{label} -> {head:?}");
			assert!(!head.to_ascii_lowercase().contains("transfer-encoding: gzip"), "codings are hop-by-hop");
			return Ok(());
		})?;
		return Ok(());
	}

	#[test]
	fn the_204_and_304_heads_carry_no_length() -> Result<(), Fail> {
		let (_, head) = final_head(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 7\r\n\r\n", RequestMethod::Other)?;
		assert!(!head.contains("content-length"), "{head}");
		return Ok(());
	}

	#[test]
	fn connection_close_and_http10_retire_the_upstream() -> Result<(), Fail> {
		let (closing, _) = final_head(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", RequestMethod::Other)?;
		assert_eq!(closing.upstream, Reuse::Close);
		let (old, _) = final_head(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", RequestMethod::Other)?;
		assert_eq!(old.upstream, Reuse::Close);
		let (old_kept, _) = final_head(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n", RequestMethod::Other)?;
		assert_eq!(old_kept.upstream, Reuse::KeepAlive);
		return Ok(());
	}

	#[test]
	fn lengths_merge_like_content_length_parse_all() {
		assert_eq!(merge_length(Length::Absent, b"5, 5"), Length::Valid(5));
		assert_eq!(merge_length(Length::Valid(5), b"5"), Length::Valid(5));
		assert_eq!(merge_length(Length::Valid(5), b"6"), Length::Invalid);
		assert_eq!(merge_length(Length::Absent, b"5,"), Length::Invalid, "an empty item is not a number");
		assert_eq!(merge_length(Length::Absent, b"-5"), Length::Invalid);
	}

	#[test]
	fn smuggling_shapes_are_refused() {
		let refused: [&[u8]; 6] = [
			b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
			b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
			b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
			b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
			b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
			b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\n\r\n",
		];
		refused.iter().for_each(|raw: &&[u8]| {
			let mut out: Vec<u8> = Vec::new();
			assert!(parse_response(raw, RequestMethod::Other, &mut out).is_err(), "{:?}", String::from_utf8_lossy(raw));
		});
	}

	#[test]
	fn informational_heads_are_skipped_and_partial_heads_wait() -> Result<(), Fail> {
		let mut out: Vec<u8> = Vec::new();
		let interim: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
		match parse_response(interim, RequestMethod::Other, &mut out) {
			Ok((ParsedHead::Informational, len)) => assert_eq!(len, interim.len()),
			_ => return Err(Fail::from("a 100 is skipped")),
		}
		assert!(matches!(
			parse_response(b"HTTP/1.1 200 OK\r\nContent-", RequestMethod::Other, &mut out),
			Ok((ParsedHead::Partial, 0))
		));
		return Ok(());
	}

	#[test]
	fn a_custom_reason_is_kept_verbatim() -> Result<(), Fail> {
		let (_, head) = final_head(b"HTTP/1.1 599 Odd Thing\r\nContent-Length: 0\r\n\r\n", RequestMethod::Other)?;
		assert!(head.starts_with("HTTP/1.1 599 Odd Thing\r\n"), "{head}");
		return Ok(());
	}
}
