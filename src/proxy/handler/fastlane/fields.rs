// Header-field rules on raw head bytes, matching what hyper's HeaderMap path does with the same names.
use std::fmt::Write;

use arrayvec::ArrayString;
use http::{HeaderMap, HeaderName, HeaderValue};

use super::super::headers::IP_TEXT_LEN;
use crate::reserved_headers::{
	FORWARDING_HEADERS, HEADER_CLIENT_ID, HEADER_CLIENT_SPKI, HEADER_X_FORWARDED_FOR, HEADER_X_REAL_IP, HOP_BY_HOP_HEADERS,
	IDENTITY_HEADERS, connection_options,
};
use crate::config::MAX_COMMON_NAME_LEN;
use crate::tls::identity::SPKI_HEX_LEN;
use crate::transport::ConnectAddr;

// hyper's DEFAULT_MAX_HEADERS: a head with more fields is hyper's to refuse.
pub const MAX_HEADERS: usize = 100;
const DECIMAL_RADIX: u64 = 10;
const DELETE: u8 = 0x7f;
const FIRST_VISIBLE: u8 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientClose {
	KeepAlive,
	Close,
}

#[must_use]
pub fn is_one_of(name: &str, names: &[HeaderName]) -> bool {
	return names.iter().any(|known: &HeaderName| known.as_str().eq_ignore_ascii_case(name));
}

#[must_use]
pub fn is_hop_by_hop(name: &str) -> bool {
	return is_one_of(name, &HOP_BY_HOP_HEADERS);
}

// Proxy-owned request fields: the client's values are dropped and the proxy writes its own.
#[must_use]
pub fn is_proxy_owned(name: &str) -> bool {
	return name.eq_ignore_ascii_case("host") || is_one_of(name, &FORWARDING_HEADERS) || is_one_of(name, &IDENTITY_HEADERS);
}

// HeaderValue::to_str's rule: visible ASCII or tab, else the value reads as no text at all.
fn as_text(value: &[u8]) -> Option<&str> {
	if !value
		.iter()
		.all(|b: &u8| *b == b'\t' || (FIRST_VISIBLE..DELETE).contains(b))
	{
		return None;
	}
	return str::from_utf8(value).ok();
}

// headers::connection_has: a comma-separated token list, each token trimmed and case-folded.
#[must_use]
pub fn has_token(value: &[u8], token: &str) -> bool {
	return as_text(value).is_some_and(|text: &str| text.split(',').any(|item: &str| item.trim().eq_ignore_ascii_case(token)));
}

// strip_hop_by_hop_headers also removes every field a Connection value names, by the same rule.
#[must_use]
pub fn is_nominated(name: &str, fields: &[httparse::Header<'_>]) -> bool {
	return fields
		.iter()
		.filter(|field: &&httparse::Header<'_>| field.name.eq_ignore_ascii_case("connection"))
		.flat_map(|field: &httparse::Header<'_>| connection_options(field.value))
		.any(|option: HeaderName| option.as_str().eq_ignore_ascii_case(name));
}

// hyper's from_digits: ASCII digits only (no sign, no space), checked against overflow.
#[must_use]
pub fn parse_digits(bytes: &[u8]) -> Option<u64> {
	if bytes.is_empty() {
		return None;
	}
	return bytes.iter().try_fold(0u64, |total: u64, b: &u8| {
		if !b.is_ascii_digit() {
			return None;
		}
		return total.checked_mul(DECIMAL_RADIX)?.checked_add(u64::from(b - b'0'));
	});
}

// HeaderValue::from_str's rule for the values the proxy writes itself.
#[must_use]
pub fn is_valid_value(text: &str) -> bool {
	return text.bytes().all(|b: u8| (b >= FIRST_VISIBLE && b != DELETE) || b == b'\t');
}

fn push_field(out: &mut Vec<u8>, name: &str, value: &str) {
	out.extend_from_slice(name.as_bytes());
	out.extend_from_slice(b": ");
	out.extend_from_slice(value.as_bytes());
	out.extend_from_slice(b"\r\n");
}

// The identity half of `PeerFields`: the device id (checked as a header value) and the SPKI hash in hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IdentityFields {
	device_id: ArrayString<MAX_COMMON_NAME_LEN>,
	spki: ArrayString<SPKI_HEX_LEN>,
}

// The client address and identity fields that each upstream head carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerFields {
	ip: ArrayString<IP_TEXT_LEN>,
	identity: Option<IdentityFields>,
}

impl PeerFields {
	// None where hyper's path fails the request on an invalid value. The connection then goes to hyper.
	#[must_use]
	pub fn new(peer: ConnectAddr) -> Option<Self> {
		let mut ip: ArrayString<IP_TEXT_LEN> = ArrayString::new();
		write!(ip, "{}", peer.0.ip()).ok()?;
		let identity: Option<IdentityFields> = match peer.1 {
			Some(identity) if !is_valid_value(identity.device_id.as_str()) => return None,
			Some(identity) => Some(IdentityFields {
				device_id: identity.device_id,
				spki: identity.spki_hex(),
			}),
			None => None,
		};
		return Some(Self { ip, identity });
	}

	// The (name, value) pairs in wire order.
	fn pairs(&self) -> impl Iterator<Item = (&'static HeaderName, &str)> {
		let ip: [(&'static HeaderName, &str); 2] = [(&HEADER_X_FORWARDED_FOR, &self.ip), (&HEADER_X_REAL_IP, &self.ip)];
		let identity = self.identity.iter().flat_map(|id: &IdentityFields| {
			return [(&HEADER_CLIENT_ID, id.device_id.as_str()), (&HEADER_CLIENT_SPKI, id.spki.as_str())];
		});
		return ip.into_iter().chain(identity);
	}

	// The fields as HTTP/1.1 lines, added to the end of an upstream head.
	pub fn write_lines(&self, out: &mut Vec<u8>) {
		self.pairs().for_each(|(name, value): (&'static HeaderName, &str)| push_field(out, name.as_str(), value));
	}

	// The same fields as http values for an HTTP/2 upstream. A parser of the lines trims the space before a value.
	#[must_use]
	pub fn headers(&self) -> Option<HeaderMap> {
		let mut headers: HeaderMap = HeaderMap::new();
		self.pairs().try_for_each(|(name, value): (&'static HeaderName, &str)| {
			let value: HeaderValue = HeaderValue::from_bytes(value.as_bytes().trim_ascii_start()).ok()?;
			headers.append(name, value);
			return Some(());
		})?;
		return Some(headers);
	}
}

#[cfg(test)]
mod tests {
	use std::net::SocketAddr;

	use super::*;
	use crate::tls::PeerIdentity;
	use crate::test_support::Fail;

	#[test]
	fn hop_by_hop_and_proxy_owned_names_fold_case() {
		assert!(is_hop_by_hop("Transfer-Encoding"));
		assert!(is_hop_by_hop("keep-alive"));
		assert!(!is_hop_by_hop("content-length"));
		assert!(is_proxy_owned("HOST"));
		assert!(is_proxy_owned("X-Forwarded-Proto"));
		assert!(is_proxy_owned("x-reduction-client-spki"));
		assert!(!is_proxy_owned("x-request-id"));
	}

	#[test]
	fn tokens_follow_connection_has() {
		assert!(has_token(b"keep-alive, Close", "close"));
		assert!(has_token(b" close ", "close"));
		assert!(!has_token(b"closed", "close"), "whole tokens only");
		assert!(!has_token(b"close\x80", "close"), "a value with obs-text has no tokens");
	}

	#[test]
	fn connection_nominates_fields_to_strip() {
		let fields: [httparse::Header<'_>; 2] = [
			httparse::Header {
				name: "Connection",
				value: b"keep-alive, X-Debug",
			},
			httparse::Header {
				name: "x-debug",
				value: b"1",
			},
		];
		assert!(is_nominated("x-debug", &fields));
		assert!(!is_nominated("x-other", &fields));
		let obs_text: [httparse::Header<'_>; 1] = [httparse::Header {
			name: "Connection",
			value: b"keep-al\xde\xa2ve, X-Hop",
		}];
		assert!(is_nominated("x-hop", &obs_text), "an obs-text item must not hide the names beside it");
	}

	#[test]
	fn digits_are_strict() {
		assert_eq!(parse_digits(b"0"), Some(0));
		assert_eq!(parse_digits(b"48"), Some(48));
		assert_eq!(parse_digits(b"18446744073709551615"), Some(u64::MAX));
		[&b""[..], b"+1", b"-1", b" 1", b"1 ", b"0x10", b"18446744073709551616", b"4,4"]
			.iter()
			.for_each(|bad: &&[u8]| assert_eq!(parse_digits(bad), None, "{:?}", String::from_utf8_lossy(bad)));
	}

	const SPKI: [u8; 32] = [7; 32];

	fn fields_for(device_id: Option<&str>) -> Result<Option<PeerFields>, Fail> {
		let addr: SocketAddr = "10.1.2.3:4000".parse().map_err(|err| fail!("{err:?}"))?;
		let identity: Option<PeerIdentity> = device_id.map(|id: &str| PeerIdentity::from_cn_for_test(id, SPKI)).transpose()?;
		return Ok(PeerFields::new(ConnectAddr(addr, identity)));
	}

	fn lines(fields: &PeerFields) -> String {
		let mut out: Vec<u8> = Vec::new();
		fields.write_lines(&mut out);
		return String::from_utf8_lossy(&out).into_owned();
	}

	// The oracle for `headers`: the HTTP/1.1 lines as a parser reads them, with the space before each value trimmed.
	fn parsed_lines(text: &str) -> Result<HeaderMap, Fail> {
		let mut headers: HeaderMap = HeaderMap::new();
		text.split_terminator("\r\n").try_for_each(|line: &str| {
			let (name, value): (&str, &str) = line.split_once(':').ok_or(fail!("no colon: {line:?}"))?;
			let name: HeaderName = HeaderName::from_bytes(name.as_bytes()).map_err(|err| fail!("{err:?}"))?;
			let value: HeaderValue = HeaderValue::from_str(value.trim_ascii_start()).map_err(|err| fail!("{err:?}"))?;
			headers.append(name, value);
			return Ok::<(), Fail>(());
		})?;
		return Ok(headers);
	}

	#[test]
	fn peer_fields_carry_ip_and_identity_in_order() -> Result<(), Fail> {
		let anonymous: PeerFields = fields_for(None)?.ok_or("anonymous peer")?;
		assert_eq!(lines(&anonymous), "x-forwarded-for: 10.1.2.3\r\nx-real-ip: 10.1.2.3\r\n");
		let named: PeerFields = fields_for(Some("dev-1"))?.ok_or("named peer")?;
		let hex: String = "07".repeat(SPKI.len());
		assert_eq!(
			lines(&named),
			format!("x-forwarded-for: 10.1.2.3\r\nx-real-ip: 10.1.2.3\r\nx-reduction-client-id: dev-1\r\nx-reduction-client-spki: {hex}\r\n")
		);
		return Ok(());
	}

	// Both planes carry the same fields: the h2 map equals the h1 lines as a parser reads them.
	#[test]
	fn the_h2_headers_are_the_h1_lines_as_parsed() -> Result<(), Fail> {
		return [None, Some("dev-1"), Some(" spaced\tid "), Some("caf\u{e9}")].iter().try_for_each(|id: &Option<&str>| {
			let fields: PeerFields = fields_for(*id)?.ok_or(fail!("{id:?} is a valid value"))?;
			let headers: HeaderMap = fields.headers().ok_or(fail!("{id:?} headers"))?;
			assert_eq!(headers, parsed_lines(&lines(&fields))?, "{id:?}");
			assert_eq!(headers.len(), if id.is_some() { 4 } else { 2 }, "{id:?}");
			return Ok(());
		});
	}

	#[test]
	fn a_device_id_http_refuses_sends_the_connection_to_hyper() -> Result<(), Fail> {
		return ["a\r\nx-evil: 1", "a\u{1}b", "a\u{7f}b"].iter().try_for_each(|id: &&str| {
			assert_eq!(fields_for(Some(id))?, None, "{id:?}");
			return Ok(());
		});
	}
}
