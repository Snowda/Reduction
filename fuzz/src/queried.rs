//! The `doh_request` target: the DoH request parser on raw bytes. The first byte picks the carrier: even, the
//! rest is a GET's query string; odd, the rest is a POST body.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::Uri;
use reduction::dns_wire::{self, HEADER_LEN, Header};
use reduction::proxy::doh::request::{self, QueryError};

const DOH_PATH: &str = "/dns-query";

/// An accepted query is a DNS query (QR clear, a question), its span ends inside it, and a GET query round-trips
/// through base64url. A refusal is one of the parser's own errors, never a panic.
pub fn check(data: &[u8]) -> Result<(), String> {
	let Some((&selector, rest)) = data.split_first() else {
		return Ok(());
	};
	if selector & 1 == 1 {
		return match request::check_query(rest) {
			Ok(span) => is_query(rest, span.end),
			Err(_) => Ok(()),
		};
	}
	let Ok(text) = std::str::from_utf8(rest) else {
		return Ok(());
	};
	let Ok(uri) = format!("{DOH_PATH}?{text}").parse::<Uri>() else {
		return Ok(());
	};
	let query: Vec<u8> = match request::query_from_uri(&uri) {
		Ok(query) => query.to_vec(),
		Err(QueryError::MissingParam | QueryError::BadBase64 | QueryError::NotAQuery | QueryError::TooLarge) => return Ok(()),
		Err(other) => return Err(format!("a GET cannot fail with {other:?}")),
	};
	let again: Uri = format!("{DOH_PATH}?dns={}", URL_SAFE_NO_PAD.encode(&query)).parse().map_err(|e| format!("re-encode: {e}"))?;
	if request::query_from_uri(&again).as_deref() != Ok(query.as_slice()) {
		return Err("the query does not round-trip through base64url".to_owned());
	}
	let span_end: usize = request::check_query(&query).map_err(|e| format!("accepted, then refused: {e:?}"))?.end;
	return is_query(&query, span_end);
}

fn is_query(msg: &[u8], span_end: usize) -> Result<(), String> {
	let header: Header = Header::read(msg).map_err(|e| format!("accepted a message with no header: {e}"))?;
	if header.is_response() || header.qdcount == 0 {
		return Err(format!("accepted a non-query: {header:?}"));
	}
	if span_end <= HEADER_LEN || span_end > msg.len() {
		return Err(format!("question span ends at {span_end} in {} octets", msg.len()));
	}
	if dns_wire::question_span(msg, header).map(|span| span.end) != Ok(span_end) {
		return Err("the parser and the walk disagree on the question span".to_owned());
	}
	return Ok(());
}

#[cfg(test)]
mod tests {
	use std::fs;
	use std::path::{Path, PathBuf};

	use super::*;

	fn seed(name: &str) -> Result<Vec<u8>, String> {
		let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/doh_request").join(name);
		return fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()));
	}

	fn parsed(name: &str) -> Result<Result<Vec<u8>, QueryError>, String> {
		let data: Vec<u8> = seed(name)?;
		let (selector, rest): (&u8, &[u8]) = data.split_first().ok_or("empty seed")?;
		if selector & 1 == 1 {
			return Ok(request::check_query(rest).map(|_| rest.to_vec()));
		}
		let uri: Uri = format!("{DOH_PATH}?{}", String::from_utf8_lossy(rest)).parse().map_err(|e| format!("{e}"))?;
		return Ok(request::query_from_uri(&uri).map(|query| query.to_vec()));
	}

	// Each seed reaches the outcome it is named for, so the replay covers each branch of the parser.
	#[test]
	fn each_seed_reaches_the_outcome_it_is_built_for() -> Result<(), String> {
		let query: Vec<u8> = seed("post_query")?.split_off(1);
		let cases: [(&str, Result<Vec<u8>, QueryError>); 7] = [
			("get_unpadded", Ok(query.clone())),
			("get_percent_padded", Ok(query.clone())),
			("get_bad_base64", Err(QueryError::BadBase64)),
			("get_missing", Err(QueryError::MissingParam)),
			("post_query", Ok(query)),
			("post_response", Err(QueryError::NotAQuery)),
			("post_no_question", Err(QueryError::NotAQuery)),
		];
		return cases.iter().try_for_each(|(name, expected)| {
			assert_eq!(&parsed(name)?, expected, "{name}");
			check(&seed(name)?)?;
			return Ok(());
		});
	}

	// The invariant is not vacuous: a response passed off as an accepted query fails it.
	#[test]
	fn the_check_refuses_a_response_as_a_query() -> Result<(), String> {
		let response: Vec<u8> = seed("post_response")?.split_off(1);
		let query: Vec<u8> = seed("post_query")?.split_off(1);
		assert_eq!(is_query(&query, query.len()), Ok(()), "the query holds");
		assert!(is_query(&response, response.len()).is_err(), "QR set fails the check");
		return Ok(());
	}
}
