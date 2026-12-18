//! The `dns_answer` target: the DoH answer parser on raw bytes, asked for `example.com` as A and as AAAA.

use std::net::IpAddr;

use reduction::resolve::wire::{self, Answer, MAX_TTL, QueryType, Rcode};

pub const QNAME: &str = "example.com";
const QR_BIT: u8 = 0x80;

/// An accepted answer has ID 0 and QR set. Only NOERROR keeps addresses, and each one sits in the message as
/// rdata of the asked family. The TTL is 0 without addresses and never above MAX_TTL.
pub fn check(data: &[u8]) -> Result<(), String> {
	return [QueryType::A, QueryType::Aaaa].into_iter().try_for_each(|qtype: QueryType| {
		return match wire::parse_answer(data, QNAME, qtype) {
			Ok(answer) => holds(data, qtype, &answer),
			Err(_) => Ok(()),
		};
	});
}

fn holds(data: &[u8], qtype: QueryType, answer: &Answer) -> Result<(), String> {
	let is_answer: bool = data.get(..2) == Some(&[0, 0][..]) && data.get(2).is_some_and(|flags| flags & QR_BIT != 0);
	if !is_answer {
		return Err(format!("{qtype:?}: accepted a message without ID 0 and QR set: {answer:?}"));
	}
	if answer.rcode != Rcode::NoError && !answer.addrs.is_empty() {
		return Err(format!("{qtype:?}: kept addresses under {:?}", answer.rcode));
	}
	if (answer.addrs.is_empty() && answer.ttl != 0) || answer.ttl > MAX_TTL {
		return Err(format!("{qtype:?}: TTL {} with {} addresses", answer.ttl, answer.addrs.len()));
	}
	return answer.addrs.iter().try_for_each(|addr: &IpAddr| {
		let octets: Vec<u8> = match (addr, qtype) {
			(IpAddr::V4(v4), QueryType::A) => v4.octets().to_vec(),
			(IpAddr::V6(v6), QueryType::Aaaa) => v6.octets().to_vec(),
			_ => return Err(format!("{qtype:?}: kept {addr} of the other family")),
		};
		if !data.windows(octets.len()).any(|window| window == octets.as_slice()) {
			return Err(format!("{qtype:?}: kept {addr}, which is not in the message"));
		}
		return Ok(());
	});
}

#[cfg(test)]
mod tests {
	use std::fs;
	use std::net::{Ipv4Addr, Ipv6Addr};
	use std::path::{Path, PathBuf};

	use arrayvec::ArrayVec;
	use reduction::resolve::MAX_RESOLVED_ADDRS;
	use reduction::resolve::wire::WireError;

	use super::*;

	const SERVFAIL: u16 = 2;
	const TTL_SHORT: u32 = 30;
	const TTL_LONG: u32 = 60;

	fn seed(name: &str) -> Result<Vec<u8>, String> {
		let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/dns_answer").join(name);
		return fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()));
	}

	fn parsed(name: &str, qtype: QueryType) -> Result<Result<Answer, WireError>, String> {
		return Ok(wire::parse_answer(&seed(name)?, QNAME, qtype));
	}

	fn found(ips: &[IpAddr], ttl: u32) -> Result<Answer, WireError> {
		let addrs: ArrayVec<IpAddr, MAX_RESOLVED_ADDRS> = ips.iter().copied().collect();
		return Ok(Answer { rcode: Rcode::NoError, addrs, ttl });
	}

	fn none(rcode: Rcode) -> Result<Answer, WireError> {
		return Ok(Answer { rcode, addrs: ArrayVec::new(), ttl: 0 });
	}

	// The replay passes only if the seeds reach the parser's branches. Each seed names the one it is built for.
	#[test]
	fn each_seed_reaches_the_outcome_it_is_built_for() -> Result<(), String> {
		let v4 = |a, b, c, d| return IpAddr::V4(Ipv4Addr::new(a, b, c, d));
		let v6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
		let cases: [(&str, QueryType, Result<Answer, WireError>); 15] = [
			("a_record", QueryType::A, found(&[v4(192, 0, 2, 53)], TTL_LONG)),
			("aaaa_record", QueryType::Aaaa, found(&[v6], TTL_LONG)),
			("aaaa_record", QueryType::A, Err(WireError::QuestionMismatch)),
			("cname_chain", QueryType::A, found(&[v4(203, 0, 113, 9)], TTL_SHORT)),
			("off_chain", QueryType::A, none(Rcode::NoError)),
			("cname_loop", QueryType::A, none(Rcode::NoError)),
			("nxdomain", QueryType::A, none(Rcode::NoSuchName)),
			("servfail", QueryType::A, none(Rcode::Other(SERVFAIL))),
			("pointer_self", QueryType::A, Err(WireError::BadName)),
			("pointer_forward", QueryType::A, Err(WireError::BadName)),
			("truncated", QueryType::A, Err(WireError::Truncated)),
			("query_not_answer", QueryType::A, Err(WireError::NotAnAnswer)),
			("ttl_top_bit", QueryType::A, found(&[v4(192, 0, 2, 53)], 0)),
			("bad_rdata_len", QueryType::A, Err(WireError::BadRecord)),
			("nodata", QueryType::A, none(Rcode::NoError)),
		];
		return cases.iter().try_for_each(|(name, qtype, expected)| {
			assert_eq!(&parsed(name, *qtype)?, expected, "{name} as {qtype:?}");
			return Ok(());
		});
	}

	// The invariant is not vacuous: an answer that claims an address the message does not hold fails it.
	#[test]
	fn the_check_refuses_an_address_the_message_does_not_hold() -> Result<(), String> {
		let data: Vec<u8> = seed("a_record")?;
		let real: Answer = found(&[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))], TTL_LONG).map_err(|e| e.to_string())?;
		let forged: Answer = found(&[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))], TTL_LONG).map_err(|e| e.to_string())?;
		assert_eq!(holds(&data, QueryType::A, &real), Ok(()), "the parsed answer holds");
		assert!(holds(&data, QueryType::A, &forged).is_err(), "a forged address fails the check");
		assert!(holds(&data, QueryType::Aaaa, &real).is_err(), "an address of the other family fails the check");
		return Ok(());
	}
}
