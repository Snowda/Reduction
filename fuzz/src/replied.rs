//! The `dns_reply` target: the DoH backend's DNS walk (`reduction::dns_wire`) on raw bytes, against
//! hickory-proto as an oracle. Where both read a message, they must agree on the header, the question span
//! and the freshness, and `max_age` is never above an Answer TTL.

use std::ops::Range;

use hickory_proto::op::{Header as OracleHeader, Message, MessageType, Query};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use reduction::dns_wire::{self, HEADER_LEN, Header, MAX_TTL, Rcode};

const RCODE_NOERROR: u8 = 0;
const RCODE_NXDOMAIN: u8 = 3;
const OPCODE_SHIFT: u16 = 11;
const RCODE_BITS: u8 = 0x0f;

/// The walk never panics, `max_age` never exceeds MAX_TTL, and where the oracle reads the message too, both agree.
pub fn check(data: &[u8]) -> Result<(), String> {
	let max_age: u32 = dns_wire::max_age(data);
	if max_age > MAX_TTL {
		return Err(format!("max_age {max_age} is over MAX_TTL"));
	}
	let Ok(message) = Message::from_vec(data) else {
		return Ok(());
	};
	let header: Header = Header::read(data).map_err(|e| format!("the oracle read a message whose header we refused: {e}"))?;
	agree_on_header(&message, header)?;
	if let (Ok(ours), Some(theirs)) = (dns_wire::question_span(data, header), question_span(data))
		&& ours != theirs
	{
		return Err(format!("question span: ours {ours:?}, oracle {theirs:?}"));
	}
	let Ok(ours) = dns_wire::cache_ttl(data) else {
		return Ok(());
	};
	let theirs: u32 = cache_ttl(&message);
	if ours != theirs {
		return Err(format!("cache TTL: ours {ours}, oracle {theirs}"));
	}
	return message.answers.iter().filter(is_counted).try_for_each(|record: &Record| {
		if max_age > clamp(record.ttl) {
			return Err(format!("max_age {max_age} is over an Answer TTL {}", record.ttl));
		}
		return Ok(());
	});
}

fn agree_on_header(message: &Message, header: Header) -> Result<(), String> {
	let metadata = &message.metadata;
	let theirs: (u16, bool, u16, bool, u8) = (
		metadata.id,
		metadata.message_type == MessageType::Response,
		u16::from(u8::from(metadata.op_code)) << OPCODE_SHIFT,
		metadata.truncation,
		metadata.response_code.low(),
	);
	let ours: (u16, bool, u16, bool, u8) =
		(header.id, header.is_response(), header.opcode(), header.is_truncated(), header.flags.to_be_bytes()[1] & RCODE_BITS);
	if ours != theirs {
		return Err(format!("header (id, QR, opcode, TC, rcode): ours {ours:?}, oracle {theirs:?}"));
	}
	let is_fresh_rcode: bool = matches!(header.rcode(), Rcode::NoError | Rcode::NxDomain);
	if is_fresh_rcode != matches!(ours.4, RCODE_NOERROR | RCODE_NXDOMAIN) {
		return Err(format!("rcode {:?} from code {}", header.rcode(), ours.4));
	}
	return Ok(());
}

// Where the oracle's decoder stands after the header and every question.
fn question_span(data: &[u8]) -> Option<Range<usize>> {
	let mut decoder: BinDecoder<'_> = BinDecoder::new(data);
	let header: OracleHeader = OracleHeader::read(&mut decoder).ok()?;
	(0..header.counts.queries).try_for_each(|_| Query::read(&mut decoder).map(|_| ())).ok()?;
	return Some(HEADER_LEN..decoder.index());
}

const fn clamp(ttl: u32) -> u32 {
	return if ttl > MAX_TTL { 0 } else { ttl };
}

fn is_counted(record: &&Record) -> bool {
	return record.record_type() != RecordType::OPT;
}

// RFC 8484 §5.1 and RFC 2308 §5, read from the oracle's parsed message.
fn cache_ttl(message: &Message) -> u32 {
	let rcode: u8 = message.metadata.response_code.low();
	if rcode != RCODE_NOERROR && rcode != RCODE_NXDOMAIN {
		return 0;
	}
	if let Some(lowest) = message.answers.iter().filter(is_counted).map(|record: &Record| clamp(record.ttl)).min() {
		return lowest;
	}
	return message
		.authorities
		.iter()
		.find_map(|record: &Record| {
			return match &record.data {
				RData::SOA(soa) => Some(clamp(record.ttl).min(clamp(soa.minimum))),
				_ => None,
			};
		})
		.unwrap_or(0);
}

#[cfg(test)]
mod tests {
	use std::fs;
	use std::path::{Path, PathBuf};

	use super::*;

	fn seed(name: &str) -> Result<Vec<u8>, String> {
		let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/dns_reply").join(name);
		return fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()));
	}

	// The replay reaches both readers only if the seeds parse. Each seed names the freshness it is built for.
	#[test]
	fn each_seed_has_the_freshness_it_is_built_for() -> Result<(), String> {
		let cases: [(&str, Result<u32, dns_wire::WireError>); 5] = [
			("lowest_of_three", Ok(60)),
			("nxdomain_soa", Ok(300)),
			("servfail_answers", Ok(0)),
			("opt_in_answers", Ok(60)),
			("pointer_loop", Err(dns_wire::WireError::BadName)),
		];
		return cases.iter().try_for_each(|(name, expected)| {
			let data: Vec<u8> = seed(name)?;
			assert_eq!(&dns_wire::cache_ttl(&data), expected, "{name}");
			check(&data)?;
			return Ok(());
		});
	}

	// The oracle comparison is not vacuous: a message both read gives the same TTL both ways, and a TTL lowered
	// in place changes both.
	#[test]
	fn the_oracle_reads_the_seeds_and_follows_a_changed_ttl() -> Result<(), String> {
		let mut data: Vec<u8> = seed("lowest_of_three")?;
		let message: Message = Message::from_vec(&data).map_err(|e| format!("oracle: {e}"))?;
		assert_eq!(cache_ttl(&message), 60, "the oracle reads the seed");
		let last_ttl: usize = data.len() - 10;
		data[last_ttl..last_ttl + 4].copy_from_slice(&7_u32.to_be_bytes());
		let changed: Message = Message::from_vec(&data).map_err(|e| format!("oracle: {e}"))?;
		assert_eq!((dns_wire::cache_ttl(&data), cache_ttl(&changed)), (Ok(7), 7), "both follow the new lowest TTL");
		return Ok(());
	}
}
