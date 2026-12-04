// The Date field hyper adds to responses without one, formatted once per second per connection.
use std::fmt::Write;
use std::time::SystemTime;

use arrayvec::ArrayString;
use core_utils::clock::timestamp_at;
use core_utils::time::to_unix;
use httpdate::HttpDate;

// IMF-fixdate has a fixed width, so any one date gives the length of all.
const DATE_LEN: usize = "Sun, 06 Nov 1994 08:49:37 GMT".len();

#[derive(Default)]
pub struct DateCache {
	second: u64,
	text: ArrayString<DATE_LEN>,
}

impl DateCache {
	pub fn write_field(&mut self, out: &mut Vec<u8>) {
		let now: SystemTime = SystemTime::now();
		let second: u64 = to_unix(timestamp_at(now));
		if second != self.second || self.text.is_empty() {
			self.text.clear();
			if write!(self.text, "{}", HttpDate::from(now)).is_err() {
				self.text.clear();
			}
			self.second = second;
		}
		out.extend_from_slice(b"date: ");
		out.extend_from_slice(self.text.as_bytes());
		out.extend_from_slice(b"\r\n");
	}
}

#[cfg(test)]
mod tests {
	use core_utils::time::current_unix;

	use super::*;
	use crate::test_support::Fail;

	#[test]
	fn writes_an_imf_fixdate_field() -> Result<(), Fail> {
		let mut cache: DateCache = DateCache::default();
		let mut out: Vec<u8> = Vec::new();
		let before: u64 = current_unix();
		cache.write_field(&mut out);
		let after: u64 = current_unix();
		assert!((before..=after).contains(&cache.second), "the cache key is the current unix second");
		let text: String = String::from_utf8(out).map_err(|err| fail!("{err:?}"))?;
		let value: &str = text
			.strip_prefix("date: ")
			.and_then(|rest| rest.strip_suffix("\r\n"))
			.ok_or("field shape")?;
		assert_eq!(value.len(), DATE_LEN);
		assert!(value.ends_with(" GMT"));
		let parsed: SystemTime = httpdate::parse_http_date(value).map_err(|err| fail!("{err:?}"))?;
		let skew: u64 = SystemTime::now()
			.duration_since(parsed)
			.map_or(0, |d| d.as_secs());
		assert!(skew <= 1, "the date is the current second");
		return Ok(());
	}
}
