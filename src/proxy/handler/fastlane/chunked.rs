// Chunked transfer-coding decoder for relayed response bodies: hyper 1.12's ChunkedState rules and limits,
// resumable across reads, yielding data spans in place. Trailers are validated, then dropped.
use std::fmt::{self, Display, Formatter};

// Chunk-extension bytes allowed across one body (hyper CHUNKED_EXTENSIONS_LIMIT).
const EXTENSIONS_LIMIT: u64 = 16 * 1024;
// Trailer-section bytes allowed (hyper TRAILER_LIMIT) and trailer fields allowed (hyper DEFAULT_MAX_HEADERS).
const TRAILER_BYTES_LIMIT: usize = 16 * 1024;
const MAX_TRAILERS: usize = 100;
const HEX_RADIX: u64 = 16;
const HEX_LETTER_OFFSET: u8 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
	Start,
	Size,
	SizeLws,
	Extension,
	SizeLf,
	Body,
	BodyCr,
	BodyLf,
	Trailer,
	TrailerLf,
	EndCr,
	EndLf,
	End,
}

// A framing violation; the relay aborts the connection, as hyper does on a body error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkError(&'static str);

impl Display for ChunkError {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		return write!(f, "invalid chunked body: {}", self.0);
	}
}

pub struct ChunkedDecoder {
	state: State,
	chunk_len: u64,
	extension_bytes: u64,
	trailers: Option<Vec<u8>>,
	trailer_count: usize,
}

impl Default for ChunkedDecoder {
	fn default() -> Self {
		return Self {
			state: State::Start,
			chunk_len: 0,
			extension_bytes: 0,
			trailers: None,
			trailer_count: 0,
		};
	}
}

const fn hex_value(byte: u8) -> Option<u8> {
	return match byte {
		b'0'..=b'9' => Some(byte - b'0'),
		b'a'..=b'f' => Some(byte - b'a' + HEX_LETTER_OFFSET),
		b'A'..=b'F' => Some(byte - b'A' + HEX_LETTER_OFFSET),
		_ => None,
	};
}

impl ChunkedDecoder {
	#[must_use]
	pub fn is_done(&self) -> bool {
		return self.state == State::End;
	}

	// Decode `input`, passing each data span to `on_data`; the bytes consumed, which stop short only at the end.
	pub fn decode<'a>(&mut self, input: &'a [u8], on_data: &mut impl FnMut(&'a [u8])) -> Result<usize, ChunkError> {
		let mut at: usize = 0;
		while at < input.len() && self.state != State::End {
			if self.state == State::Body {
				at += self.take_body(&input[at..], on_data);
				continue;
			}
			self.step(input[at])?;
			at += 1;
			if self.state == State::End {
				self.check_trailers()?;
			}
		}
		return Ok(at);
	}

	fn take_body<'a>(&mut self, input: &'a [u8], on_data: &mut impl FnMut(&'a [u8])) -> usize {
		let available: u64 = u64::try_from(input.len()).unwrap_or(u64::MAX);
		let taken: u64 = available.min(self.chunk_len);
		let taken_len: usize = usize::try_from(taken).unwrap_or(input.len());
		on_data(&input[..taken_len]);
		self.chunk_len -= taken;
		if self.chunk_len == 0 {
			self.state = State::BodyCr;
		}
		return taken_len;
	}

	fn step(&mut self, byte: u8) -> Result<(), ChunkError> {
		return match self.state {
			State::Start | State::Size => self.size(byte),
			State::SizeLws => self.size_lws(byte),
			State::Extension => self.extension(byte),
			State::SizeLf => self.size_lf(byte),
			State::BodyCr => self.expect(byte, b'\r', State::BodyLf, "chunk data CR"),
			State::BodyLf => self.expect(byte, b'\n', State::Start, "chunk data LF"),
			State::EndCr => self.end_cr(byte),
			State::EndLf => self.end_lf(byte),
			State::Trailer => self.trailer(byte),
			State::TrailerLf => self.trailer_lf(byte),
			State::Body | State::End => Err(ChunkError("decoder stepped past its framing")),
		};
	}

	fn size(&mut self, byte: u8) -> Result<(), ChunkError> {
		if let Some(digit) = hex_value(byte) {
			self.chunk_len = self
				.chunk_len
				.checked_mul(HEX_RADIX)
				.and_then(|len| len.checked_add(u64::from(digit)))
				.ok_or(ChunkError("chunk size overflow"))?;
			self.state = State::Size;
			return Ok(());
		}
		if self.state == State::Start {
			return Err(ChunkError("missing chunk size digit"));
		}
		return self.size_lws(byte);
	}

	const fn size_lws(&mut self, byte: u8) -> Result<(), ChunkError> {
		self.state = match byte {
			b'\t' | b' ' => State::SizeLws,
			b';' => State::Extension,
			b'\r' => State::SizeLf,
			_ => return Err(ChunkError("invalid chunk size line")),
		};
		return Ok(());
	}

	// Extensions are ignored up to the CR; a bare LF inside one is refused, as hyper does.
	const fn extension(&mut self, byte: u8) -> Result<(), ChunkError> {
		match byte {
			b'\r' => self.state = State::SizeLf,
			b'\n' => return Err(ChunkError("chunk extension contains a newline")),
			_ => {
				self.extension_bytes += 1;
				if self.extension_bytes >= EXTENSIONS_LIMIT {
					return Err(ChunkError("chunk extensions over limit"));
				}
			}
		}
		return Ok(());
	}

	const fn size_lf(&mut self, byte: u8) -> Result<(), ChunkError> {
		let next: State = if self.chunk_len == 0 { State::EndCr } else { State::Body };
		return self.expect(byte, b'\n', next, "chunk size LF");
	}

	const fn expect(&mut self, byte: u8, wanted: u8, next: State, what: &'static str) -> Result<(), ChunkError> {
		if byte != wanted {
			return Err(ChunkError(what));
		}
		self.state = next;
		return Ok(());
	}

	fn end_cr(&mut self, byte: u8) -> Result<(), ChunkError> {
		if byte == b'\r' {
			self.push_trailer_if_started(byte)?;
			self.state = State::EndLf;
			return Ok(());
		}
		self.trailers.get_or_insert_with(Vec::new);
		self.push_trailer_if_started(byte)?;
		self.state = State::Trailer;
		return Ok(());
	}

	fn end_lf(&mut self, byte: u8) -> Result<(), ChunkError> {
		self.expect(byte, b'\n', State::End, "chunk end LF")?;
		return self.push_trailer_if_started(byte);
	}

	fn trailer(&mut self, byte: u8) -> Result<(), ChunkError> {
		self.push_trailer_if_started(byte)?;
		if byte == b'\r' {
			self.state = State::TrailerLf;
		}
		return Ok(());
	}

	fn trailer_lf(&mut self, byte: u8) -> Result<(), ChunkError> {
		if byte != b'\n' {
			return Err(ChunkError("trailer line LF"));
		}
		if self.trailer_count >= MAX_TRAILERS {
			return Err(ChunkError("too many trailer fields"));
		}
		self.trailer_count += 1;
		self.push_trailer_if_started(byte)?;
		self.state = State::EndCr;
		return Ok(());
	}

	fn push_trailer_if_started(&mut self, byte: u8) -> Result<(), ChunkError> {
		let Some(trailers) = self.trailers.as_mut() else {
			return Ok(());
		};
		trailers.push(byte);
		if trailers.len() >= TRAILER_BYTES_LIMIT {
			return Err(ChunkError("trailer bytes over limit"));
		}
		return Ok(());
	}

	// The trailer section must parse as header fields even though it is not relayed.
	fn check_trailers(&self) -> Result<(), ChunkError> {
		let Some(trailers) = &self.trailers else {
			return Ok(());
		};
		let mut slots: [httparse::Header<'_>; MAX_TRAILERS] = [httparse::EMPTY_HEADER; MAX_TRAILERS];
		let fields: &mut [httparse::Header<'_>] = slots.get_mut(..self.trailer_count).unwrap_or(&mut []);
		return match httparse::parse_headers(trailers, fields) {
			Ok(httparse::Status::Complete(_)) => Ok(()),
			Ok(httparse::Status::Partial) | Err(_) => Err(ChunkError("malformed trailer section")),
		};
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	// The decoded data and the bytes consumed, fed `chunk` bytes at a time to exercise resumption.
	fn decode_in_pieces(input: &[u8], chunk: usize) -> Result<(Vec<u8>, usize, bool), ChunkError> {
		let mut decoder: ChunkedDecoder = ChunkedDecoder::default();
		let mut data: Vec<u8> = Vec::new();
		let mut consumed: usize = 0;
		for piece in input.chunks(chunk) {
			consumed += decoder.decode(piece, &mut |span: &[u8]| data.extend_from_slice(span))?;
			if decoder.is_done() {
				break;
			}
		}
		return Ok((data, consumed, decoder.is_done()));
	}

	fn decode_all(input: &[u8]) -> Result<(Vec<u8>, usize, bool), ChunkError> {
		return decode_in_pieces(input, input.len().max(1));
	}

	#[test]
	fn decodes_chunks_with_lws_and_extensions_at_every_split() -> Result<(), ChunkError> {
		let body: &[u8] = b"4\r\nWiki\r\n5 \t;name=val\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n";
		let whole = decode_all(body)?;
		assert_eq!(whole, (b"Wikipedia in\r\n\r\nchunks.".to_vec(), body.len(), true));
		(1..body.len()).try_for_each(|split: usize| -> Result<(), ChunkError> {
			assert_eq!(decode_in_pieces(body, split)?, whole, "a read boundary at {split} changes nothing");
			return Ok(());
		})?;
		return Ok(());
	}

	#[test]
	fn stops_at_the_end_and_leaves_following_bytes() -> Result<(), ChunkError> {
		let (data, consumed, done) = decode_all(b"1\r\na\r\n0\r\n\r\nNEXT")?;
		assert_eq!(data, b"a");
		assert!(done, "the last chunk ends the body");
		assert_eq!(consumed, b"1\r\na\r\n0\r\n\r\n".len(), "bytes after the body are not consumed");
		return Ok(());
	}

	#[test]
	fn accepts_valid_trailers_and_drops_them() -> Result<(), ChunkError> {
		let (data, _, done) = decode_all(b"2\r\nhi\r\n0\r\nx-sum: 1\r\nx-other: 2\r\n\r\n")?;
		assert_eq!(data, b"hi");
		assert!(done);
		return Ok(());
	}

	#[test]
	fn hex_size_digits_are_case_insensitive() -> Result<(), ChunkError> {
		let mut body: Vec<u8> = b"aA\r\n".to_vec();
		body.extend(std::iter::repeat_n(b'z', 0xaa));
		body.extend_from_slice(b"\r\n0\r\n\r\n");
		let (data, _, done) = decode_all(&body)?;
		assert_eq!(data.len(), 0xaa, "aA is 170 bytes");
		assert!(done);
		return Ok(());
	}

	#[test]
	fn refuses_every_framing_violation_hyper_refuses() {
		let cases: [(&[u8], &str); 12] = [
			(b"\r\n", "a size line needs a digit"),
			(b"x\r\n", "a size must be hex"),
			(b"1 2\r\n", "no digits after whitespace"),
			(b"1\n", "the size line ends in CRLF"),
			(b"1;ext\n", "a bare LF inside an extension"),
			(b"1\r\naX", "chunk data ends in CR"),
			(b"1\r\na\rX", "chunk data ends in CRLF"),
			(b"0\r\n\rX", "the last chunk ends in CRLF"),
			(b"0\r\nbad trailer\r\n\r\n", "a trailer must be a header field"),
			(b"0\r\nx: 1\rX", "a trailer line ends in CRLF"),
			(b"10000000000000000\r\n", "a size past u64 overflows"),
			(b"-1\r\n", "no sign on a size"),
		];
		cases.iter().for_each(|(body, why)| {
			assert!(decode_all(body).is_err(), "{why}: {:?}", String::from_utf8_lossy(body));
		});
	}

	#[test]
	fn enforces_the_extension_and_trailer_limits() {
		let mut long_ext: Vec<u8> = b"1;".to_vec();
		long_ext.extend(std::iter::repeat_n(b'e', usize::try_from(EXTENSIONS_LIMIT).unwrap_or(usize::MAX)));
		assert!(decode_all(&long_ext).is_err(), "extensions are capped across the body");

		let mut many: Vec<u8> = b"0\r\n".to_vec();
		(0..=MAX_TRAILERS).for_each(|i| many.extend_from_slice(format!("x-{i}: v\r\n").as_bytes()));
		many.extend_from_slice(b"\r\n");
		assert!(decode_all(&many).is_err(), "trailer count is capped");

		let mut big: Vec<u8> = b"0\r\nx: ".to_vec();
		big.extend(std::iter::repeat_n(b'v', TRAILER_BYTES_LIMIT));
		assert!(decode_all(&big).is_err(), "trailer bytes are capped");
	}

	#[test]
	fn an_incomplete_body_is_not_done() -> Result<(), ChunkError> {
		let (data, consumed, done) = decode_all(b"5\r\nab")?;
		assert_eq!(data, b"ab");
		assert_eq!(consumed, 5, "every byte short of the end is consumed");
		assert!(!done, "the relay must read more");
		return Ok(());
	}
}
