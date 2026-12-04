// The downstream connection's buffers: bytes read and not yet consumed, and the response being written.
use std::io;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::date::DateCache;
use super::fields::ClientClose;
use super::response::DateField;

// Free space kept ahead of each read; hyper's read buffer starts at the same size.
const READ_RESERVE: usize = 8 * 1024;

// Whether the downstream connection serves another request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
	KeepAlive,
	Close,
}

pub struct ClientIo<IO> {
	pub io: IO,
	pub buf: BytesMut,
	pub out: Vec<u8>,
	pub date: DateCache,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> ClientIo<IO> {
	pub fn new(io: IO) -> Self {
		return Self {
			io,
			buf: BytesMut::with_capacity(READ_RESERVE),
			out: Vec::new(),
			date: DateCache::default(),
		};
	}

	// More request bytes into `buf`; 0 at end of stream.
	pub async fn read_more(&mut self) -> io::Result<usize> {
		self.buf.reserve(READ_RESERVE);
		return self.io.read_buf(&mut self.buf).await;
	}

	pub async fn send_out(&mut self) -> io::Result<()> {
		if !self.out.is_empty() {
			self.io.write_all(&self.out).await?;
			self.out.clear();
		}
		return self.io.flush().await;
	}

	// The fields hyper's server adds last (Connection: close when keep-alive is off, a missing Date), then the blank line.
	pub fn end_head(&mut self, close: ClientClose, date: DateField) {
		if close == ClientClose::Close {
			self.out.extend_from_slice(b"connection: close\r\n");
		}
		if date == DateField::Absent {
			self.date.write_field(&mut self.out);
		}
		self.out.extend_from_slice(b"\r\n");
	}
}
