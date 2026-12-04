// A stream that first replays bytes already read from it, so hyper can take over a connection mid-stream.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct Prefixed<IO> {
	prefix: Bytes,
	io: IO,
}

impl<IO> Prefixed<IO> {
	pub const fn new(prefix: Bytes, io: IO) -> Self {
		return Self { prefix, io };
	}
}

impl<IO: AsyncRead + Unpin> AsyncRead for Prefixed<IO> {
	fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		let this: &mut Self = self.get_mut();
		if this.prefix.is_empty() {
			return Pin::new(&mut this.io).poll_read(cx, buf);
		}
		let n: usize = this.prefix.len().min(buf.remaining());
		buf.put_slice(&this.prefix[..n]);
		this.prefix.advance(n);
		return Poll::Ready(Ok(()));
	}
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Prefixed<IO> {
	fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
		return Pin::new(&mut self.get_mut().io).poll_write(cx, buf);
	}

	fn poll_write_vectored(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &[io::IoSlice<'_>],
	) -> Poll<io::Result<usize>> {
		return Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs);
	}

	fn is_write_vectored(&self) -> bool {
		return self.io.is_write_vectored();
	}

	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		return Pin::new(&mut self.get_mut().io).poll_flush(cx);
	}

	fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		return Pin::new(&mut self.get_mut().io).poll_shutdown(cx);
	}
}

#[cfg(test)]
mod tests {
	use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

	use super::*;
	use crate::test_support::Fail;

	const PIPE_BYTES: usize = 64;

	#[tokio::test]
	async fn replays_the_prefix_then_reads_and_writes_the_stream() -> Result<(), Fail> {
		let (near, mut far) = duplex(PIPE_BYTES);
		let mut stream: Prefixed<_> = Prefixed::new(Bytes::from_static(b"GET / HT"), near);
		far.write_all(b"TP/1.1\r\n").await.map_err(|err| fail!("{err:?}"))?;
		let mut read: [u8; 16] = [0; 16];
		let first: usize = stream.read(&mut read).await.map_err(|err| fail!("{err:?}"))?;
		let second: usize = stream.read(&mut read[first..]).await.map_err(|err| fail!("{err:?}"))?;
		assert_eq!(&read[..first + second], b"GET / HTTP/1.1\r\n", "the prefix comes first, then the stream");
		stream.write_all(b"ok").await.map_err(|err| fail!("{err:?}"))?;
		let mut reply: [u8; 2] = [0; 2];
		far.read_exact(&mut reply).await.map_err(|err| fail!("{err:?}"))?;
		assert_eq!(&reply, b"ok", "writes pass straight through");
		return Ok(());
	}
}
