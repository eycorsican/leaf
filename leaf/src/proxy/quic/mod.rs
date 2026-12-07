use std::{io, pin::Pin};

use futures::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(feature = "inbound-quic")]
pub mod inbound;
#[cfg(feature = "outbound-quic")]
pub mod outbound;

/// Enlarges a QUIC socket's kernel buffers. The default receive buffer is far
/// smaller than one burst from a few hundred clients, and every dropped
/// Initial costs the client a retransmission timeout.
pub(crate) fn set_socket_buffers(socket: &std::net::UdpSocket) {
    let sock = socket2::SockRef::from(socket);
    let want_recv = *crate::option::QUIC_UDP_RECV_BUFFER_SIZE;
    let want_send = *crate::option::QUIC_UDP_SEND_BUFFER_SIZE;
    if let Err(e) = sock.set_recv_buffer_size(want_recv) {
        tracing::warn!("quic: set receive buffer to {}: {}", want_recv, e);
    }
    if let Err(e) = sock.set_send_buffer_size(want_send) {
        tracing::warn!("quic: set send buffer to {}: {}", want_send, e);
    }
    tracing::debug!(
        "quic: socket buffers recv {:?} send {:?}",
        sock.recv_buffer_size().ok(),
        sock.send_buffer_size().ok()
    );
}

pub struct QuicProxyStream<R, W> {
    recv: R,
    send: W,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncRead for QuicProxyStream<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncWrite for QuicProxyStream<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}
