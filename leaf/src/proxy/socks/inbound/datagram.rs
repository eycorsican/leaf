use std::convert::TryFrom;
use std::io;
use std::net::SocketAddr;

use anyhow::anyhow;
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};

use crate::{
    proxy::*,
    session::{DatagramSource, SocksAddr, SocksAddrWireType},
};

pub struct Handler;

#[async_trait]
impl InboundDatagramHandler for Handler {
    async fn handle<'a>(&'a self, socket: AnyInboundDatagram) -> io::Result<AnyInboundTransport> {
        tracing::trace!("handling inbound datagram");
        Ok(InboundTransport::Datagram(
            Box::new(Datagram { socket }),
            None,
        ))
    }
}

pub struct Datagram {
    socket: Box<dyn InboundDatagram>,
}

impl InboundDatagram for Datagram {
    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn InboundDatagramRecvHalf>,
        Box<dyn InboundDatagramSendHalf>,
    ) {
        let (rh, sh) = self.socket.split();
        (
            Box::new(DatagramRecvHalf(rh)),
            Box::new(DatagramSendHalf(sh)),
        )
    }

    fn into_std(self: Box<Self>) -> io::Result<std::net::UdpSocket> {
        self.socket.into_std()
    }
}

pub struct DatagramRecvHalf(Box<dyn InboundDatagramRecvHalf>);

#[async_trait]
impl InboundDatagramRecvHalf for DatagramRecvHalf {
    async fn recv_from(
        &mut self,
        buf: &mut [u8],
    ) -> ProxyResult<(usize, DatagramSource, SocksAddr)> {
        let mut recv_buf = vec![0u8; buf.len() + 512];
        let (n, src_addr, _) = self.0.recv_from(&mut recv_buf).await?;
        if n < 3 {
            return Err(ProxyError::DatagramWarn(anyhow!("Short message")));
        }
        // Parse only what arrived: the rest of recv_buf is zeros, which would
        // pass for an address and leave the header longer than the packet.
        let packet = &recv_buf[..n];
        let dst_addr = SocksAddr::try_from((&packet[3..], SocksAddrWireType::PortLast))
            .map_err(|e| ProxyError::DatagramWarn(anyhow!("Parse target address failed: {}", e)))?;
        let payload = &packet[3 + dst_addr.size()..];
        if payload.len() > buf.len() {
            return Err(ProxyError::DatagramWarn(anyhow!(
                "payload of {} bytes exceeds the {} byte buffer",
                payload.len(),
                buf.len()
            )));
        }
        buf[..payload.len()].copy_from_slice(payload);
        Ok((payload.len(), src_addr, dst_addr))
    }
}

pub struct DatagramSendHalf(Box<dyn InboundDatagramSendHalf>);

#[async_trait]
impl InboundDatagramSendHalf for DatagramSendHalf {
    async fn send_to(
        &mut self,
        buf: &[u8],
        src_addr: &SocksAddr,
        dst_addr: &SocketAddr,
    ) -> io::Result<usize> {
        let mut send_buf = BytesMut::new();
        send_buf.put_u16(0);
        send_buf.put_u8(0);
        src_addr.write_buf(&mut send_buf, SocksAddrWireType::PortLast);
        send_buf.put_slice(buf);
        self.0.send_to(&send_buf[..], src_addr, dst_addr).await
    }

    async fn close(&mut self) -> io::Result<()> {
        self.0.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OnePacket(Option<Vec<u8>>);

    #[async_trait]
    impl InboundDatagramRecvHalf for OnePacket {
        async fn recv_from(
            &mut self,
            buf: &mut [u8],
        ) -> ProxyResult<(usize, DatagramSource, SocksAddr)> {
            let packet = self.0.take().unwrap();
            buf[..packet.len()].copy_from_slice(&packet);
            Ok((
                packet.len(),
                DatagramSource::new("127.0.0.1:5000".parse().unwrap(), None),
                SocksAddr::any(),
            ))
        }
    }

    async fn recv(packet: &[u8]) -> ProxyResult<(usize, DatagramSource, SocksAddr)> {
        let mut half = DatagramRecvHalf(Box::new(OnePacket(Some(packet.to_vec()))));
        let mut buf = vec![0u8; 2048];
        half.recv_from(&mut buf).await
    }

    #[tokio::test]
    async fn refuses_a_header_longer_than_the_packet() {
        // An IPv4 address type with no address after it: the zeros past the
        // end of the packet must not be read as the rest of the header.
        assert!(recv(&[0, 0, 0, 1]).await.is_err());
        assert!(recv(&[0, 0, 0, 3, 5, b'a']).await.is_err());
    }

    #[tokio::test]
    async fn passes_the_payload_through() {
        let (n, _, dst) = recv(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 80, b'h', b'i'])
            .await
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(dst, SocksAddr::Ip("1.2.3.4:80".parse().unwrap()));
    }
}
