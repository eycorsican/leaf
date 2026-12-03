use std::io::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use tokio::net::UdpSocket;
use tracing::debug;

use crate::{app::SyncDnsClient, common::resolver::Resolver, proxy::*, session::*};

use super::{handshake, Credentials, CMD_UDP_ASSOCIATE};

pub struct Handler {
    pub address: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub dns_client: SyncDnsClient,
}

impl TcpConnector for Handler {}
impl UdpConnector for Handler {}

#[async_trait]
impl OutboundDatagramHandler for Handler {
    fn connect_addr(&self) -> OutboundConnect {
        OutboundConnect::Proxy(Network::Udp, self.address.clone(), self.port)
    }

    fn transport_type(&self) -> DatagramTransportType {
        DatagramTransportType::Unreliable
    }

    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        _transport: Option<AnyOutboundTransport>,
    ) -> io::Result<AnyOutboundDatagram> {
        tracing::trace!("handling outbound datagram");
        // TODO support chaining
        let mut control = self
            .new_tcp_stream(self.dns_client.clone(), &self.address, &self.port)
            .await?;
        let mut indicator = sess.source;
        if let Ok(ip) = self.address.parse::<IpAddr>() {
            if ip.is_loopback() {
                indicator = SocketAddr::new(ip, 0);
            }
        }
        let socket = self.new_udp_socket(&indicator).await?;

        // Resolve the SOCKS server address to IP (handles both IP and domain names)
        let mut resolver = Resolver::new(self.dns_client.clone(), &self.address, &self.port)
            .await
            .map_err(|e| Error::other(format!("resolve SOCKS server address failed: {}", e)))?;
        let server_addr = resolver
            .next()
            .ok_or_else(|| Error::other("no resolved address for SOCKS server"))?;

        let credentials = Credentials::configured(&self.username, &self.password);
        // DST.ADDR in a UDP ASSOCIATE is where the client will send from,
        // and zeros when it does not know (RFC 1928). It is not the server:
        // a server that holds the client to it would drop every datagram.
        let unknown = SocksAddr::Ip(SocketAddr::new(
            if server_addr.is_ipv6() {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            },
            0,
        ));
        let relay = handshake(
            &mut control,
            CMD_UDP_ASSOCIATE,
            &unknown,
            credentials.as_ref(),
        )
        .await?;
        let relay = relay_address(relay, server_addr)?;
        socket.connect(relay).await?;
        Ok(Box::new(Datagram {
            inner: Arc::new(Inner {
                socket,
                control: tokio::sync::Mutex::new(Some(control)),
            }),
        }))
    }
}

/// Where to send datagrams, from the address in the server's reply. A server
/// that answers with an unspecified address means its own, which is what
/// many do; sending to 0.0.0.0 would reach this host instead.
fn relay_address(reply: SocksAddr, server: SocketAddr) -> Result<SocketAddr> {
    match reply {
        SocksAddr::Ip(addr) if addr.ip().is_unspecified() => {
            Ok(SocketAddr::new(server.ip(), addr.port()))
        }
        SocksAddr::Ip(addr) => Ok(addr),
        SocksAddr::Domain(name, _) => Err(Error::other(format!(
            "socks5 server named its UDP relay by name ({}), which is not supported",
            name
        ))),
    }
}

struct Inner {
    socket: UdpSocket,
    /// The connection the association was made on. RFC 1928 ties the
    /// association to it, so it stays open until the datagram is closed.
    control: tokio::sync::Mutex<Option<AnyStream>>,
}

pub struct Datagram {
    inner: Arc<Inner>,
}

impl OutboundDatagram for Datagram {
    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn OutboundDatagramRecvHalf>,
        Box<dyn OutboundDatagramSendHalf>,
    ) {
        (
            Box::new(DatagramRecvHalf(self.inner.clone())),
            Box::new(DatagramSendHalf(self.inner)),
        )
    }
}

pub struct DatagramRecvHalf(Arc<Inner>);

#[async_trait]
impl OutboundDatagramRecvHalf for DatagramRecvHalf {
    async fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, SocksAddr)> {
        let mut packet = vec![0u8; buf.len() + 3 + 1 + 1 + 255 + 2];
        loop {
            let n = self.0.socket.recv(&mut packet).await?;
            // A datagram that cannot be read is dropped, not fatal: one bad
            // packet must not end the session for every reply after it.
            match decode(&packet[..n], buf) {
                Ok(decoded) => return Ok(decoded),
                Err(reason) => debug!("dropping a socks5 udp reply: {}", reason),
            }
        }
    }
}

/// Reads one reply datagram, `RSV RSV FRAG ATYP ADDR PORT DATA`, into `buf`.
fn decode(packet: &[u8], buf: &mut [u8]) -> std::result::Result<(usize, SocksAddr), String> {
    if packet.len() < 3 {
        return Err("short datagram".to_string());
    }
    if packet[2] != 0 {
        return Err("fragmented datagram".to_string());
    }
    let source = SocksAddr::try_from((&packet[3..], SocksAddrWireType::PortLast))
        .map_err(|e| format!("bad address: {}", e))?;
    let payload = &packet[3 + source.size()..];
    if payload.len() > buf.len() {
        return Err(format!(
            "{} byte payload in a {} byte buffer",
            payload.len(),
            buf.len()
        ));
    }
    buf[..payload.len()].copy_from_slice(payload);
    Ok((payload.len(), source))
}

pub struct DatagramSendHalf(Arc<Inner>);

#[async_trait]
impl OutboundDatagramSendHalf for DatagramSendHalf {
    async fn send_to(&mut self, buf: &[u8], target: &SocksAddr) -> Result<usize> {
        let mut packet = BytesMut::with_capacity(3 + target.size() + buf.len());
        packet.put_slice(&[0, 0, 0]);
        target.write_buf(&mut packet, SocksAddrWireType::PortLast);
        packet.put_slice(buf);
        self.0.socket.send(&packet).await?;
        Ok(buf.len())
    }

    async fn close(&mut self) -> io::Result<()> {
        // Closing the control connection ends the association on the server.
        if let Some(mut control) = self.0.control.lock().await.take() {
            use tokio::io::AsyncWriteExt;
            let _ = control.shutdown().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unspecified_relay_means_the_server() {
        let server: SocketAddr = "192.0.2.1:1080".parse().unwrap();
        let reply = SocksAddr::Ip("0.0.0.0:5000".parse().unwrap());
        assert_eq!(
            relay_address(reply, server).unwrap(),
            "192.0.2.1:5000".parse().unwrap()
        );
        let reply = SocksAddr::Ip("198.51.100.2:5000".parse().unwrap());
        assert_eq!(
            relay_address(reply, server).unwrap(),
            "198.51.100.2:5000".parse().unwrap()
        );
    }

    #[test]
    fn a_bad_reply_is_refused_without_reading_past_it() {
        let mut buf = [0u8; 16];
        assert!(decode(&[0, 0], &mut buf).is_err());
        assert!(decode(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 80], &mut buf).is_err());
        assert!(decode(&[0, 0, 0, 3, 5, b'a'], &mut buf).is_err());
        assert!(decode(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 80, b'h', b'i'], &mut [0u8; 1]).is_err());
        let (n, source) = decode(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 80, b'h', b'i'], &mut buf).unwrap();
        assert_eq!(
            (&buf[..n], source),
            (&b"hi"[..], SocksAddr::Ip("1.2.3.4:80".parse().unwrap()))
        );
    }
}
