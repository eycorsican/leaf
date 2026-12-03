use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, Instrument};

use crate::{
    proxy::*,
    session::{Session, SocksAddr, SocksAddrWireType},
};

pub struct Handler {
    pub username: Option<String>,
    pub password: Option<String>,
    /// Shared with the inbound's datagram handler, which relays only for
    /// clients this handler has authenticated. `None` when the inbound
    /// requires no authentication, and relays for anyone.
    pub associations: Option<Arc<super::Associations>>,
}

impl Handler {
    async fn handle_socks4(
        &self,
        mut sess: Session,
        mut stream: AnyStream,
    ) -> std::io::Result<AnyInboundTransport> {
        // SOCKS4 has no password, only a user id the client makes up. An
        // inbound that requires one cannot serve it at all: accepting it would
        // let any client skip the password by speaking the older protocol.
        if self.username.is_some() {
            // VN=0, CD=91 (rejected or failed).
            stream.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await?;
            return Err(io::Error::other(
                "socks4 refused: this inbound requires username/password authentication",
            ));
        }
        let mut buf = BytesMut::new();
        // CD, DSTPORT, DSTIP
        buf.resize(1 + 2 + 4, 0);
        stream.read_exact(&mut buf[..]).await?;

        if buf[0] != 0x01 {
            return Err(io::Error::other(format!(
                "unsupported socks4 cmd {}",
                buf[0]
            )));
        }

        let port = u16::from_be_bytes([buf[1], buf[2]]);
        let ip_bytes = [buf[3], buf[4], buf[5], buf[6]];

        // USERID
        let mut userid = Vec::new();
        loop {
            let mut b = [0u8; 1];
            stream.read_exact(&mut b).await?;
            if b[0] == 0 {
                break;
            }
            userid.push(b[0]);
        }

        // SOCKS4a check: 0.0.0.x, x != 0
        let is_socks4a =
            ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0;

        let destination = if is_socks4a {
            let mut domain = Vec::new();
            loop {
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).await?;
                if b[0] == 0 {
                    break;
                }
                domain.push(b[0]);
            }
            let domain_str = String::from_utf8_lossy(&domain).to_string();
            SocksAddr::Domain(domain_str, port)
        } else {
            let ip = std::net::Ipv4Addr::from(ip_bytes);
            SocksAddr::Ip(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                ip, port,
            )))
        };

        // Reply: VN=0, CD=90(Granted), DSTPORT, DSTIP
        let mut reply = BytesMut::new();
        reply.put_u8(0);
        reply.put_u8(90);
        reply.put_u16(port);
        reply.put_slice(&ip_bytes);
        stream.write_all(&reply).await?;

        sess.destination = destination;
        Ok(InboundTransport::Stream(stream, sess))
    }

    async fn handle_socks5(
        &self,
        mut sess: Session,
        mut stream: AnyStream,
    ) -> std::io::Result<AnyInboundTransport> {
        let mut buf = BytesMut::new();

        // handle auth
        buf.resize(1, 0);
        // nmethods
        stream.read_exact(&mut buf[..]).await?;
        if buf[0] == 0 {
            return Err(io::Error::other(
                "no socks5 authentication method specified",
            ));
        }
        let nmethods = buf[0] as usize;
        buf.resize(nmethods, 0);
        // methods
        stream.read_exact(&mut buf[..]).await?;
        let mut method_accepted = false;
        let supported_method: u8 = if self.username.is_some() { 0x02 } else { 0x00 };

        for method in buf[..].iter() {
            if method == &supported_method {
                method_accepted = true;
                break;
            }
        }
        if !method_accepted {
            stream.write_all(&[0x05, 0xff]).await?;
            return Err(io::Error::other(format!(
                "unsupported socks5 authentication methods, client sent: {:?}, server expects: {}",
                &buf[..],
                supported_method
            )));
        }

        stream.write_all(&[0x05, supported_method]).await?;

        if supported_method == 0x02 {
            buf.resize(2, 0);
            // ver, ulen
            stream.read_exact(&mut buf[..]).await?;
            if buf[0] != 0x01 {
                return Err(io::Error::other(format!(
                    "unknown socks5 auth version {}",
                    buf[0]
                )));
            }
            let ulen = buf[1] as usize;
            buf.resize(ulen, 0);
            // uname
            stream.read_exact(&mut buf[..]).await?;
            let username = String::from_utf8_lossy(&buf).to_string();

            buf.resize(1, 0);
            // plen
            stream.read_exact(&mut buf[..]).await?;
            let plen = buf[0] as usize;
            buf.resize(plen, 0);
            // passwd
            stream.read_exact(&mut buf[..]).await?;
            let password = String::from_utf8_lossy(&buf).to_string();

            // A username with no password is configured as an empty one.
            if self.username.as_deref() == Some(username.as_str())
                && self.password.as_deref().unwrap_or("") == password
            {
                stream.write_all(&[0x01, 0x00]).await?;
            } else {
                stream.write_all(&[0x01, 0x01]).await?;
                return Err(io::Error::other("socks5 authentication failed"));
            }
        }

        // handle request
        buf.resize(3, 0);
        // ver, cmd, rsv
        stream.read_exact(&mut buf[..]).await?;
        if buf[0] != 0x05 {
            // TODO reply?
            return Err(io::Error::other(format!(
                "unknown socks version {}",
                buf[0]
            )));
        }
        if buf[2] != 0x0 {
            // TODO reply?
            return Err(io::Error::other("non-zero socks5 reserved field"));
        }
        let cmd = buf[1];
        // connect, udp associate
        if cmd != 0x01 && cmd != 0x03 {
            // TODO reply?
            return Err(io::Error::other(format!("unsupported socks5 cmd {}", cmd)));
        }

        let destination = SocksAddr::read_from(&mut stream, SocksAddrWireType::PortLast).await?;

        match cmd {
            0x01 => {
                // handle response
                buf.clear();
                buf.put_u8(0x05); // version 5
                buf.put_u8(0x0); // succeeded
                buf.put_u8(0x0); // rsv
                let resp_addr = SocksAddr::any();
                resp_addr.write_buf(&mut buf, SocksAddrWireType::PortLast);
                stream.write_all(&buf[..]).await?;
                sess.destination = destination;
                Ok(InboundTransport::Stream(stream, sess))
            }
            0x03 => {
                buf.clear();
                buf.put_u8(0x05); // version 5
                buf.put_u8(0x0); // succeeded
                buf.put_u8(0x0); // rsv
                let relay_addr = SocksAddr::from(sess.local_addr);
                relay_addr.write_buf(&mut buf, SocksAddrWireType::PortLast);
                // The association lasts as long as the connection that asked
                // for it, which is what RFC 1928 ties it to. It is open before
                // the reply goes out: a client may send its first datagram the
                // moment it reads the reply.
                let association = self
                    .associations
                    .as_ref()
                    .map(|associations| associations.open(sess.source.ip()));
                stream.write_all(&buf[..]).await?;
                tokio::spawn(
                    async move {
                        let _association = association;
                        let mut buf = [0u8; 1];
                        // TODO explicitly drop resources allocated above before waiting?
                        // if stream.read_exact(&mut buf).await.is_err() {
                        //     // perhaps explicitly notifies the NAT manager?
                        //     debug!("udp association end");
                        // }
                        if let Err(e) = stream.read_exact(&mut buf).await {
                            // perhaps explicitly notifies the NAT manager?
                            debug!("udp association end: {}", e);
                        }
                    }
                    .instrument(sess.span()),
                );
                Ok(InboundTransport::Empty)
            }
            _ => Err(io::Error::other("invalid cmd")),
        }
    }
}

#[async_trait]
impl InboundStreamHandler for Handler {
    async fn handle<'a>(
        &'a self,
        sess: Session,
        mut stream: AnyStream,
    ) -> std::io::Result<AnyInboundTransport> {
        tracing::trace!("handling inbound stream");
        let mut buf = [0u8; 1];
        stream.read_exact(&mut buf).await?;
        let span = sess.span();
        match buf[0] {
            0x04 => self.handle_socks4(sess, stream).instrument(span).await,
            0x05 => self.handle_socks5(sess, stream).instrument(span).await,
            v => Err(io::Error::other(format!("unknown socks version {}", v))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handler(username: Option<&str>, password: Option<&str>) -> Handler {
        Handler {
            username: username.map(str::to_owned),
            password: password.map(str::to_owned),
            associations: username.map(|_| Arc::new(super::super::Associations::default())),
        }
    }

    fn session() -> Session {
        Session {
            source: "127.0.0.1:40000".parse().unwrap(),
            ..Default::default()
        }
    }

    /// Runs the handler against a client that writes `request` and then
    /// waits, returning the handler's result and what it wrote back.
    async fn run(handler: &Handler, request: &[u8]) -> (io::Result<()>, Vec<u8>) {
        let (near, mut far) = tokio::io::duplex(4096);
        far.write_all(request).await.unwrap();
        let result = handler.handle(session(), Box::new(near)).await.map(|_| ());
        // The handler has returned and dropped its end, so this reads to EOF.
        let mut reply = Vec::new();
        far.read_to_end(&mut reply).await.unwrap();
        (result, reply)
    }

    fn socks5_auth(username: &str, password: &str) -> Vec<u8> {
        let mut request = vec![0x05, 0x01, 0x02, 0x01, username.len() as u8];
        request.extend_from_slice(username.as_bytes());
        request.push(password.len() as u8);
        request.extend_from_slice(password.as_bytes());
        // CONNECT 1.2.3.4:80
        request.extend_from_slice(&[0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0, 80]);
        request
    }

    #[tokio::test]
    async fn socks4_cannot_skip_the_password() {
        // CONNECT 1.2.3.4:80, user id "x".
        let request = [0x04, 0x01, 0, 80, 1, 2, 3, 4, b'x', 0];
        let (result, reply) = run(&handler(Some("user"), Some("pass")), &request).await;
        assert!(result.is_err());
        assert_eq!(
            reply[..2],
            [0, 91],
            "expected a socks4 rejection, got {:?}",
            reply
        );
    }

    #[tokio::test]
    async fn socks4_still_works_without_authentication() {
        let request = [0x04, 0x01, 0, 80, 1, 2, 3, 4, b'x', 0];
        let (result, reply) = run(&handler(None, None), &request).await;
        assert!(result.is_ok());
        assert_eq!(reply[..2], [0, 90]);
    }

    #[tokio::test]
    async fn a_username_without_a_password_means_an_empty_one() {
        let handler = handler(Some("user"), None);
        let (result, _) = run(&handler, &socks5_auth("user", "")).await;
        assert!(result.is_ok());
        let (result, reply) = run(&handler, &socks5_auth("user", "guess")).await;
        assert!(result.is_err());
        assert_eq!(
            reply[2..4],
            [0x01, 0x01],
            "expected an auth failure, got {:?}",
            reply
        );
    }

    #[tokio::test]
    async fn the_wrong_password_is_refused() {
        let (result, _) = run(
            &handler(Some("user"), Some("pass")),
            &socks5_auth("user", "nope"),
        )
        .await;
        assert!(result.is_err());
        let (result, _) = run(
            &handler(Some("user"), Some("pass")),
            &socks5_auth("user", "pass"),
        )
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn an_association_lasts_while_its_connection_is_open() {
        let handler = handler(Some("user"), Some("pass"));
        let associations = handler.associations.clone().unwrap();
        let ip = session().source.ip();

        let mut request = socks5_auth("user", "pass");
        // Replace CONNECT with UDP ASSOCIATE 0.0.0.0:0.
        let len = request.len();
        request.truncate(len - 10);
        request.extend_from_slice(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        let (near, mut far) = tokio::io::duplex(4096);
        far.write_all(&request).await.unwrap();
        handler.handle(session(), Box::new(near)).await.unwrap();
        assert!(associations.contains(&ip));

        // The client closing its control connection ends the association.
        drop(far);
        for _ in 0..100 {
            if !associations.contains(&ip) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the association outlived its control connection");
    }
}
