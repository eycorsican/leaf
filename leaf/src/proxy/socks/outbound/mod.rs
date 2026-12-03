mod datagram;
mod stream;

use std::io;

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::session::{SocksAddr, SocksAddrWireType};

pub use datagram::Handler as DatagramHandler;
pub use stream::Handler as StreamHandler;

const VERSION: u8 = 0x05;
const METHOD_NONE: u8 = 0x00;
const METHOD_USERPASS: u8 = 0x02;
const METHOD_UNACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// Username and password for RFC 1929 authentication.
pub(crate) struct Credentials<'a> {
    username: &'a str,
    password: &'a str,
}

impl<'a> Credentials<'a> {
    /// The credentials an outbound was configured with, if any: a username
    /// turns authentication on, as it does for the inbound.
    pub(crate) fn configured(username: &'a str, password: &'a str) -> Option<Self> {
        (!username.is_empty()).then_some(Self { username, password })
    }
}

/// Runs the SOCKS5 handshake for `command` and returns the address in the
/// server's reply.
///
/// With credentials configured, username/password is the only method
/// offered, and a server that picks anything else is refused. Offering "no
/// authentication" alongside it would let the server -- or anyone in the
/// path of an unprotected connection -- skip the check the deployer asked
/// for, and the client would carry on as if it had happened.
async fn handshake<S>(
    stream: &mut S,
    command: u8,
    target: &SocksAddr,
    credentials: Option<&Credentials<'_>>,
) -> io::Result<SocksAddr>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let offered = if credentials.is_some() {
        METHOD_USERPASS
    } else {
        METHOD_NONE
    };
    stream.write_all(&[VERSION, 1, offered]).await?;
    stream.flush().await?;

    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice[0] != VERSION {
        return Err(io::Error::other(format!(
            "socks5 server answered with version {}",
            choice[0]
        )));
    }
    match (choice[1], credentials) {
        (METHOD_UNACCEPTABLE, _) => {
            return Err(io::Error::other(
                "socks5 server accepted none of the offered authentication methods",
            ))
        }
        (METHOD_USERPASS, Some(credentials)) => authenticate(stream, credentials).await?,
        (METHOD_NONE, None) => {}
        (method, _) => {
            return Err(io::Error::other(format!(
                "socks5 server chose authentication method {} which was not offered",
                method
            )))
        }
    }

    if let SocksAddr::Domain(domain, _) = target {
        if domain.len() > 255 {
            return Err(io::Error::other("domain name too long for socks5"));
        }
    }
    let mut request = BytesMut::with_capacity(3 + target.size());
    request.put_slice(&[VERSION, command, 0x00]);
    target.write_buf(&mut request, SocksAddrWireType::PortLast);
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut reply = [0u8; 3];
    stream.read_exact(&mut reply).await?;
    if reply[0] != VERSION {
        return Err(io::Error::other(format!(
            "socks5 server replied with version {}",
            reply[0]
        )));
    }
    if reply[1] != 0x00 {
        return Err(io::Error::other(format!(
            "socks5 server refused the request: {}",
            reply_reason(reply[1])
        )));
    }
    SocksAddr::read_from(stream, SocksAddrWireType::PortLast).await
}

async fn authenticate<S>(stream: &mut S, credentials: &Credentials<'_>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (username, password) = (
        credentials.username.as_bytes(),
        credentials.password.as_bytes(),
    );
    if username.len() > 255 || password.len() > 255 {
        return Err(io::Error::other(
            "socks5 username and password are limited to 255 bytes each",
        ));
    }
    let mut request = Vec::with_capacity(3 + username.len() + password.len());
    request.push(0x01);
    request.push(username.len() as u8);
    request.extend_from_slice(username);
    request.push(password.len() as u8);
    request.extend_from_slice(password);
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut status = [0u8; 2];
    stream.read_exact(&mut status).await?;
    if status[1] != 0x00 {
        return Err(io::Error::other(
            "socks5 server rejected the username and password",
        ));
    }
    Ok(())
}

fn reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general failure",
        0x02 => "not allowed by its rules",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plays the server's side of one handshake from canned bytes, and
    /// returns what the client wrote along with the client's result.
    async fn against(
        server: &[u8],
        credentials: Option<Credentials<'_>>,
    ) -> (Vec<u8>, io::Result<SocksAddr>) {
        let (mut near, mut far) = tokio::io::duplex(4096);
        far.write_all(server).await.unwrap();
        let target = SocksAddr::Domain("example.com".to_string(), 443);
        let result = handshake(&mut near, CMD_CONNECT, &target, credentials.as_ref()).await;
        drop(near);
        let mut written = Vec::new();
        far.read_to_end(&mut written).await.unwrap();
        (written, result)
    }

    const BOUND: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 10, 0, 0, 1, 0x1f, 0x90];

    #[tokio::test]
    async fn offers_only_the_password_when_one_is_configured() {
        let mut server = vec![0x05, 0x02, 0x01, 0x00];
        server.extend_from_slice(&BOUND);
        let (written, result) = against(&server, Credentials::configured("u", "p")).await;
        assert_eq!(written[..3], [0x05, 0x01, 0x02]);
        assert_eq!(written[3..8], [0x01, 0x01, b'u', 0x01, b'p']);
        assert_eq!(
            result.unwrap(),
            SocksAddr::Ip("10.0.0.1:8080".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn refuses_a_server_that_skips_the_password() {
        let mut server = vec![0x05, 0x00];
        server.extend_from_slice(&BOUND);
        let (written, result) = against(&server, Credentials::configured("u", "p")).await;
        assert!(result.is_err());
        // Nothing past the greeting: the request never went out.
        assert_eq!(written, [0x05, 0x01, 0x02]);
    }

    #[tokio::test]
    async fn offers_no_authentication_without_credentials() {
        let mut server = vec![0x05, 0x00];
        server.extend_from_slice(&BOUND);
        let (written, result) = against(&server, None).await;
        assert_eq!(written[..3], [0x05, 0x01, 0x00]);
        assert!(result.is_ok());
        let (_, result) = against(&[0x05, 0x02], None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn reports_a_rejected_password_and_a_refused_request() {
        let (_, result) =
            against(&[0x05, 0x02, 0x01, 0x01], Credentials::configured("u", "p")).await;
        assert!(result.unwrap_err().to_string().contains("rejected"));
        let (_, result) = against(&[0x05, 0x00, 0x05, 0x05, 0x00], None).await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("connection refused"));
    }
}
