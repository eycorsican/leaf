use std::{
    borrow::Cow,
    convert::TryFrom,
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    string::ToString,
};

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug)]
pub enum Network {
    Tcp,
    Udp,
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "tcp"),
            Self::Udp => write!(f, "udp"),
        }
    }
}

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug)]
pub enum StreamId {
    U64(u64),
    Uuid(uuid::Uuid),
}

impl std::fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::U64(id) => write!(f, "{}", id),
            Self::Uuid(id) => write!(f, "{}", id),
        }
    }
}

#[derive(PartialEq, Eq, Hash, Clone, Debug)]
pub struct DatagramSource {
    pub address: SocketAddr,
    pub stream_id: Option<StreamId>,
    pub process_name: Option<String>,
}

impl DatagramSource {
    pub fn new(address: SocketAddr, stream_id: Option<StreamId>) -> Self {
        DatagramSource {
            address,
            stream_id,
            process_name: None,
        }
    }

    pub fn new_with_process_name(
        address: SocketAddr,
        stream_id: Option<StreamId>,
        process_name: Option<String>,
    ) -> Self {
        DatagramSource {
            address,
            stream_id,
            process_name,
        }
    }
}

impl std::fmt::Display for DatagramSource {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if let Some(id) = self.stream_id.as_ref() {
            write!(f, "{}(stream-{})", self.address, id)
        } else {
            write!(f, "{}", self.address)
        }
    }
}

#[derive(Debug)]
pub struct Session {
    pub span: tracing::Span,
    /// The network type, representing either TCP or UDP.
    pub network: Network,
    /// The socket address of the remote peer of an inbound connection.
    pub source: SocketAddr,
    /// The socket address of the local socket of an inbound connection.
    pub local_addr: SocketAddr,
    /// The proxy target address of a proxy connection.
    pub destination: SocksAddr,
    /// The tag of the inbound handler this session initiated.
    pub inbound_tag: String,
    /// The tag of the first outbound handler this session goes.
    pub outbound_tag: String,
    /// Optional stream ID for multiplexing transports.
    pub stream_id: Option<StreamId>,
    /// Optional source address which is forwarded via HTTP reverse proxy.
    pub forwarded_source: Option<IpAddr>,
    /// Optional process name that initiated this connection.
    pub process_name: Option<String>,
    /// Instructs a multiplexed transport should creates a new underlying
    /// connection for this session, and it will be used only once.
    pub new_conn_once: bool,
    /// The connection this session is handed with was made for the handler
    /// that gets it and goes straight to that handler's server, so it may be
    /// kept for a later session. Set only through a handler that says it
    /// [`reuses_connections`](crate::proxy::OutboundStreamHandler::reuses_connections).
    pub keep_conn: bool,
    /// The sniffed domain name from TLS SNI.
    pub tls_sniffed_domain: Option<String>,
    /// The sniffed domain name from HTTP Host.
    pub http_sniffed_domain: Option<String>,
    /// The sniffed domain name if the destination is an IP address.
    pub dns_sniffed_domain: Option<String>,
    /// Shared state to coordinate XTLS vision read raw mode.
    pub vision_read_raw: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Skip domain resolution during routing.
    pub skip_resolve: bool,
}

impl Clone for Session {
    fn clone(&self) -> Self {
        Session {
            span: self.span.clone(),
            network: self.network,
            source: self.source,
            local_addr: self.local_addr,
            destination: self.destination.clone(),
            inbound_tag: self.inbound_tag.clone(),
            outbound_tag: self.outbound_tag.clone(),
            stream_id: self.stream_id,
            forwarded_source: self.forwarded_source,
            process_name: self.process_name.clone(),
            new_conn_once: self.new_conn_once,
            keep_conn: self.keep_conn,
            tls_sniffed_domain: self.tls_sniffed_domain.clone(),
            http_sniffed_domain: self.http_sniffed_domain.clone(),
            dns_sniffed_domain: self.dns_sniffed_domain.clone(),
            vision_read_raw: self.vision_read_raw.clone(),
            skip_resolve: self.skip_resolve,
        }
    }
}

impl Default for Session {
    fn default() -> Self {
        Session {
            span: Self::create_span(),
            network: Network::Tcp,
            source: *crate::option::UNSPECIFIED_BIND_ADDR,
            local_addr: *crate::option::UNSPECIFIED_BIND_ADDR,
            destination: SocksAddr::any(),
            inbound_tag: "".to_string(),
            outbound_tag: "".to_string(),
            stream_id: None,
            forwarded_source: None,
            process_name: None,
            new_conn_once: false,
            keep_conn: false,
            tls_sniffed_domain: None,
            http_sniffed_domain: None,
            dns_sniffed_domain: None,
            vision_read_raw: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            skip_resolve: false,
        }
    }
}

impl Session {
    pub fn create_span() -> tracing::Span {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let trace_id: String = (0..8)
            .map(|_| {
                const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
                let idx = rng.gen_range(0..CHARS.len());
                CHARS[idx] as char
            })
            .collect();
        let span = tracing::debug_span!("sess", tid = trace_id);
        let _g = span.enter();
        tracing::debug!("created span");
        span.clone()
    }

    pub fn new_span(&mut self) {
        self.span = Self::create_span();
    }

    pub fn span(&self) -> tracing::Span {
        self.span.clone()
    }

    pub fn destination_for_routing(&self) -> io::Result<Cow<'_, SocksAddr>> {
        let mut target_domain = None;
        if crate::option::TLS_DOMAIN_SNIFFING.load(std::sync::atomic::Ordering::Relaxed) {
            if let Some(domain) = &self.tls_sniffed_domain {
                target_domain = Some(domain);
            }
        }
        if target_domain.is_none()
            && crate::option::HTTP_DOMAIN_SNIFFING.load(std::sync::atomic::Ordering::Relaxed)
        {
            if let Some(domain) = &self.http_sniffed_domain {
                target_domain = Some(domain);
            }
        }
        if target_domain.is_none()
            && crate::option::DNS_DOMAIN_SNIFFING.load(std::sync::atomic::Ordering::Relaxed)
        {
            if let Some(domain) = &self.dns_sniffed_domain {
                target_domain = Some(domain);
            }
        }

        if let Some(domain) = target_domain {
            Ok(Cow::Owned(SocksAddr::try_from((
                domain.as_str(),
                self.destination.port(),
            ))?))
        } else {
            Ok(Cow::Borrowed(&self.destination))
        }
    }
}

struct SocksAddrPortLastType;

impl SocksAddrPortLastType {
    const V4: u8 = 0x1;
    const V6: u8 = 0x4;
    const DOMAIN: u8 = 0x3;
}

struct SocksAddrPortFirstType;

impl SocksAddrPortFirstType {
    const V4: u8 = 0x1;
    const V6: u8 = 0x3;
    const DOMAIN: u8 = 0x2;
}

#[derive(Debug, Clone, Copy)]
pub enum SocksAddrWireType {
    PortFirst,
    PortLast,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SocksAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

fn insuff_bytes() -> io::Error {
    io::Error::other("insufficient bytes")
}

fn invalid_domain() -> io::Error {
    io::Error::other("invalid domain")
}

fn invalid_addr_type() -> io::Error {
    io::Error::other("invalid address type")
}

impl SocksAddr {
    pub fn any() -> Self {
        Self::Ip(*crate::option::UNSPECIFIED_BIND_ADDR)
    }

    pub fn any_ipv4() -> Self {
        Self::Ip("0.0.0.0:0".parse().unwrap())
    }

    pub fn any_ipv6() -> Self {
        Self::Ip("[::]:0".parse().unwrap())
    }

    pub fn must_ip(&self) -> &SocketAddr {
        match self {
            SocksAddr::Ip(ref a) => a,
            _ => {
                panic!("assert SocksAddr as SocketAddr failed");
            }
        }
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Ip(addr) => match addr {
                SocketAddr::V4(_addr) => 1 + 4 + 2,
                SocketAddr::V6(_addr) => 1 + 16 + 2,
            },
            Self::Domain(domain, _port) => 1 + 1 + domain.len() + 2,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            SocksAddr::Ip(addr) => addr.port(),
            SocksAddr::Domain(_, port) => *port,
        }
    }

    pub fn is_domain(&self) -> bool {
        match self {
            SocksAddr::Ip(_) => false,
            SocksAddr::Domain(_, _) => true,
        }
    }

    pub fn domain(&self) -> Option<&String> {
        if let SocksAddr::Domain(ref domain, _) = self {
            Some(domain)
        } else {
            None
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        if let SocksAddr::Ip(addr) = self {
            Some(addr.ip())
        } else {
            None
        }
    }

    pub fn host(&self) -> String {
        match self {
            SocksAddr::Ip(addr) => {
                let ip = addr.ip();
                ip.to_string()
            }
            SocksAddr::Domain(domain, _) => domain.to_owned(),
        }
    }

    /// Writes `self` into `buf`.
    pub fn write_buf<T: BufMut>(&self, buf: &mut T, addr_type: SocksAddrWireType) {
        match self {
            Self::Ip(addr) => match addr {
                SocketAddr::V4(addr) => match addr_type {
                    SocksAddrWireType::PortLast => {
                        buf.put_u8(SocksAddrPortLastType::V4);
                        buf.put_slice(&addr.ip().octets());
                        buf.put_u16(addr.port());
                    }
                    SocksAddrWireType::PortFirst => {
                        buf.put_u16(addr.port());
                        buf.put_u8(SocksAddrPortFirstType::V4);
                        buf.put_slice(&addr.ip().octets());
                    }
                },
                SocketAddr::V6(addr) => match addr_type {
                    SocksAddrWireType::PortLast => {
                        buf.put_u8(SocksAddrPortLastType::V6);
                        buf.put_slice(&addr.ip().octets());
                        buf.put_u16(addr.port());
                    }
                    SocksAddrWireType::PortFirst => {
                        buf.put_u16(addr.port());
                        buf.put_u8(SocksAddrPortFirstType::V6);
                        buf.put_slice(&addr.ip().octets());
                    }
                },
            },
            Self::Domain(domain, port) => match addr_type {
                SocksAddrWireType::PortLast => {
                    buf.put_u8(SocksAddrPortLastType::DOMAIN);
                    buf.put_u8(domain.len() as u8);
                    buf.put_slice(domain.as_bytes());
                    buf.put_u16(*port);
                }
                SocksAddrWireType::PortFirst => {
                    buf.put_u16(*port);
                    buf.put_u8(SocksAddrPortFirstType::DOMAIN);
                    buf.put_u8(domain.len() as u8);
                    buf.put_slice(domain.as_bytes());
                }
            },
        }
    }

    pub async fn read_from<T: AsyncRead + Unpin>(
        r: &mut T,
        addr_type: SocksAddrWireType,
    ) -> io::Result<Self> {
        match addr_type {
            SocksAddrWireType::PortLast => match r.read_u8().await? {
                SocksAddrPortLastType::V4 => {
                    let ip = Ipv4Addr::from(r.read_u32().await?);
                    let port = r.read_u16().await?;
                    Ok(Self::Ip((ip, port).into()))
                }
                SocksAddrPortLastType::V6 => {
                    let ip = Ipv6Addr::from(r.read_u128().await?);
                    let port = r.read_u16().await?;
                    Ok(Self::Ip((ip, port).into()))
                }
                SocksAddrPortLastType::DOMAIN => {
                    let domain_len = r.read_u8().await? as usize;
                    let mut buf = vec![0u8; domain_len];
                    let n = r.read_exact(&mut buf).await?;
                    debug_assert_eq!(domain_len, n);
                    let domain = String::from_utf8(buf).map_err(|_| invalid_domain())?;
                    let port = r.read_u16().await?;
                    Ok(Self::Domain(domain, port))
                }
                _ => Err(invalid_addr_type()),
            },
            SocksAddrWireType::PortFirst => match r.read_u8().await? {
                SocksAddrPortFirstType::V4 => {
                    let port = r.read_u16().await?;
                    let ip = Ipv4Addr::from(r.read_u32().await?);
                    Ok(Self::Ip((ip, port).into()))
                }
                SocksAddrPortFirstType::V6 => {
                    let port = r.read_u16().await?;
                    let ip = Ipv6Addr::from(r.read_u128().await?);
                    Ok(Self::Ip((ip, port).into()))
                }
                SocksAddrPortFirstType::DOMAIN => {
                    let port = r.read_u16().await?;
                    let domain_len = r.read_u8().await? as usize;
                    let mut buf = vec![0u8; domain_len];
                    let n = r.read_exact(&mut buf).await?;
                    debug_assert_eq!(domain_len, n);
                    let domain = String::from_utf8(buf).map_err(|_| invalid_domain())?;
                    Ok(Self::Domain(domain, port))
                }
                _ => Err(invalid_addr_type()),
            },
        }
    }
}

impl Clone for SocksAddr {
    fn clone(&self) -> Self {
        match self {
            SocksAddr::Ip(a) => Self::from(a.to_owned()),
            SocksAddr::Domain(domain, port) => Self::try_from((domain, *port)).unwrap(),
        }
    }
}

impl fmt::Display for SocksAddr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match self {
            SocksAddr::Ip(addr) => addr.to_string(),
            SocksAddr::Domain(domain, port) => format!("{}:{}", domain, port),
        };
        write!(f, "{}", s)
    }
}

impl From<(IpAddr, u16)> for SocksAddr {
    fn from(value: (IpAddr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<(Ipv4Addr, u16)> for SocksAddr {
    fn from(value: (Ipv4Addr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<(Ipv6Addr, u16)> for SocksAddr {
    fn from(value: (Ipv6Addr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<SocketAddr> for SocksAddr {
    fn from(value: SocketAddr) -> Self {
        Self::Ip(value)
    }
}

impl From<&SocketAddr> for SocksAddr {
    fn from(addr: &SocketAddr) -> Self {
        Self::Ip(addr.to_owned())
    }
}

impl From<SocketAddrV4> for SocksAddr {
    fn from(value: SocketAddrV4) -> Self {
        Self::Ip(value.into())
    }
}

impl From<SocketAddrV6> for SocksAddr {
    fn from(value: SocketAddrV6) -> Self {
        Self::Ip(value.into())
    }
}

impl TryFrom<(&str, u16)> for SocksAddr {
    type Error = io::Error;

    fn try_from((addr, port): (&str, u16)) -> Result<Self, Self::Error> {
        Self::try_from((addr.to_string(), port))
    }
}

impl TryFrom<(&String, u16)> for SocksAddr {
    type Error = io::Error;

    fn try_from((addr, port): (&String, u16)) -> Result<Self, Self::Error> {
        Self::try_from((addr.to_owned(), port))
    }
}

impl TryFrom<(String, u16)> for SocksAddr {
    type Error = io::Error;

    fn try_from((addr, port): (String, u16)) -> Result<Self, Self::Error> {
        if let Ok(ip) = addr.parse::<IpAddr>() {
            return Ok(Self::from((ip, port)));
        }
        if addr.len() > 0xff {
            return Err(io::Error::other("domain too long"));
        }
        Ok(Self::Domain(addr, port))
    }
}

/// Tries to read `SocksAddr` from `&[u8]`.
impl TryFrom<(&[u8], SocksAddrWireType)> for SocksAddr {
    type Error = io::Error;

    fn try_from((buf, addr_type): (&[u8], SocksAddrWireType)) -> Result<Self, Self::Error> {
        if buf.is_empty() {
            return Err(insuff_bytes());
        }

        match addr_type {
            SocksAddrWireType::PortLast => match buf[0] {
                SocksAddrPortLastType::V4 => {
                    if buf.len() < 1 + 4 + 2 {
                        return Err(insuff_bytes());
                    }
                    let mut ip_bytes = [0u8; 4];
                    ip_bytes.copy_from_slice(&buf[1..5]);
                    let ip = Ipv4Addr::from(ip_bytes);
                    let mut port_bytes = [0u8; 2];
                    port_bytes.copy_from_slice(&buf[5..7]);
                    let port = u16::from_be_bytes(port_bytes);
                    Ok(Self::Ip((ip, port).into()))
                }
                SocksAddrPortLastType::V6 => {
                    if buf.len() < 1 + 16 + 2 {
                        return Err(insuff_bytes());
                    }
                    let mut ip_bytes = [0u8; 16];
                    ip_bytes.copy_from_slice(&buf[1..17]);
                    let ip = Ipv6Addr::from(ip_bytes);
                    let mut port_bytes = [0u8; 2];
                    port_bytes.copy_from_slice(&buf[17..19]);
                    let port = u16::from_be_bytes(port_bytes);
                    Ok(Self::Ip((ip, port).into()))
                }
                SocksAddrPortLastType::DOMAIN => {
                    // Type byte, length byte, the name, then a two-byte port.
                    let buf = &buf[1..];
                    let Some(&domain_len) = buf.first() else {
                        return Err(insuff_bytes());
                    };
                    let domain_len = domain_len as usize;
                    let buf = &buf[1..];
                    if buf.len() < domain_len + 2 {
                        return Err(insuff_bytes());
                    }
                    let domain = String::from_utf8(buf[..domain_len].to_vec())
                        .map_err(|e| io::Error::other(format!("invalid domain: {}", e)))?;
                    let mut port_bytes = [0u8; 2];
                    port_bytes.copy_from_slice(&buf[domain_len..domain_len + 2]);
                    let port = u16::from_be_bytes(port_bytes);
                    Ok(Self::Domain(domain, port))
                }
                _ => Err(io::Error::other("invalid address type")),
            },
            SocksAddrWireType::PortFirst => match buf[0] {
                SocksAddrPortFirstType::V4 => {
                    let buf = &buf[1..];
                    if buf.len() < 4 + 2 {
                        return Err(insuff_bytes());
                    }
                    let port = u16::from_be_bytes(buf[..2].try_into().unwrap());
                    let buf = &buf[2..];
                    let mut ip_bytes = [0u8; 4];
                    ip_bytes.copy_from_slice(&buf[..4]);
                    let ip = Ipv4Addr::from(ip_bytes);
                    Ok(Self::Ip((ip, port).into()))
                }
                SocksAddrPortFirstType::V6 => {
                    let buf = &buf[1..];
                    if buf.len() < 16 + 2 {
                        return Err(insuff_bytes());
                    }
                    let port = u16::from_be_bytes(buf[..2].try_into().unwrap());
                    let buf = &buf[2..];
                    let mut ip_bytes = [0u8; 16];
                    ip_bytes.copy_from_slice(&buf[..16]);
                    let ip = Ipv6Addr::from(ip_bytes);
                    Ok(Self::Ip((ip, port).into()))
                }
                SocksAddrPortFirstType::DOMAIN => {
                    let buf = &buf[1..];
                    if buf.len() < 3 {
                        return Err(insuff_bytes());
                    }
                    let port = u16::from_be_bytes(buf[..2].try_into().unwrap());
                    let buf = &buf[2..];
                    let domain_len = buf[0] as usize;
                    let buf = &buf[1..];
                    if buf.len() < domain_len {
                        return Err(insuff_bytes());
                    }
                    let domain = String::from_utf8(buf[..domain_len].to_vec())
                        .map_err(|e| io::Error::other(format!("invalid domain: {}", e)))?;
                    Ok(Self::Domain(domain, port))
                }
                _ => Err(io::Error::other("invalid address type")),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use std::net::SocketAddr;

    fn samples() -> Vec<SocksAddr> {
        vec![
            SocksAddr::Ip("1.2.3.4:80".parse().unwrap()),
            SocksAddr::Ip("[2001:db8::1]:443".parse().unwrap()),
            SocksAddr::Domain("example.com".to_string(), 8080),
            SocksAddr::Domain("a".to_string(), 1),
        ]
    }

    fn port_last(addr: &SocksAddr) -> Vec<u8> {
        let mut buf = BytesMut::new();
        addr.write_buf(&mut buf, SocksAddrWireType::PortLast);
        buf.to_vec()
    }

    // The layout the slice parser reads for PortFirst: type, port, address.
    // write_buf puts the port before the type (VMess's request layout), so
    // the two are not each other's inverse and this is built by hand.
    fn port_first(addr: &SocksAddr) -> Vec<u8> {
        let mut buf = Vec::new();
        match addr {
            SocksAddr::Ip(SocketAddr::V4(a)) => {
                buf.push(SocksAddrPortFirstType::V4);
                buf.extend_from_slice(&a.port().to_be_bytes());
                buf.extend_from_slice(&a.ip().octets());
            }
            SocksAddr::Ip(SocketAddr::V6(a)) => {
                buf.push(SocksAddrPortFirstType::V6);
                buf.extend_from_slice(&a.port().to_be_bytes());
                buf.extend_from_slice(&a.ip().octets());
            }
            SocksAddr::Domain(d, port) => {
                buf.push(SocksAddrPortFirstType::DOMAIN);
                buf.extend_from_slice(&port.to_be_bytes());
                buf.push(d.len() as u8);
                buf.extend_from_slice(d.as_bytes());
            }
        }
        buf
    }

    fn encodings() -> Vec<(SocksAddrWireType, SocksAddr, Vec<u8>)> {
        let mut out = Vec::new();
        for addr in samples() {
            let bytes = port_last(&addr);
            out.push((SocksAddrWireType::PortLast, addr, bytes));
        }
        for addr in samples() {
            let bytes = port_first(&addr);
            out.push((SocksAddrWireType::PortFirst, addr, bytes));
        }
        out
    }

    #[test]
    fn parses_a_complete_address() {
        for (wire, addr, bytes) in encodings() {
            assert_eq!(bytes.len(), addr.size());
            let parsed = SocksAddr::try_from((&bytes[..], wire)).unwrap();
            assert_eq!(parsed, addr);
        }
    }

    // Every truncation of a valid address must be refused, never read past
    // the end: in a release build a panic here aborts the whole process.
    #[test]
    fn refuses_every_truncated_address() {
        for (wire, addr, bytes) in encodings() {
            for len in 0..bytes.len() {
                assert!(
                    SocksAddr::try_from((&bytes[..len], wire)).is_err(),
                    "{:?} {:?} accepted at {} of {} bytes",
                    wire,
                    addr,
                    len,
                    bytes.len()
                );
            }
        }
    }

    #[test]
    fn refuses_a_domain_one_byte_short_of_its_port() {
        // Type, length 1, "a", and one byte of the port.
        let buf = [SocksAddrPortLastType::DOMAIN, 1, b'a', 0];
        assert!(SocksAddr::try_from((&buf[..], SocksAddrWireType::PortLast)).is_err());
    }
}
