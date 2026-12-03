//! What a Shadowsocks server can send the Rust plugin.
//!
//! A reply is authenticated before the plugin reads it, so only a server that
//! holds the key can reach the address parser -- but one that does, or one
//! that has been taken over, is still a peer and not a part of the client. The
//! most it may cost the client is the datagram. An audit found an authenticated
//! reply with a truncated domain address made the parser read past its buffer,
//! and a release build, which aborts on panic, took the whole client down with
//! it: every other user's connections included.
//!
//! A reply that fails authentication is cheaper still: it needs no key, only
//! the client's address, and it must cost no more than itself either. The host
//! used to end the whole association on any reply the engine refused, so one
//! forged packet stopped every reply after it.
//!
//! The server here is a stand-in that speaks Shadowsocks AEAD UDP with leaf's
//! own codec, echoes what it is sent, and answers a request for a bad reply
//! with one. The plugin is the release build whatever profile the run uses,
//! since a debug build unwinds and its panic guard would hide the abort.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use bytes::BytesMut;
use leaf::proxy::shadowsocks::shadow::ShadowedDatagram;
use leaf::session::{SocksAddr, SocksAddrWireType};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::client::{Socks5, Target, UdpSession};
use crate::fixtures::Fixture;
use crate::flow;
use crate::logs;
use crate::node::{cfg, LeafNode, Node};
use crate::scenario::{boxed, Scenario, Tag};

const METHOD: &str = "aes-128-gcm";
const PASSWORD: &str = "e2e-password";

/// Where the client asks for its datagrams to go. The stand-in echoes them
/// without forwarding anything, so this is documentation space.
const DESTINATION: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7)),
    9000,
);

/// A request payload starting with this asks for malformed reply number
/// `payload[MALFORMED.len()]`.
const MALFORMED: &[u8] = b"malformed:";

/// A request payload that asks for a reply that is not Shadowsocks at all:
/// bytes that cannot be authenticated, as anyone could send.
const FORGED: &[u8] = b"forged";

/// Reply plaintexts whose address is cut short. Both read past the end of the
/// buffer in the parser the audit reported.
const MALFORMED_REPLIES: &[&[u8]] = &[
    // A domain address type and nothing else, not even its length.
    &[0x03],
    // Type, length 1, "a", and one byte of a two-byte port.
    &[0x03, 0x01, b'a', 0x00],
];

/// What the plugin reports when it refuses a reply's address.
const REFUSED: &str = "decoded datagram packet is missing target address";

/// What the plugin reports when a reply fails authentication.
const UNAUTHENTIC: &str = "decrypt datagram packet failed";

const VERDICT: Duration = Duration::from_secs(10);

pub fn scenarios() -> Vec<Scenario> {
    vec![Scenario::new(
        "shadowsocks/udp/survives-bad-replies",
        "shadowsocks",
        || boxed(survives_bad_replies()),
    )
    // Slow for the build, not the case: the release plugin is an LTO build of
    // leaf, which a debug run would otherwise never make.
    .tags([Tag::Plugin, Tag::Slow])
    .needs([Fixture::ShadowsocksCabiRsRelease])
    .timeout(Duration::from_secs(60))]
}

/// A Shadowsocks UDP server that echoes every datagram, except that a request
/// for a malformed reply gets one.
struct StandIn {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl StandIn {
    async fn start() -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let codec = Arc::new(ShadowedDatagram::new(METHOD, PASSWORD)?);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(plaintext) = codec.decrypt(BytesMut::from(&buf[..n])) else {
                    continue;
                };
                let Ok(target) = SocksAddr::try_from((&plaintext[..], SocksAddrWireType::PortLast))
                else {
                    continue;
                };
                let payload = &plaintext[target.size()..];
                // A bad reply goes out first, then the echo straight behind
                // it with nothing from the client in between: the echo is
                // only delivered if the bad reply cost nothing but itself.
                let bad = if payload == FORGED {
                    // As long as a real reply, so only authentication tells
                    // them apart.
                    Some(flow::pseudo_random(64, 0xf0))
                } else {
                    match payload.strip_prefix(MALFORMED) {
                        Some(&[index]) => match MALFORMED_REPLIES.get(index as usize) {
                            Some(reply) => codec
                                .encrypt(BytesMut::from(*reply))
                                .ok()
                                .map(|c| c.to_vec()),
                            None => continue,
                        },
                        _ => None,
                    }
                };
                if let Some(bad) = bad {
                    let _ = socket.send_to(&bad, peer).await;
                }
                // The echo keeps the request's address as the reply's source,
                // as a server relaying the destination's answer would.
                let Ok(ciphertext) = codec.encrypt(BytesMut::from(&plaintext[..])) else {
                    continue;
                };
                let _ = socket.send_to(&ciphertext, peer).await;
            }
        });
        Ok(Self { addr, task })
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_client(server: SocketAddr) -> Result<LeafNode> {
    Node::new("client")
        .socks_inbound()?
        .outbound(cfg::plugin(
            "ss-out",
            &Fixture::ShadowsocksCabiRsRelease.path()?,
            Some(server),
            &format!("{};{}", METHOD, PASSWORD),
        ))
        .start()
        .await
}

async fn exchange(session: &UdpSession, payload: &[u8]) -> Result<()> {
    let target = Target::Ip(DESTINATION);
    session.send_to(payload, target.clone()).await?;
    let mut buf = vec![0u8; 64 * 1024];
    let (n, source) = tokio::time::timeout(VERDICT, session.recv_from(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("no echo of a {} byte datagram", payload.len()))??;
    ensure!(buf[..n] == *payload, "the echo came back altered");
    ensure!(
        source == target,
        "the echo claimed to come from {:?}, not {:?}",
        source,
        target
    );
    Ok(())
}

async fn echo(session: &UdpSession, seed: u64) -> Result<()> {
    exchange(session, &flow::pseudo_random(512, seed)).await
}

/// Waits until the log mentions `needle` at least `count` times.
async fn wait_for_count(needle: &str, count: usize) -> Result<()> {
    let path = std::env::var(logs::ENV_LOG_FILE)
        .context("log assertions need the runner's child process")?;
    let deadline = tokio::time::Instant::now() + VERDICT;
    loop {
        let seen = std::fs::read_to_string(&path)?.matches(needle).count();
        if seen >= count {
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "the log mentioned [{}] {} times, not {}, within {:?}",
            needle,
            seen,
            count,
            VERDICT
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn survives_bad_replies() -> Result<()> {
    let server = StandIn::start().await?;
    let node = start_client(server.addr).await?;
    let socks = Socks5::new(node.socks_addr()?);

    // One association throughout: a bad reply has to cost that reply and
    // nothing else, the association it arrived on included.
    let session = socks.udp_associate().await?;
    echo(&session, 0x55_00).await?;

    // Each bad reply is followed by the echo of its own request, and the
    // echo has to arrive.
    for index in 0..MALFORMED_REPLIES.len() {
        let mut request = MALFORMED.to_vec();
        request.push(index as u8);
        exchange(&session, &request)
            .await
            .with_context(|| format!("after malformed reply {}", index))?;
        wait_for_count(REFUSED, index + 1)
            .await
            .with_context(|| format!("malformed reply {} was not refused", index))?;
    }

    exchange(&session, FORGED)
        .await
        .context("after the forged reply")?;
    wait_for_count(UNAUTHENTIC, 1)
        .await
        .context("the forged reply was not refused")?;

    // Still here, and still carrying traffic on the same association. A
    // client that had aborted would not get this far: the case's process
    // would be gone.
    echo(&session, 0x55_01).await?;
    node.shutdown().await
}
