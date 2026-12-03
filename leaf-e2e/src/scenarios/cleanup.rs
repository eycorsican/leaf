//! Two Go plugins in one chain, and connections that end at awkward moments.
//!
//! The audit noted that both Go plugins carry a runtime of their own, that
//! leaf keeps them loaded for the life of the process, and that the Go TLS
//! plugin runs part of every connection in goroutines its SDK has to wait for
//! when the connection is destroyed. It asked for shutdown to be checked with
//! connections that close during the handshake or while a read or write is
//! pending. Those are the cases here, over `chain[go-tls, ws, go-trojan]`.
//!
//! What a case can see is the host's side: leaf logs, at trace, each engine
//! instance it creates and each one whose `destroy_instance` has returned.
//! The SDK's destroy waits for the connection's goroutines, so a goroutine
//! that never finishes shows up as an instance that is never destroyed, or a
//! node that will not shut down.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::client::Socks5;
use crate::differential::Deployment;
use crate::fixtures::Fixture;
use crate::flow;
use crate::logs;
use crate::node::{cfg, Node};
use crate::scenario::{boxed, CaseFuture, Scenario, Tag};
use crate::scenarios::differential::{self as matrix, Group, Stage};

const CREATED: &str = "stream engine instance created";
const DESTROYED: &str = "stream engine instance destroyed";

/// Connections per case: enough that a leak is not one unlucky connection.
const CONNECTIONS: usize = 8;

/// How long teardown may take once the client has gone.
const SETTLE: Duration = Duration::from_secs(20);

/// What the handshake case sets `OUTBOUND_HANDSHAKE_TIMEOUT` to, in seconds.
/// The default is thirty; the case is about what happens when it fires.
const HANDSHAKE_TIMEOUT: u64 = 2;

/// The chains the cases run over. All-Go is the one the audit asked about;
/// the Rust TLS plugin under leaf's own Trojan is there to tell a fault in the
/// Go plugins from one in the host, which both share.
const CHAINS: [(&str, Stage, Stage); 2] = [
    (
        "all-go",
        Stage::Plugin(Fixture::TlsCabiGo),
        Stage::Plugin(Fixture::TrojanCabiGo),
    ),
    (
        "tls-cabi-rs",
        Stage::Plugin(Fixture::TlsCabiRs),
        Stage::Native,
    ),
];

pub fn scenarios() -> Vec<Scenario> {
    let mut scenarios = Vec::new();
    for (name, tls, trojan) in CHAINS {
        let group = Group::TlsChain { tls, trojan };
        let fixtures = group.fixtures();
        let mut tags = vec![Tag::Plugin];
        tags.extend(matrix::toolchain_tags(&fixtures));
        let case = |what: &str, run: fn(Stage, Stage) -> CaseFuture| {
            Scenario::new(
                format!("plugin-cleanup/{}/{}", name, what),
                "plugin-cleanup",
                move || run(tls, trojan),
            )
            .tags(tags.clone())
            .needs(fixtures.clone())
            .timeout(Duration::from_secs(90))
        };
        scenarios.push(
            case("close-during-handshake", |tls, trojan| {
                boxed(close_during_handshake(tls, trojan))
            })
            .env("OUTBOUND_HANDSHAKE_TIMEOUT", HANDSHAKE_TIMEOUT.to_string()),
        );
        scenarios.push(case("close-with-a-read-pending", |tls, trojan| {
            boxed(close_with_a_read_pending(tls, trojan))
        }));
        scenarios.push(case("close-with-a-write-pending", |tls, trojan| {
            boxed(close_with_a_write_pending(tls, trojan))
        }));
    }
    scenarios
}

/// A TCP server that accepts and then does nothing at all: it neither reads
/// nor writes, so a handshake sent to it never completes and a writer
/// sending to it is eventually held up by flow control.
struct BlackHole {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl BlackHole {
    async fn start() -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            // Held, not dropped: a closed socket would end the handshake.
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        Ok(Self {
            addr,
            accepted,
            task,
        })
    }
}

impl Drop for BlackHole {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn count(needle: &str) -> Result<usize> {
    let path = std::env::var(logs::ENV_LOG_FILE)
        .context("log assertions need the runner's child process")?;
    Ok(std::fs::read_to_string(path)?.matches(needle).count())
}

async fn wait_until(
    what: &str,
    within: Duration,
    mut done: impl FnMut() -> Result<bool>,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + within;
    while !done()? {
        ensure!(
            tokio::time::Instant::now() < deadline,
            "{} within {:?}",
            what,
            within
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// Every instance the host created has been destroyed.
async fn wait_for_balance() -> Result<usize> {
    let mut seen = (0, 0);
    wait_until("not every engine instance was destroyed", SETTLE, || {
        seen = (count(CREATED)?, count(DESTROYED)?);
        Ok(seen.0 == seen.1)
    })
    .await
    .with_context(|| format!("{} created, {} destroyed", seen.0, seen.1))?;
    Ok(seen.0)
}

/// The chain still carries a connection after the ones that were abandoned.
async fn still_works(socks: Socks5, origin: SocketAddr) -> Result<()> {
    let mut stream = socks.connect(origin).await?;
    tokio::time::timeout(
        Duration::from_secs(15),
        flow::echo_roundtrip(&mut stream, b"after"),
    )
    .await
    .context("no echo after the abandoned connections")??;
    Ok(())
}

/// The server never answers the TLS handshake, and the clients leave while
/// the TLS engine is still waiting for its ServerHello.
///
/// leaf does not read from a client until its outbound handshake is done, so
/// it cannot see the client leave; what ends these sessions is
/// `OUTBOUND_HANDSHAKE_TIMEOUT`. Before it existed they lasted as long as the
/// server stayed up.
async fn close_during_handshake(tls: Stage, trojan: Stage) -> Result<()> {
    let hole = BlackHole::start().await?;
    let node = Node::new("client")
        .socks_inbound()?
        .outbound(cfg::chain(
            "chain-out",
            &["tls-out", "ws-out", "trojan-out"],
        ))
        .outbound(matrix::tls_actor(tls)?)
        .outbound(cfg::ws("ws-out", matrix::WS_PATH))
        .outbound(matrix::trojan_actor(trojan, hole.addr)?)
        .start()
        .await?;
    let socks = Socks5::new(node.socks_addr()?);

    let mut clients: Vec<TcpStream> = Vec::new();
    for _ in 0..CONNECTIONS {
        let mut stream = socks.connect(hole.addr).await?;
        // leaf answers the SOCKS request at once and dials on the first
        // bytes; these never get further than the TLS engine.
        stream.write_all(b"hello").await?;
        clients.push(stream);
    }
    // Every connection has reached the server and has a TLS engine waiting
    // on it: the handshake is in progress.
    wait_until("the handshakes did not all start", SETTLE, || {
        Ok(hole.accepted.load(Ordering::SeqCst) >= CONNECTIONS && count(CREATED)? >= CONNECTIONS)
    })
    .await?;

    drop(clients);
    let created = wait_for_balance().await?;
    ensure!(
        created >= CONNECTIONS,
        "only {} instances were created",
        created
    );
    node.shutdown().await
}

/// Established connections whose client leaves while a read is outstanding:
/// the origin has nothing more to say, so every engine is parked waiting for
/// the network.
async fn close_with_a_read_pending(tls: Stage, trojan: Stage) -> Result<()> {
    let deployment: Deployment = Group::TlsChain { tls, trojan }.deploy().await?;
    let net = deployment.net();

    let mut readers = Vec::new();
    for _ in 0..CONNECTIONS {
        let mut stream = net.socks.connect(net.tcp_origin).await?;
        flow::echo_roundtrip(&mut stream, b"hello").await?;
        readers.push(tokio::spawn(async move {
            let mut buf = [0u8; 1];
            let _ = stream.read(&mut buf).await;
        }));
    }
    // Long enough for every read to have reached the engines.
    tokio::time::sleep(Duration::from_millis(300)).await;
    for reader in &readers {
        ensure!(
            !reader.is_finished(),
            "a read finished with nothing to read"
        );
        reader.abort();
    }
    for reader in readers {
        let _ = reader.await;
    }

    wait_for_balance().await?;
    still_works(net.socks, net.tcp_origin).await?;
    wait_for_balance().await?;
    deployment.shutdown().await
}

/// Established connections whose client leaves while a write is held up: the
/// destination reads nothing, so the data backs up through the chain until
/// the client's own write cannot finish. Then the destination goes too.
///
/// Both have to go. With the client gone and the destination still up but
/// not reading, leaf keeps the session: its pending write never completes,
/// and it does not read the client again until it does, so it never sees the
/// client's close. That is TCP's to settle, not the engines', and the same
/// with leaf's own protocols; what has to hold here is that once the
/// connection does end, every engine instance on it is destroyed.
async fn close_with_a_write_pending(tls: Stage, trojan: Stage) -> Result<()> {
    let hole = BlackHole::start().await?;
    let deployment: Deployment = Group::TlsChain { tls, trojan }.deploy().await?;
    let net = deployment.net();

    let mut writers = Vec::new();
    for index in 0..CONNECTIONS {
        let mut stream = net.socks.connect(hole.addr).await?;
        let chunk = flow::pseudo_random(64 * 1024, index as u64);
        writers.push(tokio::spawn(async move {
            loop {
                if stream.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        }));
    }
    // Every connection has reached the destination, and has had time to fill
    // the buffers between here and there.
    wait_until("the connections did not all arrive", SETTLE, || {
        Ok(hole.accepted.load(Ordering::SeqCst) >= CONNECTIONS)
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    for writer in &writers {
        ensure!(
            !writer.is_finished(),
            "a writer stopped before it was abandoned"
        );
        writer.abort();
    }
    for writer in writers {
        let _ = writer.await;
    }
    drop(hole);

    wait_for_balance().await?;
    still_works(net.socks, net.tcp_origin).await?;
    wait_for_balance().await?;
    deployment.shutdown().await
}
