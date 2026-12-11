//! A simulated network link, for measuring a proxy the way it is used.
//!
//! Loopback has no bandwidth limit and no latency, so on it every meter is a
//! measure of processor time, and what a proxy costs is magnified to the whole
//! of the result. Over a real link the link is usually the limit. A [`Link`]
//! sits where the internet would, between a proxy client and its server, and
//! gives that leg of the path:
//!
//! * a rate in each direction, shared by every connection over the link, as
//!   one household's connections share one line;
//! * a one-way delay in each direction, half the round trip;
//! * a queue in front of the rate, measured in time, which a sender fills and
//!   then waits on. That is the queue an interactive exchange waits behind
//!   when a download is running;
//! * a round trip before a new connection carries anything: the TCP handshake
//!   that loopback makes free.
//!
//! It is TCP only. Each direction of a connection is read in chunks, booked
//! onto the link, and written out at the far end when the chunk would have
//! arrived. Nothing is lost or reordered: what is simulated is a link that is
//! slow and far away, not one that is lossy.
//!
//! The link runs in the harness process, so a meter that counts processor
//! time counts it too, identically on both sides of a comparison.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};

/// The conditions of a link.
#[derive(Clone, Copy, Debug)]
pub struct Profile {
    pub name: &'static str,
    /// From the server to the client, in megabits a second.
    pub down_mbit: f64,
    /// From the client to the server.
    pub up_mbit: f64,
    pub rtt: Duration,
    /// How much a direction's queue holds, as time at its rate.
    pub queue: Duration,
}

impl Profile {
    /// Bytes a second from the server to the client.
    pub fn down_bytes(&self) -> f64 {
        self.down_mbit * 1e6 / 8.0
    }

    /// Bytes a second from the client to the server.
    pub fn up_bytes(&self) -> f64 {
        self.up_mbit * 1e6 / 8.0
    }
}

/// The links measured: a fixed line nearby, a mobile network, and a server on
/// another continent -- where proxies are most often used from.
pub const PROFILES: &[Profile] = &[
    Profile {
        name: "broadband",
        down_mbit: 300.0,
        up_mbit: 30.0,
        rtt: Duration::from_millis(20),
        queue: Duration::from_millis(30),
    },
    Profile {
        name: "mobile",
        down_mbit: 50.0,
        up_mbit: 10.0,
        rtt: Duration::from_millis(60),
        queue: Duration::from_millis(60),
    },
    Profile {
        name: "overseas",
        down_mbit: 100.0,
        up_mbit: 20.0,
        rtt: Duration::from_millis(180),
        queue: Duration::from_millis(50),
    },
];

/// How much of a connection is read and booked at a time.
const CHUNK: usize = 16 * 1024;

/// A listener that forwards every connection to a target over a simulated
/// link. Stops accepting when dropped; connections already made end when
/// their sockets do.
pub struct Link {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Link {
    pub async fn start(target: SocketAddr, profile: Profile) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("binding the simulated link")?;
        let addr = listener.local_addr()?;
        let one_way = profile.rtt / 2;
        let up = Arc::new(Direction::new(profile.up_bytes(), one_way, profile.queue));
        let down = Arc::new(Direction::new(profile.down_bytes(), one_way, profile.queue));
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                let accepted = Instant::now();
                let (up, down) = (Arc::clone(&up), Arc::clone(&down));
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect(target).await else {
                        return;
                    };
                    let _ = client.set_nodelay(true);
                    let _ = server.set_nodelay(true);
                    let (client_read, client_write) = client.into_split();
                    let (server_read, server_write) = server.into_split();
                    // The client's first bytes leave once the handshake has
                    // gone there and back; the server's cannot come sooner
                    // than an answer to them.
                    let first_up = accepted + profile.rtt;
                    tokio::join!(
                        pump(client_read, server_write, up, first_up),
                        pump(server_read, client_write, down, first_up),
                    );
                });
            }
        });
        Ok(Self { addr, task })
    }

    /// Where a client connects to reach the target over the link.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One direction of a link: its rate, delay and queue, shared by every
/// connection over it.
struct Direction {
    bytes_per_second: f64,
    delay: Duration,
    queue: Duration,
    /// When the line is done sending what was booked onto it so far.
    free_at: Mutex<Instant>,
}

impl Direction {
    fn new(bytes_per_second: f64, delay: Duration, queue: Duration) -> Self {
        Self {
            bytes_per_second,
            delay,
            queue,
            free_at: Mutex::new(Instant::now()),
        }
    }

    /// Books `len` bytes onto the line, waiting first while its queue is full,
    /// and says when they arrive at the far end.
    async fn book(&self, len: usize) -> Instant {
        loop {
            let full_until = {
                let now = Instant::now();
                let mut free_at = self.free_at.lock().expect("never poisoned");
                let start = (*free_at).max(now);
                if start - now <= self.queue {
                    let sent = start + Duration::from_secs_f64(len as f64 / self.bytes_per_second);
                    *free_at = sent;
                    return sent + self.delay;
                }
                start - self.queue
            };
            sleep_until(full_until).await;
        }
    }
}

/// Carries one direction of a connection over the link, end of stream
/// included.
async fn pump(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    direction: Arc<Direction>,
    not_before: Instant,
) {
    // Booked chunks, in the order they arrive; `None` is the end of stream.
    // Unbounded, but the queue bounds it: a sender that fills the queue waits
    // in `book` before it is read again.
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Option<Vec<u8>>)>();
    let writer = tokio::spawn(async move {
        while let Some((at, chunk)) = rx.recv().await {
            sleep_until(at).await;
            match chunk {
                Some(chunk) => {
                    if to.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                None => {
                    let _ = to.shutdown().await;
                    return;
                }
            }
        }
    });

    let earliest = not_before + direction.delay;
    let mut last = earliest;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        last = direction.book(n).await.max(last);
        if tx.send((last, Some(buf[..n].to_vec()))).is_err() {
            break;
        }
    }
    let end = (Instant::now() + direction.delay).max(last);
    let _ = tx.send((end, None));
    drop(tx);
    let _ = writer.await;
}

/// The link the current case puts between proxy clients and their servers, if
/// any. A case runs in a process of its own, so this is per case.
static CURRENT: Mutex<Option<Profile>> = Mutex::new(None);

/// The link the current case runs behind.
pub fn current() -> Option<Profile> {
    *CURRENT.lock().expect("never poisoned")
}

/// Puts every topology this case deploys from now on behind `profile`.
pub fn set_current(profile: Option<Profile>) {
    *CURRENT.lock().expect("never poisoned") = profile;
}

/// The address a proxy client should dial to reach `server`: the server's own,
/// or a link to it when the case asked for one. The link has to be kept for as
/// long as the topology.
pub async fn dial(server: SocketAddr) -> Result<(SocketAddr, Option<Link>)> {
    let profile = *CURRENT.lock().expect("never poisoned");
    match profile {
        None => Ok((server, None)),
        Some(profile) => {
            let link = Link::start(server, profile).await?;
            Ok((link.addr(), Some(link)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn echo() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = stream.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
        (addr, task)
    }

    const TEST: Profile = Profile {
        name: "test",
        down_mbit: 80.0,
        up_mbit: 40.0,
        rtt: Duration::from_millis(40),
        queue: Duration::from_millis(20),
    };

    #[tokio::test]
    async fn a_first_exchange_takes_the_handshake_and_a_round_trip() {
        let (origin, _task) = echo().await;
        let link = Link::start(origin, TEST).await.unwrap();
        let started = Instant::now();
        let mut stream = TcpStream::connect(link.addr()).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        let first = started.elapsed();
        assert!(
            first >= Duration::from_millis(80) && first < Duration::from_millis(110),
            "{:?}",
            first
        );

        let started = Instant::now();
        stream.write_all(b"pong").await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        let next = started.elapsed();
        assert!(
            next >= Duration::from_millis(40) && next < Duration::from_millis(60),
            "{:?}",
            next
        );
        assert_eq!(&buf, b"pong");
    }

    /// An echo is limited by the slower direction, 40 Mbit/s, here 5 MB/s.
    #[tokio::test]
    async fn a_transfer_runs_at_the_rate_with_every_byte_in_order() {
        let (origin, _task) = echo().await;
        let link = Link::start(origin, TEST).await.unwrap();
        let stream = TcpStream::connect(link.addr()).await.unwrap();
        let (mut r, mut w) = stream.into_split();
        let data: Vec<u8> = (0..2_500_000u32).map(|i| (i * 7 + i / 255) as u8).collect();
        let sent = data.clone();
        let started = Instant::now();
        let writer = tokio::spawn(async move {
            w.write_all(&sent).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        let elapsed = started.elapsed().as_secs_f64();
        assert!(got == data);
        let rate = data.len() as f64 / elapsed;
        assert!(rate > 4.2e6 && rate < 5.1e6, "{} B/s", rate);
    }
}
