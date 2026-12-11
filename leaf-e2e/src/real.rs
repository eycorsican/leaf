//! Meters for how a proxy is used, over a simulated link.
//!
//! The meters in [`crate::meters`] run over loopback, where nothing limits a
//! transfer but processor time. They find regressions and show the ceiling,
//! and they show the proxy's cost at its largest: a bulk transfer in both
//! directions on one connection, at gigabytes a second, is the worst case for
//! leaf and rarely happens. These run the same topologies behind a
//! [`Link`](crate::link::Link) with the rate and latency of a real network,
//! and measure what someone using it would notice:
//!
//! * `first-byte`: a new connection's first answer, which pays every round
//!   trip of the proxy's handshake;
//! * `page-load`: a page of forty resources over six connections, as a browser
//!   fetches one;
//! * `download`: a large file, at the rate the link allows;
//! * `download-cpu`: the processor time it took, which is what a phone pays
//!   in battery once the link is the limit;
//! * `video`: processor time while a video plays, one segment a second;
//! * `interactive`: small exchanges while a download fills the link, the
//!   slowest tenth of them;
//! * `idle-memory`: the client's memory while it holds a thousand idle
//!   connections, which is what a phone's limit on a network extension is
//!   held against;
//! * `connection-memory`: what each of those connections adds to the client
//!   as it was when it started.
//!
//! The memory meters do not depend on the link, so they run behind one only;
//! see [`idle`].
//!
//! On a link the transfer meters come out close to 1.0 for anything that is
//! not badly broken, which is the honest answer to "is it slower in use". The
//! processor meters keep the difference visible. They count the proxy client's
//! process alone: leaf runs as its binary in these cases, as sing-box does,
//! so that the harness, the origin and the link in this process are left out.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::differential::{Budget, Measurement, MeasurementFuture, Meter, Net};
use crate::link::{self, Profile};

pub const FIRST_BYTE: Meter = Meter {
    name: "first-byte",
    run: |net| Box::pin(first_byte(net)) as MeasurementFuture,
    budget: Budget::AtMost(3.0),
};

pub const PAGE_LOAD: Meter = Meter {
    name: "page-load",
    run: |net| Box::pin(page_load(net)) as MeasurementFuture,
    budget: Budget::AtMost(3.0),
};

pub const DOWNLOAD: Meter = Meter {
    name: "download",
    run: |net| Box::pin(download(net)) as MeasurementFuture,
    budget: Budget::AtLeast(0.5),
};

#[cfg(unix)]
pub const DOWNLOAD_CPU: Meter = Meter {
    name: "download-cpu",
    run: |net| Box::pin(download_cpu(net)) as MeasurementFuture,
    budget: Budget::AtLeast(0.2),
};

#[cfg(unix)]
pub const VIDEO: Meter = Meter {
    name: "video",
    run: |net| Box::pin(video(net)) as MeasurementFuture,
    budget: Budget::AtMost(5.0),
};

pub const INTERACTIVE: Meter = Meter {
    name: "interactive",
    run: |net| Box::pin(interactive(net)) as MeasurementFuture,
    budget: Budget::AtMost(3.0),
};

pub const IDLE_MEMORY: Meter = Meter {
    name: "idle-memory",
    run: |net| Box::pin(idle_memory(net)) as MeasurementFuture,
    budget: Budget::AtMost(3.0),
};

pub const CONNECTION_MEMORY: Meter = Meter {
    name: "connection-memory",
    run: |net| Box::pin(connection_memory(net)) as MeasurementFuture,
    budget: Budget::AtMost(5.0),
};

/// The meters that run behind every link.
pub fn all() -> Vec<Meter> {
    let mut meters = vec![FIRST_BYTE, PAGE_LOAD, DOWNLOAD, INTERACTIVE];
    #[cfg(unix)]
    meters.extend([DOWNLOAD_CPU, VIDEO]);
    meters
}

/// The meters about connections that carry nothing, which the link makes no
/// difference to: they run behind the first one only.
pub fn idle() -> Vec<Meter> {
    vec![IDLE_MEMORY, CONNECTION_MEMORY]
}

/// The link the case is running behind. The meters size their transfers by
/// it, so that each takes about as long on every profile.
fn profile() -> Result<Profile> {
    link::current().context("a realistic meter runs behind a simulated link")
}

/// A connection that has carried a first exchange, so that whatever the proxy
/// does to set it up is over.
///
/// A proxy may answer the SOCKS request at once and connect to its server
/// afterwards, or connect first and answer then: leaf's TLS plugins do the
/// former and sing-box the latter. Either way the setup costs the same round
/// trips, and `first-byte` measures them; a meter about something else starts
/// after them, or it would charge them to one side only.
async fn open_ready(net: &Net) -> Result<TcpStream> {
    let started = Instant::now();
    let mut stream = open(net).await?;
    let opened = started.elapsed();
    fetch(&mut stream, 1024).await?;
    eprintln!(
        "leaf-e2e: socks reply after {:.1} ms, first answer after {:.1} ms",
        millis(opened),
        millis(started.elapsed())
    );
    Ok(stream)
}

async fn open(net: &Net) -> Result<TcpStream> {
    let serve = net
        .tcp_serve
        .context("this topology has no serving origin")?;
    let stream = net
        .socks
        .connect(serve)
        .await
        .context("opening a connection")?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Asks for `size` bytes and reads them.
async fn fetch(stream: &mut TcpStream, size: usize) -> Result<()> {
    stream.write_all(&(size as u64).to_le_bytes()).await?;
    let mut buf = vec![0u8; size.min(64 * 1024)];
    let mut left = size;
    while left > 0 {
        let want = left.min(buf.len());
        let n = stream.read(&mut buf[..want]).await?;
        anyhow::ensure!(n > 0, "the answer ended {} bytes short", left);
        left -= n;
    }
    Ok(())
}

fn millis(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1000.0
}

/// The median of five new connections' first answers, of 1 KiB each.
async fn first_byte(net: Net) -> Result<Measurement> {
    let mut times = Vec::new();
    for _ in 0..5 {
        let started = Instant::now();
        let mut stream = open(&net).await?;
        fetch(&mut stream, 1024).await?;
        times.push(millis(started.elapsed()));
    }
    times.sort_by(f64::total_cmp);
    Ok(Measurement {
        name: "first-byte",
        value: times[times.len() / 2],
        unit: "ms",
    })
}

/// A page: the document, then its stylesheets, scripts, fonts and images,
/// about 2.4 MB in all.
fn page() -> (usize, Vec<usize>) {
    let mut resources = vec![30_000, 30_000, 12_000];
    resources.extend([250_000, 180_000, 120_000, 90_000, 60_000, 25_000]);
    resources.extend([45_000, 40_000]);
    resources.extend((0..29).map(|i| 4_000 + (i * 37_000) % 120_000));
    (60_000, resources)
}

/// How many connections a browser opens to one server.
const BROWSER_CONNECTIONS: usize = 6;

/// The document on one connection, then everything else over six, kept alive.
async fn page_load(net: Net) -> Result<Measurement> {
    let (document, resources) = page();
    let started = Instant::now();
    let mut first = open(&net).await?;
    fetch(&mut first, document).await?;
    let queue = Arc::new(Mutex::new(resources));
    // The document's connection carries on with the rest; the others are
    // opened when they are first needed.
    let mut reused = Some(first);
    let mut workers = Vec::new();
    for _ in 0..BROWSER_CONNECTIONS {
        let queue = Arc::clone(&queue);
        let mut stream = reused.take();
        workers.push(tokio::spawn(async move {
            loop {
                let Some(size) = queue.lock().expect("never poisoned").pop() else {
                    return Ok::<_, anyhow::Error>(());
                };
                let connection = match stream.as_mut() {
                    Some(connection) => connection,
                    None => stream.insert(open(&net).await?),
                };
                fetch(connection, size).await?;
            }
        }));
    }
    for worker in workers {
        worker.await??;
    }
    Ok(Measurement {
        name: "page-load",
        value: millis(started.elapsed()),
        unit: "ms",
    })
}

/// About three seconds of the link's downstream rate.
fn download_size(profile: &Profile) -> usize {
    (profile.down_bytes() * 3.0) as usize
}

/// From the request on a new connection to the last byte, as someone who
/// clicks a link waits for it: the connection's setup is part of it, and so is
/// however long it takes to reach the link's rate.
async fn download(net: Net) -> Result<Measurement> {
    let size = download_size(&profile()?);
    let started = Instant::now();
    let mut stream = open(&net).await?;
    stream.write_all(&(size as u64).to_le_bytes()).await?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut left = size;
    // When each tenth arrived, for the case log: a slow start shows there.
    let mut marks = Vec::new();
    while left > 0 {
        let want = left.min(buf.len());
        let n = stream.read(&mut buf[..want]).await?;
        anyhow::ensure!(n > 0, "the answer ended {} bytes short", left);
        if left == size {
            marks.push(millis(started.elapsed()));
        }
        left -= n;
        let done = size - left;
        if done * 10 / size > (done - n) * 10 / size {
            marks.push(millis(started.elapsed()));
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    eprintln!(
        "leaf-e2e: download: first byte, then each tenth, ms: {:?}",
        marks.iter().map(|m| m.round()).collect::<Vec<_>>()
    );
    Ok(Measurement {
        name: "download",
        value: size as f64 / elapsed / (1024.0 * 1024.0),
        unit: "MiB/s",
    })
}

#[cfg(unix)]
async fn download_cpu(net: Net) -> Result<Measurement> {
    let size = download_size(&profile()?);
    let mut stream = open_ready(&net).await?;
    let before = crate::meters::apart_cpu_seconds()?;
    fetch(&mut stream, size).await?;
    let spent = (crate::meters::apart_cpu_seconds()? - before).max(f64::MIN_POSITIVE);
    Ok(Measurement {
        name: "download-cpu",
        value: size as f64 / spent / (1024.0 * 1024.0),
        unit: "MiB/cpu-s",
    })
}

/// A 1080p stream: 8 Mbit/s, fetched a second's segment at a time.
const VIDEO_SEGMENT: usize = 1_000_000;
const VIDEO_SEGMENTS: u32 = 10;

/// Processor time per second of video. A segment that arrives late is a stall,
/// and fails the measurement rather than making it look cheap.
#[cfg(unix)]
async fn video(net: Net) -> Result<Measurement> {
    let mut stream = open_ready(&net).await?;
    let started = Instant::now();
    let before = crate::meters::apart_cpu_seconds()?;
    for segment in 0..VIDEO_SEGMENTS {
        let due = started + Duration::from_secs(u64::from(segment));
        tokio::time::sleep_until(due).await;
        fetch(&mut stream, VIDEO_SEGMENT).await?;
        anyhow::ensure!(
            due.elapsed() < Duration::from_secs(1),
            "segment {} took {:?}: the video stalled",
            segment,
            due.elapsed()
        );
    }
    tokio::time::sleep_until(started + Duration::from_secs(u64::from(VIDEO_SEGMENTS))).await;
    let spent = crate::meters::apart_cpu_seconds()? - before;
    Ok(Measurement {
        name: "video",
        value: spent * 1000.0 / f64::from(VIDEO_SEGMENTS),
        unit: "cpu-ms/s",
    })
}

/// The slowest tenth of thirty small exchanges on an open connection, while
/// another connection downloads for as long as they take.
async fn interactive(net: Net) -> Result<Measurement> {
    let size = download_size(&profile()?);
    let mut background = open_ready(&net).await?;
    let load = tokio::spawn(async move {
        loop {
            if fetch(&mut background, size).await.is_err() {
                return;
            }
        }
    });
    let mut stream = open_ready(&net).await?;
    // Let the download fill the queue first.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut times = Vec::new();
    for _ in 0..30 {
        let started = Instant::now();
        fetch(&mut stream, 64).await?;
        times.push(millis(started.elapsed()));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    load.abort();
    times.sort_by(f64::total_cmp);
    Ok(Measurement {
        name: "interactive",
        value: times[times.len() * 9 / 10],
        unit: "ms",
    })
}

/// How many idle connections the memory meters hold.
const IDLE_CONNECTIONS: usize = 1000;

/// How many of them are being opened at once: enough to open a thousand
/// quickly, few enough for any listener's backlog.
const OPENING_AT_ONCE: usize = 64;

/// The idle connections, held for the deployment whose proxy they go through.
///
/// They are opened once, by the first repetition, and every one after reads
/// the memory again. Opening and closing a thousand connections a repetition
/// would leave each hop's sockets waiting out TIME_WAIT -- thirty seconds on a
/// Mac -- and run the machine out of ephemeral ports by the second side.
static HELD: tokio::sync::Mutex<Option<(std::net::SocketAddr, Vec<TcpStream>)>> =
    tokio::sync::Mutex::const_new(None);

/// Makes sure [`IDLE_CONNECTIONS`] connections are held through the proxy
/// `net` goes through, then gives the client's memory time to settle.
async fn hold_idle(net: &Net) -> Result<()> {
    let proxy = net.socks.proxy();
    let mut held = HELD.lock().await;
    if !matches!(held.as_ref(), Some((through, _)) if *through == proxy) {
        // Those of a deployment that is gone go first.
        *held = None;
        *held = Some((proxy, open_idle(net).await?));
    }
    drop(held);
    // Long enough for a garbage collector's next cycle, and for anything a
    // connection's setup left behind to go: an engine of the Go SDK gives its
    // buffers back within two seconds of going quiet.
    tokio::time::sleep(Duration::from_secs(3)).await;
    Ok(())
}

/// Opens [`IDLE_CONNECTIONS`] connections, each through a first exchange so
/// that the proxy has set up all it keeps for one.
async fn open_idle(net: &Net) -> Result<Vec<TcpStream>> {
    let gate = Arc::new(tokio::sync::Semaphore::new(OPENING_AT_ONCE));
    let mut opening = Vec::with_capacity(IDLE_CONNECTIONS);
    for _ in 0..IDLE_CONNECTIONS {
        let gate = Arc::clone(&gate);
        let net = net.clone();
        opening.push(tokio::spawn(async move {
            let _turn = gate.acquire_owned().await?;
            let mut stream = open(&net).await?;
            fetch(&mut stream, 1024).await?;
            Ok::<_, anyhow::Error>(stream)
        }));
    }
    let mut held = Vec::with_capacity(IDLE_CONNECTIONS);
    for (index, stream) in opening.into_iter().enumerate() {
        held.push(
            stream
                .await?
                .with_context(|| format!("opening idle connection {}", index))?,
        );
    }
    Ok(held)
}

fn mebibytes(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

async fn idle_memory(net: Net) -> Result<Measurement> {
    hold_idle(&net).await?;
    let (now, at_start) = crate::meters::apart_memory_bytes()?;
    eprintln!(
        "leaf-e2e: idle-memory: {:.1} MiB with {} idle connections, {:.1} MiB at start",
        mebibytes(now),
        IDLE_CONNECTIONS,
        mebibytes(at_start)
    );
    Ok(Measurement {
        name: "idle-memory",
        value: mebibytes(now),
        unit: "MiB",
    })
}

/// Measured from the client as it started, before the first connection.
async fn connection_memory(net: Net) -> Result<Measurement> {
    hold_idle(&net).await?;
    let (now, at_start) = crate::meters::apart_memory_bytes()?;
    Ok(Measurement {
        name: "connection-memory",
        value: now.saturating_sub(at_start) as f64 / 1024.0 / IDLE_CONNECTIONS as f64,
        unit: "KiB",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_about_the_size_it_says() {
        let (document, resources) = page();
        let total: usize = document + resources.iter().sum::<usize>();
        assert_eq!(resources.len() + 1, 41);
        assert!((2_000_000..3_000_000).contains(&total), "{}", total);
    }
}
