//! What the Go plugins in this process are holding.
//!
//! The host's own checks stop at the boundary: it counts engine instances, and
//! [`crate::alloc`] counts what Rust's allocator hands out. A Go plugin's
//! goroutines and heap belong to its Go runtime, so a goroutine left behind by
//! a closed connection, or a reader goroutine draining a socket into Go memory
//! while nobody reads, passes every one of those checks.
//!
//! Every Go plugin this suite builds exports `leafabi_debug_stats` (the SDK's
//! `leafabi_debug` tag; see `leaf-plugins/leaf-abi-go/debugstats.go`). As with
//! [`crate::conformance`], opening the library again from the test gets the
//! image the host already mapped, so the numbers are the host's plugin's own.
//! Each library has a runtime of its own, and the figures here are summed over
//! the libraries being watched.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::fixtures::Fixture;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub goroutines: u64,
    /// Reachable Go heap, read after a collection.
    pub heap: u64,
}

impl std::fmt::Display for Stats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} goroutines, {:.1} MiB of Go heap",
            self.goroutines,
            self.heap as f64 / (1024.0 * 1024.0)
        )
    }
}

/// The Go libraries the case in this process watches. A case runs in a
/// process of its own, so this is set once, by the case, before its plugin
/// topology carries anything.
static WATCHED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Watches the Go plugins among `fixtures`, and nothing else from now on.
pub fn watch(fixtures: &[Fixture]) -> Result<()> {
    let mut paths = Vec::new();
    for fixture in fixtures.iter().filter(|f| f.is_go()) {
        paths.push(fixture.path()?);
    }
    *WATCHED.lock().unwrap() = paths;
    Ok(())
}

/// Stops watching, for the native side of a case.
pub fn unwatch() {
    WATCHED.lock().unwrap().clear();
}

/// The watched plugins' figures, summed; `None` when nothing is watched.
///
/// Fails if a watched library is not already loaded: a figure read from a
/// fresh copy would come from a runtime that never carried anything, and every
/// check made with it would pass.
pub fn sample() -> Result<Option<Stats>> {
    let paths = WATCHED.lock().unwrap().clone();
    if paths.is_empty() {
        return Ok(None);
    }
    let mut total = Stats::default();
    for path in &paths {
        let one = read(path)?;
        total.goroutines += one.goroutines;
        total.heap += one.heap;
    }
    Ok(Some(total))
}

#[cfg(unix)]
fn read(path: &std::path::Path) -> Result<Stats> {
    type StatsFn = unsafe extern "C" fn(*mut u64, *mut u64);
    // Safety: the path names a Go plugin this suite built with the
    // `leafabi_debug` tag, and the symbol has the signature declared above.
    unsafe {
        let library = libloading::os::unix::Library::open(
            Some(path),
            libc::RTLD_NOW | libc::RTLD_NOLOAD,
        )
        .with_context(|| {
            format!(
                "{} is not loaded in this process, so its runtime carried nothing",
                path.display()
            )
        })?;
        let read: libloading::os::unix::Symbol<StatsFn> = library
            .get(b"leafabi_debug_stats\0")
            .with_context(|| {
                format!(
                    "{} does not export leafabi_debug_stats; was it built with the leafabi_debug tag?",
                    path.display()
                )
            })?;
        let mut stats = Stats::default();
        read(&mut stats.goroutines, &mut stats.heap);
        Ok(stats)
    }
}

#[cfg(not(unix))]
fn read(path: &std::path::Path) -> Result<Stats> {
    bail!(
        "reading {}'s Go runtime is only done on unix",
        path.display()
    )
}

/// How far above where it started a plugin's Go heap may settle once its
/// connections are gone: the runtime's own pools and the SDK's buffer free
/// lists stay, and are bounded.
pub const HEAP_SETTLE_SLACK: u64 = 8 * 1024 * 1024;

/// How many more goroutines than at the start a runtime may settle with: the
/// few it starts on first need and keeps (the finalizer, a scavenger, a timer
/// goroutine). A goroutine leaked per connection, over the hundreds of
/// connections a stress load opens, is far past this.
pub const GOROUTINE_SETTLE_SLACK: u64 = 8;

/// Waits for the watched runtimes to give back what a load took: every
/// goroutine a connection started gone, and the heap back near `baseline`.
///
/// Goroutines end when the host destroys the instance and the plugin's own
/// readers see their sockets closed, which is after the session ends, so this
/// polls.
pub async fn wait_for_baseline(baseline: Stats, within: Duration) -> Result<Stats> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let now = match sample()? {
            Some(now) => now,
            None => return Ok(baseline),
        };
        let settled = now.goroutines <= baseline.goroutines + GOROUTINE_SETTLE_SLACK
            && now.heap <= baseline.heap + HEAP_SETTLE_SLACK;
        if settled {
            return Ok(now);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "the Go plugins did not give back what the load took: {} before it, {} {:?} after it ended",
                baseline,
                now,
                within
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
