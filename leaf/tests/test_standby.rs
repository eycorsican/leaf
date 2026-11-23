//! The `standby` group end to end: fake SOCKS5 outbounds on loopback that
//! fail the way censored paths do (closed port, reset after the first write,
//! silent after the handshake, killed after answering, never answering, slow)
//! and a healthy fake SOCKS5 outbound last (the costly fallback). The fake
//! servers count accepted connections, connections that carried data and
//! connections alive at once; the last actor's server shows whether the
//! fallback was ever touched.
//!
//! How the tests fail without the feature: without the `standby` group the
//! conf is refused (`Leaf::start` panics); with leaf's `failover` its health
//! checks would dial the actors while idle ("no connection while idle", "the
//! last actor was touched"); without judging by response bytes a silent or
//! resetting actor would stay current (connections keep failing); without the
//! ClientHello replay the TLS connections that hit a silent actor fail;
//! replaying plaintext would show two requests at the HTTP target; without
//! the trial/probation rules the silent retry would be marked up; without
//! early-death the actor killed after answering stays current; without flap
//! damping the retry interval stays at its minimum; without per-network
//! memory and the state file, switching back and restarting would walk the
//! list again (the first actor's server would see the connection); without
//! the parallel cap more servers would see attempts at once; without leaf
//! hashing network ids the state file holds them hex-encoded; without the
//! lenient standby settings a conf with future keys is refused
//! (`Leaf::start` panics).

#![cfg(all(
    feature = "outbound-standby",
    feature = "outbound-socks",
    feature = "inbound-socks",
    feature = "config-conf",
    feature = "rustls-tls",
    any(feature = "rustls-tls-aws-lc", feature = "rustls-tls-ring"),
))]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;
use tokio_rustls::rustls;

const T: Duration = Duration::from_secs(20);

const HEALTHY: u8 = 0;
/// Completes the SOCKS handshake, then resets on the first payload with
/// nothing sent back.
const RESET: u8 = 1;
/// Accepts and never answers the SOCKS greeting.
const NEVER: u8 = 2;
/// Completes the handshake and forwards the client's bytes to the target,
/// but nothing comes back, ever (a blackhole after the handshake).
const SILENT: u8 = 3;
/// Healthy, then resets the connection `death` after its first byte.
const EARLY: u8 = 4;

#[derive(Default)]
struct Counters {
    accepts: AtomicUsize,
    /// Connections in which data flowed through (healthy relaying).
    carried: AtomicUsize,
    /// Connections whose payload reached the server (any mode).
    fed: AtomicUsize,
    live: AtomicUsize,
}

/// A fake SOCKS5 server: one of the group's actors.
struct Fake {
    addr: SocketAddr,
    mode: Arc<AtomicU8>,
    /// Delay before the greeting reply (a slow but working actor), ms.
    delay_ms: Arc<AtomicU64>,
    /// `EARLY`: the reset after the first byte, ms.
    death_ms: Arc<AtomicU64>,
    n: Arc<Counters>,
    task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Fake {
    async fn start(mode: u8) -> Self {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let p = Self {
            addr,
            mode: Arc::new(AtomicU8::new(mode)),
            delay_ms: Default::default(),
            death_ms: Default::default(),
            n: Default::default(),
            task: Default::default(),
        };
        p.open();
        p
    }

    async fn slow(delay: Duration) -> Self {
        let p = Self::start(HEALTHY).await;
        p.delay_ms.store(delay.as_millis() as u64, SeqCst);
        p
    }

    fn set(&self, mode: u8) {
        self.mode.store(mode, SeqCst);
    }

    fn early(&self, death: Duration) {
        self.death_ms.store(death.as_millis() as u64, SeqCst);
        self.set(EARLY);
    }

    /// Listens (again) on its port.
    fn open(&self) {
        let s = TcpSocket::new_v4().unwrap();
        s.set_reuseaddr(true).unwrap();
        s.bind(self.addr).unwrap();
        let l = s.listen(64).unwrap();
        let (mode, delay, death, n) = (
            self.mode.clone(),
            self.delay_ms.clone(),
            self.death_ms.clone(),
            self.n.clone(),
        );
        let t = tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                n.accepts.fetch_add(1, SeqCst);
                n.live.fetch_add(1, SeqCst);
                let (mode, delay, death, n) = (
                    mode.load(SeqCst),
                    delay.load(SeqCst),
                    death.load(SeqCst),
                    n.clone(),
                );
                tokio::spawn(async move {
                    serve(
                        s,
                        mode,
                        Duration::from_millis(delay),
                        Duration::from_millis(death),
                        &n,
                    )
                    .await;
                    n.live.fetch_sub(1, SeqCst);
                });
            }
        });
        *self.task.lock().unwrap() = Some(t);
    }

    /// Closes the port: connections are refused.
    fn close(&self) {
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
        for _ in 0..100 {
            if std::net::TcpStream::connect(self.addr).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("port still open");
    }

    fn accepts(&self) -> usize {
        self.n.accepts.load(SeqCst)
    }

    fn carried(&self) -> usize {
        self.n.carried.load(SeqCst)
    }

    fn fed(&self) -> usize {
        self.n.fed.load(SeqCst)
    }

    fn live(&self) -> usize {
        self.n.live.load(SeqCst)
    }

    /// The last actor (the fallback) was never touched.
    fn untouched(&self) {
        assert_eq!(self.accepts(), 0, "the last actor was touched");
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
}

#[allow(deprecated)]
fn reset(s: TcpStream) {
    let _ = s.set_linger(Some(Duration::ZERO));
    drop(s);
}

async fn serve(mut s: TcpStream, mode: u8, delay: Duration, death: Duration, n: &Counters) {
    let mut buf = vec![0u8; 512];
    if mode == NEVER {
        while matches!(s.read(&mut buf).await, Ok(k) if k > 0) {}
        return;
    }
    // Greeting: VER NMETHODS METHODS → no authentication.
    let Ok(_) = s.read_exact(&mut buf[..2]).await else {
        return;
    };
    let k = buf[1] as usize;
    let Ok(_) = s.read_exact(&mut buf[..k]).await else {
        return;
    };
    tokio::time::sleep(delay).await;
    let Ok(_) = s.write_all(&[5, 0]).await else {
        return;
    };
    // Request: VER CMD RSV ATYP ADDR PORT (CONNECT).
    let Ok(_) = s.read_exact(&mut buf[..4]).await else {
        return;
    };
    let host = match buf[3] {
        1 => {
            let Ok(_) = s.read_exact(&mut buf[..4]).await else {
                return;
            };
            format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3])
        }
        3 => {
            let Ok(_) = s.read_exact(&mut buf[..1]).await else {
                return;
            };
            let l = buf[0] as usize;
            let Ok(_) = s.read_exact(&mut buf[..l]).await else {
                return;
            };
            String::from_utf8_lossy(&buf[..l]).into_owned()
        }
        _ => return,
    };
    let Ok(_) = s.read_exact(&mut buf[..2]).await else {
        return;
    };
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    let Ok(_) = s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await else {
        return;
    };
    if mode == RESET {
        if matches!(s.read(&mut buf[..1]).await, Ok(1)) {
            n.fed.fetch_add(1, SeqCst);
        }
        // Payload left unread and linger 0: a reset.
        reset(s);
        return;
    }
    let Ok(t) = TcpStream::connect((host.as_str(), port)).await else {
        return;
    };
    if mode == SILENT {
        silent(s, t, n).await;
        return;
    }
    let death = (mode == EARLY).then_some(death);
    pump(s, t, n, death).await;
}

/// Client → target only; the target's answers are dropped.
async fn silent(s: TcpStream, t: TcpStream, n: &Counters) {
    let (mut sr, _sw) = s.into_split();
    let (mut tr, mut tw) = t.into_split();
    tokio::spawn(async move {
        let mut b = [0u8; 4096];
        while matches!(tr.read(&mut b).await, Ok(k) if k > 0) {}
    });
    let mut b = [0u8; 4096];
    let mut first = true;
    loop {
        match sr.read(&mut b).await {
            Ok(0) | Err(_) => return,
            Ok(k) => {
                if first {
                    first = false;
                    n.fed.fetch_add(1, SeqCst);
                }
                if tw.write_all(&b[..k]).await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn pump(mut s: TcpStream, mut t: TcpStream, n: &Counters, death: Option<Duration>) {
    let mut a = vec![0u8; 16384];
    let mut b = vec![0u8; 16384];
    let mut counted = false;
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let kill = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        let moved = tokio::select! {
            r = s.read(&mut a) => match r {
                Ok(k) if k > 0 => t.write_all(&a[..k]).await.is_ok(),
                _ => false,
            },
            r = t.read(&mut b) => match r {
                Ok(k) if k > 0 => s.write_all(&b[..k]).await.is_ok(),
                _ => false,
            },
            _ = kill => {
                reset(s);
                return;
            }
        };
        if !moved {
            break;
        }
        if !counted {
            counted = true;
            n.carried.fetch_add(1, SeqCst);
            n.fed.fetch_add(1, SeqCst);
            deadline = death.map(|d| tokio::time::Instant::now() + d);
        }
    }
    let _ = s.shutdown().await;
}

/// A free loopback port (TCP).
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `len` bytes that differ with `seed`.
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A state directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "leaf-standby-test-{}-{nanos}-{}",
            std::process::id(),
            N.fetch_add(1, SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A leaf runtime started from `conf` on its own thread; shut down on drop
/// (also when a failed assertion unwinds, so the test ends).
struct Leaf {
    id: leaf::RuntimeId,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Leaf {
    fn start(id: leaf::RuntimeId, conf: String) -> Self {
        let thread = std::thread::spawn(move || {
            let opts = leaf::StartOptions {
                config: leaf::Config::Str(conf),
                #[cfg(feature = "auto-reload")]
                auto_reload: false,
                runtime_opt: leaf::RuntimeOption::MultiThreadAuto(2 * 1024 * 1024),
            };
            leaf::start(id, opts).expect("leaf start");
        });
        for _ in 0..400 {
            if leaf::is_running(id) {
                return Self {
                    id,
                    thread: Some(thread),
                };
            }
            assert!(!thread.is_finished(), "leaf exited at start");
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("leaf did not start");
    }

    /// Shuts leaf down and waits until it has stopped.
    fn stop(&mut self) {
        let Some(t) = self.thread.take() else { return };
        let id = self.id;
        // `leaf::shutdown` blocks: not on a runtime thread.
        let run = move || {
            let sent = std::thread::spawn(move || leaf::shutdown(id))
                .join()
                .unwrap();
            assert!(sent, "shutdown signal");
            let t0 = Instant::now();
            while !t.is_finished() {
                assert!(t0.elapsed() < Duration::from_secs(10), "leaf did not stop");
                std::thread::sleep(Duration::from_millis(20));
            }
            t.join().expect("leaf thread");
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(run);
        } else {
            run();
        }
    }
}

impl Drop for Leaf {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Only the signal: no assertion, no wait while unwinding.
            if self.thread.take().is_some() {
                let id = self.id;
                let _ = std::thread::spawn(move || leaf::shutdown(id)).join();
            }
        } else {
            self.stop();
        }
    }
}

/// SOCKS5 CONNECT to `host:port` by name.
async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0], "socks greeting");
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend(host.as_bytes());
    req.extend(port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.unwrap();
    assert_eq!(h[3], 1, "IPv4 bound address");
    let mut a = [0u8; 6];
    s.read_exact(&mut a).await.unwrap();
    assert_eq!(h[1], 0, "socks connect refused");
    s
}

/// A TCP echo server.
async fn tcp_echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// An HTTP server answering every request with `body`; counts requests.
async fn http_server(body: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let seen = n.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut req: Vec<u8> = vec![];
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(k) => req.extend(&buf[..k]),
                    }
                }
                seen.fetch_add(1, SeqCst);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (a, n)
}

fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "rustls-tls-aws-lc")]
    let p = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(not(feature = "rustls-tls-aws-lc"))]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

/// A TLS echo server (rustls, a self-signed certificate for localhost) and
/// a client config that trusts it.
#[derive(Clone)]
struct Tls {
    addr: SocketAddr,
    client: Arc<rustls::ClientConfig>,
}

async fn tls_echo() -> Tls {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let server = rustls::ServerConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let (mut r, mut w) = tokio::io::split(tls);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    Tls {
        addr,
        client: Arc::new(client),
    }
}

/// A TLS handshake and a 4 KiB echo to `target` through leaf's SOCKS inbound
/// (the client's first flight is a ClientHello); false if it fails or takes
/// longer than 20 s.
async fn tls_ok(proxy: SocketAddr, target: &Tls, seed: u64) -> bool {
    let Ok(s) = timeout(T, socks_connect(proxy, "127.0.0.1", target.addr.port())).await else {
        return false;
    };
    let connector = tokio_rustls::TlsConnector::from(target.client.clone());
    let run = async {
        let name = rustls::pki_types::ServerName::try_from("localhost").ok()?;
        let mut tls = connector.connect(name, s).await.ok()?;
        let data = pattern(4096, seed);
        tls.write_all(&data).await.ok()?;
        let mut got = vec![0u8; data.len()];
        tls.read_exact(&mut got).await.ok()?;
        Some(got == data)
    };
    timeout(Duration::from_secs(20), run)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// A 16 KiB echo through leaf's SOCKS inbound (plaintext); false if it fails
/// or takes longer than 20 s.
async fn echo_ok(proxy: SocketAddr, echo: SocketAddr, seed: u64) -> bool {
    let data = pattern(16 * 1024, seed);
    let Ok(mut s) = timeout(T, socks_connect(proxy, "127.0.0.1", echo.port())).await else {
        return false;
    };
    let (mut r, mut w) = s.split();
    let send = async {
        let _ = w.write_all(&data).await;
    };
    let mut got = vec![0u8; data.len()];
    let read = async { r.read_exact(&mut got).await.is_ok() };
    let ok = timeout(Duration::from_secs(20), async {
        tokio::join!(send, read).1
    })
    .await
    .unwrap_or(false);
    ok && got == data
}

/// One HTTP GET by IP through leaf; the response if it answered 200.
async fn http_get(proxy: SocketAddr, target: SocketAddr) -> Option<String> {
    let mut s = timeout(T, socks_connect(proxy, "127.0.0.1", target.port()))
        .await
        .ok()?;
    s.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target.port()
        )
        .as_bytes(),
    )
    .await
    .ok()?;
    let mut resp = String::new();
    timeout(Duration::from_secs(10), s.read_to_string(&mut resp))
        .await
        .ok()?
        .ok()?;
    resp.starts_with("HTTP/1.1 200").then_some(resp)
}

async fn wait_listening(proxy: SocketAddr) {
    for _ in 0..100 {
        if TcpStream::connect(proxy).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("leaf not listening");
}

/// leaf with `P0..Pn = socks` to `actors` and
/// `Auto = standby, P0, .., Pn, {group}, state-dir=STATE/standby`; the last
/// of `actors` is the group's last actor.
fn conf(port: u16, state: &Path, actors: &[&Fake], group: &str) -> String {
    let proxies: String = actors
        .iter()
        .enumerate()
        .map(|(i, f)| format!("P{i} = socks, 127.0.0.1, {}\n", f.addr.port()))
        .collect();
    let names: String = (0..actors.len()).map(|i| format!("P{i}, ")).collect();
    format!(
        "[General]\nloglevel = info\nsocks-interface = 127.0.0.1\nsocks-port = {port}\n\n\
         [Proxy]\n{proxies}\n\
         [Proxy Group]\nAuto = standby, {names}{group}, state-dir={}\n\n\
         [Rule]\nFINAL, Auto\n",
        state.join("standby").display()
    )
}

async fn start_leaf(id: leaf::RuntimeId, conf: String) -> (Leaf, SocketAddr) {
    let port = conf
        .lines()
        .find_map(|l| l.strip_prefix("socks-port = "))
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let leaf = Leaf::start(id, conf);
    let proxy: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    wait_listening(proxy).await;
    (leaf, proxy)
}

/// Makes plaintext echoes every `every` until one fails; returns how many.
async fn echo_until_fail(
    proxy: SocketAddr,
    echo: SocketAddr,
    every: Duration,
    limit: Duration,
) -> usize {
    let t0 = Instant::now();
    let mut made = 0;
    loop {
        assert!(t0.elapsed() < limit, "no failure after {made} connections");
        made += 1;
        if !echo_ok(proxy, echo, made as u64).await {
            return made;
        }
        tokio::time::sleep(every).await;
    }
}

/// Makes plaintext echoes every `every` until `done()`; returns how many.
async fn echo_until(
    proxy: SocketAddr,
    echo: SocketAddr,
    every: Duration,
    limit: Duration,
    done: impl Fn() -> bool,
) -> usize {
    let t0 = Instant::now();
    let mut made = 0;
    while !done() {
        assert!(t0.elapsed() < limit, "gave up after {made} connections");
        let _ = echo_ok(proxy, echo, made as u64).await;
        made += 1;
        tokio::time::sleep(every).await;
    }
    made
}

/// Healthy primary: the last actor is never touched. Closed port: each
/// connection falls to the last actor at once and still works; after
/// `down-after` the primary is skipped. Port open again: a real connection
/// retries it when due; it is on trial, then probation, and preferred again
/// after `stable`; its server sees no connection that is not a real one.
#[tokio::test(flavor = "multi_thread")]
async fn healthy_primary_never_touches_the_last_closed_port_moves_to_it_and_back() {
    let echo = tcp_echo().await;
    let state = TempDir::new();
    let p = Fake::start(HEALTHY).await;
    let last = Fake::start(HEALTHY).await;
    let group = "stagger=0.3, timeout=30, down-after=3, retry=1-4, stable=2";
    let (leaf, proxy) = start_leaf(71, conf(free_port(), state.path(), &[&p, &last], group)).await;

    for i in 0..4 {
        assert!(
            echo_ok(proxy, echo, i).await,
            "echo {i} through the healthy primary"
        );
    }
    assert_eq!((p.accepts(), p.carried()), (4, 4));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(p.accepts(), 4, "no connection to the primary while idle");
    last.untouched();

    // Closed port: every connection still works, through the last actor.
    p.close();
    for i in 0..5 {
        assert!(
            echo_ok(proxy, echo, 10 + i).await,
            "echo {i} with the primary's port closed"
        );
    }
    assert_eq!(last.carried(), 5);

    // Open again: retried within the backoff (1, 2, 4 s ±30 %), on trial,
    // answers, probation; preferred again after `stable` (2 s).
    p.open();
    let before = p.accepts();
    let t0 = Instant::now();
    let mut made = echo_until(
        proxy,
        echo,
        Duration::from_millis(300),
        Duration::from_secs(30),
        || p.carried() > 4,
    )
    .await;
    eprintln!(
        "primary answered again after {made} connections, {:?}",
        t0.elapsed()
    );
    let t1 = Instant::now();
    while t1.elapsed() < Duration::from_millis(2600) {
        assert!(echo_ok(proxy, echo, 200).await, "echo on probation");
        made += 1;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        p.accepts() - before <= made,
        "a connection to the primary that no client made"
    );
    let carried = p.carried();
    let last_before = last.carried();
    for i in 0..3 {
        assert!(
            echo_ok(proxy, echo, 300 + i).await,
            "echo {i} after recovery"
        );
    }
    assert_eq!(
        p.carried(),
        carried + 3,
        "the primary is not preferred again"
    );
    assert_eq!(
        last.carried(),
        last_before,
        "the last actor used after recovery"
    );
    let a = p.accepts();
    let b = last.accepts();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        (p.accepts(), last.accepts()),
        (a, b),
        "no connection while idle"
    );
    drop(leaf);
}

/// A working primary starts resetting on the first payload: those
/// connections fail (plaintext is never replayed) and after `down-after`
/// traffic goes to the last actor; while down it sees no connection (no
/// probes). `network_changed` to a new network starts fresh: the primary
/// first.
#[tokio::test(flavor = "multi_thread")]
async fn reset_after_first_write_moves_to_the_last_and_a_new_network_starts_fresh() {
    let echo = tcp_echo().await;
    let state = TempDir::new();
    let p = Fake::start(HEALTHY).await;
    let last = Fake::start(HEALTHY).await;
    let group = "stagger=0.3, timeout=30, down-after=3, retry=60-120";
    let (leaf, proxy) = start_leaf(72, conf(free_port(), state.path(), &[&p, &last], group)).await;

    assert!(echo_ok(proxy, echo, 1).await);
    p.set(RESET);
    for i in 0..3 {
        assert!(
            !echo_ok(proxy, echo, 10 + i).await,
            "echo {i} through the resetting primary worked"
        );
    }
    assert_eq!(p.accepts(), 4);
    assert_eq!(
        last.accepts(),
        0,
        "the last actor tried before the primary was down"
    );
    for i in 0..3 {
        assert!(
            echo_ok(proxy, echo, 20 + i).await,
            "echo {i} after the primary went down"
        );
    }
    assert_eq!(p.accepts(), 4, "the down primary was dialed");
    assert_eq!(last.carried(), 3);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(p.accepts(), 4, "connections to the primary while idle");

    p.set(HEALTHY);
    assert!(echo_ok(proxy, echo, 30).await);
    assert_eq!(p.accepts(), 4, "retried before its time");

    assert!(leaf::network_changed(72, "net-b"));
    for i in 0..2 {
        assert!(echo_ok(proxy, echo, 40 + i).await);
    }
    assert_eq!(
        (p.accepts(), p.carried()),
        (6, 3),
        "the primary not first on a new network"
    );
    assert_eq!(last.carried(), 4);
    assert!(!leaf::network_changed(99, "x"), "no such runtime");
    drop(leaf);
}

/// A first actor that accepts and never answers the handshake: discovery
/// starts the next one (the last) after `discover-stagger`; once it answered
/// it is current and later connections go straight to it, without touching
/// the hung actor again.
#[tokio::test(flavor = "multi_thread")]
async fn a_hung_actor_staggers_to_the_next_and_is_left_alone() {
    let echo = tcp_echo().await;
    let state = TempDir::new();
    let p = Fake::start(NEVER).await;
    let last = Fake::start(HEALTHY).await;
    let group = "discover-stagger=0.4, stagger=0.3, timeout=30, retry=60-120";
    let (leaf, proxy) = start_leaf(73, conf(free_port(), state.path(), &[&p, &last], group)).await;

    let t0 = Instant::now();
    assert!(echo_ok(proxy, echo, 1).await, "echo past a hung actor");
    let first = t0.elapsed();
    assert!(
        first >= Duration::from_millis(350),
        "the next actor tried before the stagger: {first:?}"
    );
    let t0 = Instant::now();
    assert!(echo_ok(proxy, echo, 2).await);
    let took = t0.elapsed();
    eprintln!("first {first:?}, then {took:?}");
    assert!(
        took < Duration::from_secs(2),
        "waited for the hung actor: {took:?}"
    );
    assert_eq!(p.accepts(), 1, "the hung actor was tried again");
    assert_eq!(last.carried(), 2);
    drop(leaf);
}

/// A working primary goes silent after the handshake (no reset): a
/// plaintext request fails after `response-timeout` and is never replayed
/// (the target sees it once: the silent path forwarded it); after
/// `down-after` such failures it is down and the next request goes to the
/// last actor.
#[tokio::test(flavor = "multi_thread")]
async fn silent_primary_plaintext_is_counted_and_never_replayed() {
    let state = TempDir::new();
    let (http, requests) = http_server("hello").await;
    let p = Fake::start(HEALTHY).await;
    let last = Fake::start(HEALTHY).await;
    let group = "response-timeout=1, down-after=3, retry=30-60, stagger=0.3, timeout=30";
    let (leaf, proxy) = start_leaf(75, conf(free_port(), state.path(), &[&p, &last], group)).await;
    let reqs = || requests.load(SeqCst);

    assert!(http_get(proxy, http).await.is_some());
    assert_eq!(reqs(), 1);
    p.set(SILENT);
    for i in 0..3 {
        let t0 = Instant::now();
        assert!(
            http_get(proxy, http).await.is_none(),
            "request {i} through the silent primary answered"
        );
        let took = t0.elapsed();
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_secs(5),
            "closed after {took:?}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            reqs(),
            2 + i,
            "request {i} reached the target {} times",
            reqs() - 1 - i
        );
    }
    assert_eq!(last.accepts(), 0, "plaintext went to a second actor");
    assert!(
        http_get(proxy, http).await.is_some(),
        "through the last actor once the primary is down"
    );
    assert_eq!(reqs(), 5);
    assert_eq!((p.accepts(), last.carried()), (4, 1));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(p.accepts(), 4, "the down primary was dialed");
    drop(leaf);
}

/// A TLS connection (ClientHello first) that hits a silent primary is moved
/// to the next actor within about `response-timeout` and its handshake
/// completes. A silent retry that wins the race is only on trial: it goes
/// back down at once (not up), with a longer wait.
#[tokio::test(flavor = "multi_thread")]
async fn silent_primary_tls_is_rescued_and_a_silent_retry_goes_back_down() {
    let state = TempDir::new();
    let tls = tls_echo().await;
    let p = Fake::start(HEALTHY).await;
    let last = Fake::start(HEALTHY).await;
    let group = "response-timeout=1, down-after=3, retry=2-60, stagger=0.3, timeout=30";
    let (leaf, proxy) = start_leaf(76, conf(free_port(), state.path(), &[&p, &last], group)).await;

    assert!(tls_ok(proxy, &tls, 1).await);
    assert_eq!(p.carried(), 1);
    p.set(SILENT);
    for i in 0..3 {
        let t0 = Instant::now();
        assert!(tls_ok(proxy, &tls, 10 + i).await, "TLS {i} not rescued");
        let took = t0.elapsed();
        eprintln!("TLS {i} rescued in {took:?}");
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_secs(7),
            "rescued after {took:?}"
        );
        assert_eq!(
            p.fed(),
            2 + i as usize,
            "the silent primary did not get the ClientHello"
        );
    }
    assert_eq!(last.carried(), 3, "not rescued by the last actor");

    // The retry (2 s ±30 %) wins the race, gets the ClientHello, stays
    // silent: back down, the connection rescued again.
    let fed = p.fed();
    let t0 = Instant::now();
    while p.fed() == fed {
        assert!(t0.elapsed() < Duration::from_secs(20), "never retried");
        assert!(tls_ok(proxy, &tls, 100).await, "TLS during the retry");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    // Back down for 4 s ±30 % (>= 2.8 s): not marked up.
    let a = p.accepts();
    let t1 = Instant::now();
    while t1.elapsed() < Duration::from_secs(2) {
        assert!(tls_ok(proxy, &tls, 200).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(p.accepts(), a, "the silent retry was marked up");
    drop(leaf);
}

/// A server that speaks first, and a client that waits longer than
/// `response-timeout` before it writes: never a failure.
#[tokio::test(flavor = "multi_thread")]
async fn server_speaks_first_stays_healthy() {
    let state = TempDir::new();
    let banner = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = banner.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = banner.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"HELLO\n").await;
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let p = Fake::start(HEALTHY).await;
    let last = Fake::start(HEALTHY).await;
    let group = "response-timeout=1, down-after=1, retry=60-120, timeout=30";
    let (leaf, proxy) = start_leaf(77, conf(free_port(), state.path(), &[&p, &last], group)).await;
    for i in 0..3 {
        let mut s = timeout(T, socks_connect(proxy, "127.0.0.1", target.port()))
            .await
            .unwrap();
        let mut b = [0u8; 6];
        timeout(T, s.read_exact(&mut b)).await.unwrap().unwrap();
        assert_eq!(&b, b"HELLO\n");
        tokio::time::sleep(Duration::from_millis(1500)).await;
        s.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        timeout(T, s.read_exact(&mut b)).await.unwrap().unwrap();
        assert_eq!(&b, b"ping", "connection {i}");
    }
    assert_eq!(
        (p.accepts(), p.carried()),
        (3, 3),
        "the primary was dropped"
    );
    last.untouched();
    drop(leaf);
}

/// Connects, echoes one byte, then reads until the connection ends; returns
/// how long it lived.
async fn until_end(proxy: SocketAddr, echo: SocketAddr) -> Duration {
    let t0 = Instant::now();
    let mut s = timeout(T, socks_connect(proxy, "127.0.0.1", echo.port()))
        .await
        .unwrap();
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 64];
    let mut got = 0;
    loop {
        match timeout(Duration::from_secs(10), s.read(&mut b)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(k)) => got += k,
            Err(_) => panic!("never ended"),
        }
    }
    assert!(got >= 1, "no answer before the end");
    t0.elapsed()
}

/// Killed after answering: within `early-death` a failure (down after
/// `down-after`, traffic stays on the last actor), later a success; a long
/// connection that closes cleanly is a success.
#[tokio::test(flavor = "multi_thread")]
async fn early_death_counts_and_long_lived_connections_succeed() {
    let echo = tcp_echo().await;
    let state = TempDir::new();
    let p = Fake::start(HEALTHY).await;
    let last = Fake::start(HEALTHY).await;
    let group =
        "early-death=1, down-after=2, retry=60-120, response-timeout=2, stagger=0.3, timeout=30";
    let (leaf, proxy) = start_leaf(78, conf(free_port(), state.path(), &[&p, &last], group)).await;

    assert!(echo_ok(proxy, echo, 1).await);
    // Long-lived, clean close.
    let mut s = timeout(T, socks_connect(proxy, "127.0.0.1", echo.port()))
        .await
        .unwrap();
    let mut b = [0u8; 1];
    s.write_all(b"a").await.unwrap();
    s.read_exact(&mut b).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    s.write_all(b"b").await.unwrap();
    s.read_exact(&mut b).await.unwrap();
    drop(s);
    // Killed 1.5 s after answering (past early-death): successes.
    p.early(Duration::from_millis(1500));
    for _ in 0..2 {
        // leaf passes the outbound's reset on as a close: only the time shows.
        let lived = until_end(proxy, echo).await;
        assert!(lived >= Duration::from_millis(1400), "lived {lived:?}");
    }
    p.set(HEALTHY);
    let carried = p.carried();
    assert!(echo_ok(proxy, echo, 2).await);
    assert_eq!(
        p.carried(),
        carried + 1,
        "late deaths or a clean close counted as failures"
    );
    last.untouched();

    // Killed 0.2 s after answering: failures, down after two.
    p.early(Duration::from_millis(200));
    for _ in 0..2 {
        let lived = until_end(proxy, echo).await;
        assert!(lived < Duration::from_secs(1), "lived {lived:?}");
    }
    let a = p.accepts();
    for i in 0..3 {
        assert!(echo_ok(proxy, echo, 10 + i).await);
    }
    assert_eq!(p.accepts(), a, "traffic went back to the dying primary");
    assert_eq!(last.carried(), 3);
    drop(leaf);
}

/// A primary that keeps relapsing: each down transition adds to its penalty,
/// so the retry interval grows (1 s, 4 s, 8 s cap here; ±30 %) and does not
/// reset after a short recovery, and few user connections hit it. After
/// `stable` of good service it is preferred again, and further good service
/// relaxes the penalty: the next outage is retried soon again.
#[tokio::test(flavor = "multi_thread")]
async fn flapping_backs_off_more_each_time_and_sustained_recovery_relaxes() {
    let echo = tcp_echo().await;
    let state = TempDir::new();
    let p = Fake::start(HEALTHY).await;
    let last = Fake::start(HEALTHY).await;
    let group = "down-after=1, retry=1-8, stable=3, half-life=3, response-timeout=2, early-death=1, stagger=0.3, timeout=30";
    let (leaf, proxy) = start_leaf(79, conf(free_port(), state.path(), &[&p, &last], group)).await;
    let every = Duration::from_millis(100);
    let limit = Duration::from_secs(30);

    assert!(echo_ok(proxy, echo, 1).await);
    let start_accepts = p.accepts();
    let mut made = 0;
    let mut intervals = vec![];
    for cycle in 0..3 {
        // Fails: the next connection that reaches it takes it down.
        p.set(RESET);
        made += echo_until_fail(proxy, echo, every, limit).await;
        let down = Instant::now();
        // Works again: how long until a retry carries data?
        p.set(HEALTHY);
        let c = p.carried();
        made += echo_until(proxy, echo, every, limit, || p.carried() > c).await;
        intervals.push(down.elapsed());
        eprintln!("cycle {cycle}: retried after {:?}", down.elapsed());
    }
    let hits = p.accepts() - start_accepts;
    eprintln!(
        "flapping: {hits} connections at the primary of {made} made, intervals {intervals:?}"
    );
    assert!(
        intervals[0] < Duration::from_millis(2500),
        "first wait {:?}",
        intervals[0]
    );
    assert!(
        intervals[1] >= Duration::from_millis(2500),
        "the wait reset after a short recovery: {intervals:?}"
    );
    assert!(
        intervals[2] >= Duration::from_millis(5000),
        "the wait did not grow: {intervals:?}"
    );
    assert!(
        hits * 3 < made,
        "{hits} of {made} connections hit the flapping primary"
    );

    // Sustained recovery: probation for `stable` (3 s), then preferred.
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_millis(3500) {
        assert!(echo_ok(proxy, echo, 500).await);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let (c, k) = (p.carried(), last.carried());
    for i in 0..4 {
        assert!(echo_ok(proxy, echo, 600 + i).await);
    }
    assert_eq!(p.carried(), c + 4, "not preferred again after stable");
    assert_eq!(last.carried(), k);
    // Good service decays the penalty (half-life 3 s): the next outage is
    // retried after about 1.7 s, not the 8 s cap it would be without.
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(6) {
        assert!(echo_ok(proxy, echo, 700).await);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    p.set(RESET);
    echo_until_fail(proxy, echo, every, limit).await;
    let down = Instant::now();
    p.set(HEALTHY);
    let c = p.carried();
    echo_until(proxy, echo, every, limit, || p.carried() > c).await;
    eprintln!(
        "after sustained recovery: retried after {:?}",
        down.elapsed()
    );
    assert!(
        down.elapsed() < Duration::from_secs(4),
        "the penalty did not relax: {:?}",
        down.elapsed()
    );
    drop(leaf);
}

/// Five actors on a fresh start: a closed port, a blackhole after the
/// handshake, a reset after the first write, a slow but working one, a
/// healthy one last. The first HTTPS connection completes through the
/// working one within about one stagger plus one response timeout; later
/// ones go straight to it; the broken servers see a bounded number of
/// connections and nothing while idle; the last actor is never touched.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_finds_the_working_actor_among_broken_ones() {
    let state = TempDir::new();
    let tls = tls_echo().await;
    let closed = Fake::start(HEALTHY).await;
    closed.close();
    let hole = Fake::start(SILENT).await;
    let reset = Fake::start(RESET).await;
    let slow = Fake::slow(Duration::from_millis(500)).await;
    let last = Fake::start(HEALTHY).await;
    let group = "discover-stagger=0.4, max-parallel=3, response-timeout=1.5, retry=60-120, stagger=0.3, timeout=30";
    let actors = [&closed, &hole, &reset, &slow, &last];
    let (leaf, proxy) = start_leaf(80, conf(free_port(), state.path(), &actors, group)).await;

    let t0 = Instant::now();
    assert!(tls_ok(proxy, &tls, 1).await, "first HTTPS connection");
    let first = t0.elapsed();
    eprintln!("discovery: first connection in {first:?}");
    assert!(
        first < Duration::from_millis(3000),
        "discovery took {first:?}"
    );
    assert_eq!(slow.carried(), 1);
    assert_eq!((hole.accepts(), reset.accepts()), (1, 1));
    for i in 0..3 {
        let t0 = Instant::now();
        assert!(tls_ok(proxy, &tls, 10 + i).await);
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "connection {i} took {:?}",
            t0.elapsed()
        );
    }
    assert_eq!(
        (slow.accepts(), slow.carried()),
        (4, 4),
        "not straight to the working actor"
    );
    assert_eq!(
        (hole.accepts(), reset.accepts()),
        (1, 1),
        "broken actors dialed again"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        (hole.accepts(), reset.accepts(), slow.accepts()),
        (1, 1, 4),
        "connections while idle"
    );
    last.untouched();
    drop(leaf);
}

/// Per-network memory: on network A actor X works; on B, X is broken and
/// discovery finds Y; back on A, X gets the connection first (no discovery);
/// restarted on B, leaf starts warm: Y first, X untouched.
#[tokio::test(flavor = "multi_thread")]
async fn networks_are_remembered_and_a_restart_starts_warm() {
    let state = TempDir::new();
    let tls = tls_echo().await;
    let x = Fake::start(HEALTHY).await;
    let y = Fake::start(HEALTHY).await;
    let last = Fake::start(HEALTHY).await;
    let group = "response-timeout=1, retry=60-120, discover-stagger=0.4, stagger=0.3, timeout=30";
    let (mut leaf, proxy) =
        start_leaf(81, conf(free_port(), state.path(), &[&x, &y, &last], group)).await;

    assert!(leaf::network_changed(81, "net-A"));
    assert!(tls_ok(proxy, &tls, 1).await);
    assert_eq!((x.carried(), y.accepts()), (1, 0));

    assert!(leaf::network_changed(81, "net-B"));
    x.set(RESET);
    assert!(
        tls_ok(proxy, &tls, 2).await,
        "B's discovery did not rescue onto Y"
    );
    assert_eq!((x.accepts(), y.carried()), (2, 1));
    assert!(tls_ok(proxy, &tls, 3).await);
    assert_eq!((x.accepts(), y.accepts()), (2, 2), "not straight to Y on B");

    assert!(leaf::network_changed(81, "net-A"));
    x.set(HEALTHY);
    assert!(tls_ok(proxy, &tls, 4).await);
    assert_eq!(
        (x.accepts(), y.accepts()),
        (3, 2),
        "A forgotten: X not first"
    );

    // Restart on B: warm (a cold start would try X first, which works).
    assert!(leaf::network_changed(81, "net-B"));
    leaf.stop();
    let file =
        std::fs::read_to_string(state.path().join("standby").join("standby-Auto.state")).unwrap();
    assert!(
        !file.contains("127.0.0.1") && !file.contains("net-B"),
        "addresses or raw ids in the state file:\n{file}"
    );
    // Before leaf hashed the ids: the raw id hex-encoded.
    assert!(
        !file.contains(&hex(b"net-B")) && file.starts_with("leaf-standby 2\n"),
        "network id not hashed:\n{file}"
    );
    let (leaf, proxy) =
        start_leaf(82, conf(free_port(), state.path(), &[&x, &y, &last], group)).await;
    assert!(tls_ok(proxy, &tls, 5).await);
    assert_eq!(
        (x.accepts(), y.accepts()),
        (3, 3),
        "cold start after restart"
    );
    last.untouched();
    drop(leaf);
}

/// `shuffle=true`: the order of the actors before the last is drawn once
/// and persisted; a restart (fresh state, unknown network) walks the same
/// order.
#[tokio::test(flavor = "multi_thread")]
async fn shuffle_is_persisted_and_stable() {
    let echo = tcp_echo().await;
    let state = TempDir::new();
    let mut fakes = vec![];
    for _ in 0..6 {
        fakes.push(Fake::start(HEALTHY).await);
    }
    let refs: Vec<&Fake> = fakes.iter().collect();
    let group = "shuffle=true, discover-stagger=0.4, stagger=0.3, timeout=30";
    let file = state.path().join("standby").join("standby-Auto.state");
    let pref_line = || {
        std::fs::read_to_string(&file)
            .unwrap()
            .lines()
            .find(|l| l.starts_with("pref "))
            .unwrap()
            .to_string()
    };

    let (mut leaf, proxy) = start_leaf(83, conf(free_port(), state.path(), &refs, group)).await;
    assert!(echo_ok(proxy, echo, 1).await);
    let winner = fakes
        .iter()
        .position(|f| f.carried() == 1)
        .expect("no carrier");
    let pref = pref_line();
    eprintln!("{pref}, first: P{winner}");
    let order: Vec<usize> = pref[5..].split(',').map(|s| s.parse().unwrap()).collect();
    assert_eq!(order[0], winner);
    assert_eq!(order[5], 5, "the last actor not last");
    leaf.stop();

    let (leaf, proxy) = start_leaf(84, conf(free_port(), state.path(), &refs, group)).await;
    assert!(echo_ok(proxy, echo, 2).await);
    assert_eq!(
        fakes[winner].carried(),
        2,
        "a different order after restart"
    );
    assert_eq!(pref_line(), pref);
    fakes[5].untouched();
    drop(leaf);
}

/// `max-parallel=2`: five blackhole actors, a TLS connection: at most two
/// of them see an attempt at a time.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_respects_max_parallel() {
    let state = TempDir::new();
    let tls = tls_echo().await;
    let mut fakes = vec![];
    for _ in 0..5 {
        fakes.push(Fake::start(SILENT).await);
    }
    let last = Fake::start(HEALTHY).await;
    let mut refs: Vec<&Fake> = fakes.iter().collect();
    refs.push(&last);
    let group = "max-parallel=2, discover-stagger=0.1, response-timeout=5, stagger=0.3, timeout=30";
    let (leaf, proxy) = start_leaf(85, conf(free_port(), state.path(), &refs, group)).await;

    let client = {
        let tls = tls.clone();
        tokio::spawn(async move { tls_ok(proxy, &tls, 1).await })
    };
    let t0 = Instant::now();
    let mut peak = 0;
    while t0.elapsed() < Duration::from_millis(1500) {
        peak = peak.max(fakes.iter().map(|f| f.live()).sum::<usize>());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let accepts: Vec<usize> = fakes.iter().map(|f| f.accepts()).collect();
    eprintln!("accepts {accepts:?}, peak {peak}");
    assert_eq!(
        accepts.iter().sum::<usize>(),
        2,
        "more than max-parallel actors tried: {accepts:?}"
    );
    assert!(peak <= 2, "{peak} attempts at once");
    assert_eq!(&accepts[2..], &[0, 0, 0]);
    last.untouched();
    client.abort();
    drop(leaf);
}

/// A conf from a newer app version: a key this leaf does not know on the
/// `standby` line, a bad tunable and an out-of-range one. leaf still starts
/// and carries an echo; the config load notes each one. Before: the whole
/// conf was refused ("standby [Auto]: unknown setting"), so `Leaf::start`
/// panicked: no connectivity.
#[tokio::test(flavor = "multi_thread")]
async fn a_conf_with_future_keys_still_carries_traffic() {
    let echo = tcp_echo().await;
    let state = TempDir::new();
    let last = Fake::start(HEALTHY).await;
    let group = "future-group-knob=1, stagger=fast, max-parallel=0";
    let conf = conf(free_port(), state.path(), &[&last], group);
    let parsed = leaf::config::conf::from_string(&conf).expect("conf refused");
    let keys: Vec<&str> = parsed.notes.iter().map(|n| n.key.as_str()).collect();
    for k in [
        "standby [Auto] future-group-knob",
        "standby [Auto] stagger",
        "standby [Auto] max-parallel",
    ] {
        assert!(keys.contains(&k), "no note on {k}: {keys:?}");
    }
    let (leaf, proxy) = start_leaf(86, conf).await;
    assert!(echo_ok(proxy, echo, 1).await, "no echo through the group");
    assert_eq!(last.carried(), 1, "not through the group's actor");
    drop(leaf);
}
