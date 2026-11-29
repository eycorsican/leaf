use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::{io, pin::Pin};

use async_trait::async_trait;
use futures::{
    ready,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, RwLock};
use tracing::debug;

use crate::{option, proxy::*, session::*};

pub type SyncStatManager = Arc<RwLock<StatManager>>;

/// Cumulative (sent, recvd) bytes of finished sessions, keyed by outbound tag.
pub type OutboundTotals = Arc<std::sync::Mutex<HashMap<String, (u64, u64)>>>;

/// Per-host activity: sessions seen, bytes of finished sessions and the
/// outbound most recently chosen for the host.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostStat {
    pub count: u64,
    pub sent: u64,
    pub recvd: u64,
    pub outbound: String,
    pub last_seen: u32,
    /// Destination IPs seen for this host, most recent first (at most `MAX_HOST_IPS`).
    pub ips: Vec<String>,
    /// Destination ports seen for this host, most recent first (at most `MAX_HOST_PORTS`).
    pub ports: Vec<u16>,
    /// Sessions whose outbound connection failed (not included in `count`).
    pub failed: u64,
}

/// Number of destination ports remembered per host.
pub const MAX_HOST_PORTS: usize = 8;

fn remember_port(ports: &mut Vec<u16>, sess: &Session) {
    let port = sess.destination.port();
    if port == 0 {
        return;
    }
    if let Some(pos) = ports.iter().position(|x| *x == port) {
        ports.remove(pos);
    }
    ports.insert(0, port);
    ports.truncate(MAX_HOST_PORTS);
}

/// Number of destination IPs remembered per host.
pub const MAX_HOST_IPS: usize = 8;

fn remember_ip(ips: &mut Vec<String>, sess: &Session) {
    if let SocksAddr::Ip(addr) = &sess.destination {
        let ip = addr.ip().to_string();
        if let Some(pos) = ips.iter().position(|x| *x == ip) {
            ips.remove(pos);
        }
        ips.insert(0, ip);
        ips.truncate(MAX_HOST_IPS);
    }
}

pub type HostStats = Arc<std::sync::Mutex<HashMap<String, HostStat>>>;

/// Upper bound on tracked hosts; when reached, the least recently seen
/// `HOST_STATS_EVICT_BATCH` hosts are evicted together.
pub const MAX_HOST_STATS: usize = 2000;

/// Hosts evicted at once when the table is full, so the O(n) pass to find the
/// least recently seen hosts runs once per batch rather than once per new host.
pub const HOST_STATS_EVICT_BATCH: usize = MAX_HOST_STATS / 10;

/// Drops the `n` least recently seen hosts.
fn evict_oldest_hosts(hosts: &mut HashMap<String, HostStat>, n: usize) {
    if n == 0 || hosts.is_empty() {
        return;
    }
    if n >= hosts.len() {
        hosts.clear();
        return;
    }
    let mut ages: Vec<(u32, &String)> = hosts.iter().map(|(k, h)| (h.last_seen, k)).collect();
    ages.select_nth_unstable_by_key(n - 1, |(ts, _)| *ts);
    let victims: Vec<String> = ages[..n].iter().map(|(_, k)| (*k).clone()).collect();
    for k in victims {
        hosts.remove(&k);
    }
}

/// A session start, kept in a bounded ring so clients can correlate hosts by time.
#[derive(Clone, Debug, PartialEq)]
pub struct HostEvent {
    /// Monotonic sequence number, starting at 1.
    pub seq: u64,
    /// Unix time in milliseconds.
    pub ts_ms: u64,
    pub host: String,
    pub outbound: String,
}

#[derive(Debug, Default)]
pub struct HostEventLog {
    pub events: VecDeque<HostEvent>,
    pub next_seq: u64,
}

pub type HostEvents = Arc<std::sync::Mutex<HostEventLog>>;

/// Number of session-start events retained.
pub const MAX_HOST_EVENTS: usize = 20000;

/// The name a session is reported under: the requested domain, else a sniffed
/// domain (TLS, HTTP, DNS), else the destination IP.
pub fn host_key(sess: &Session) -> String {
    if let SocksAddr::Domain(domain, _) = &sess.destination {
        return domain.clone();
    }
    sess.tls_sniffed_domain
        .as_ref()
        .or(sess.http_sniffed_domain.as_ref())
        .or(sess.dns_sniffed_domain.as_ref())
        .cloned()
        .unwrap_or_else(|| sess.destination.host())
}

pub struct Stream {
    pub inner: AnyStream,
    pub bytes_recvd: Arc<AtomicU64>,
    pub bytes_sent: Arc<AtomicU64>,
    pub recv_completed: Arc<AtomicBool>,
    pub send_completed: Arc<AtomicBool>,
    pub last_peer_active: Arc<AtomicU32>,
    pub id: u64,
    pub tx: mpsc::UnboundedSender<u64>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        // In case of abnormal shutdown.
        self.recv_completed.store(true, Ordering::Relaxed);
        self.send_completed.store(true, Ordering::Relaxed);
        let _ = self.tx.send(self.id);
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        let len = buf.filled().len();
        let remaining = buf.remaining();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let new_len = buf.filled().len();
        if new_len > len {
            self.bytes_recvd
                .fetch_add((new_len - len) as u64, Ordering::Relaxed);
            self.last_peer_active
                .store(get_unix_timestamp(), Ordering::Relaxed);
        } else if remaining > 0 {
            self.recv_completed.store(true, Ordering::Relaxed);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.bytes_sent.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.send_completed.store(true, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

pub struct Datagram {
    pub inner: Option<AnyOutboundDatagram>,
    pub bytes_recvd: Arc<AtomicU64>,
    pub bytes_sent: Arc<AtomicU64>,
    pub recv_completed: Arc<AtomicBool>,
    pub send_completed: Arc<AtomicBool>,
    pub last_peer_active: Arc<AtomicU32>,
    pub id: u64,
    pub tx: mpsc::UnboundedSender<u64>,
}

impl Drop for Datagram {
    fn drop(&mut self) {
        // If the datagram is dropped before being split, treat it as a completed
        // session and notify the cleanup task immediately. Once split, the recv/send
        // halves own the completion state and will drive retirement via move_to_recent.
        if self.inner.is_some() {
            self.recv_completed.store(true, Ordering::Relaxed);
            self.send_completed.store(true, Ordering::Relaxed);
            let _ = self.tx.send(self.id);
        }
    }
}

impl OutboundDatagram for Datagram {
    fn split(
        mut self: Box<Self>,
    ) -> (
        Box<dyn OutboundDatagramRecvHalf>,
        Box<dyn OutboundDatagramSendHalf>,
    ) {
        let (r, s) = self.inner.take().expect("inner should be present").split();
        (
            Box::new(DatagramRecvHalf(
                r,
                self.bytes_recvd.clone(),
                self.recv_completed.clone(),
                self.last_peer_active.clone(),
            )),
            Box::new(DatagramSendHalf(
                s,
                self.bytes_sent.clone(),
                self.send_completed.clone(),
            )),
        )
    }
}

pub struct DatagramRecvHalf(
    Box<dyn OutboundDatagramRecvHalf>,
    Arc<AtomicU64>,
    Arc<AtomicBool>,
    Arc<AtomicU32>,
);

impl Drop for DatagramRecvHalf {
    fn drop(&mut self) {
        self.2.store(true, Ordering::Relaxed);
    }
}

#[async_trait]
impl OutboundDatagramRecvHalf for DatagramRecvHalf {
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocksAddr)> {
        self.0.recv_from(buf).await.map(|(n, a)| {
            self.1.fetch_add(n as u64, Ordering::Relaxed);
            self.3.store(get_unix_timestamp(), Ordering::Relaxed);
            (n, a)
        })
    }
}

pub struct DatagramSendHalf(
    Box<dyn OutboundDatagramSendHalf>,
    Arc<AtomicU64>,
    Arc<AtomicBool>,
);

impl Drop for DatagramSendHalf {
    fn drop(&mut self) {
        self.2.store(true, Ordering::Relaxed);
    }
}

#[async_trait]
impl OutboundDatagramSendHalf for DatagramSendHalf {
    async fn send_to(&mut self, buf: &[u8], target: &SocksAddr) -> io::Result<usize> {
        self.0.send_to(buf, target).await.inspect(|&n| {
            self.1.fetch_add(n as u64, Ordering::Relaxed);
        })
    }

    async fn close(&mut self) -> io::Result<()> {
        self.0.close().await
    }
}

pub struct Counter {
    pub id: u64,
    pub sess: Session,
    pub start_time: u32,
    pub bytes_recvd: Arc<AtomicU64>,
    pub bytes_sent: Arc<AtomicU64>,
    pub recv_completed: Arc<AtomicBool>,
    pub send_completed: Arc<AtomicBool>,
    pub last_peer_active: Arc<AtomicU32>,
    pub logged: Arc<AtomicBool>,
    pub totals: OutboundTotals,
    pub hosts: HostStats,
    /// The host this session is counted under; `None` when host stats are off.
    pub host: Option<String>,
}

impl Counter {
    pub fn bytes_recvd(&self) -> u64 {
        self.bytes_recvd.load(Ordering::Relaxed)
    }

    pub fn bytes_sent(&self) -> u64 {
        self.bytes_sent.load(Ordering::Relaxed)
    }

    pub fn recv_completed(&self) -> bool {
        self.recv_completed.load(Ordering::Relaxed)
    }

    pub fn send_completed(&self) -> bool {
        self.send_completed.load(Ordering::Relaxed)
    }

    pub fn last_peer_active(&self) -> u32 {
        self.last_peer_active.load(Ordering::Relaxed)
    }

    pub fn start_time(&self) -> u32 {
        self.start_time
    }

    pub fn log_session_end(&self) {
        if !self.logged.swap(true, Ordering::Relaxed) {
            let (sent, recvd) = (self.bytes_sent(), self.bytes_recvd());
            if let Ok(mut totals) = self.totals.lock() {
                // Only allocate the key the first time an outbound tag is seen.
                if let Some(e) = totals.get_mut(&self.sess.outbound_tag) {
                    e.0 += sent;
                    e.1 += recvd;
                } else {
                    totals.insert(self.sess.outbound_tag.clone(), (sent, recvd));
                }
            }
            if let Some(host) = &self.host {
                if let Ok(mut hosts) = self.hosts.lock() {
                    if let Some(h) = hosts.get_mut(host) {
                        h.sent += sent;
                        h.recvd += recvd;
                    }
                }
            }
            let _g = self.sess.span.enter();
            debug!(
                "session end out={} dst={} tx={} rx={}",
                self.sess.outbound_tag,
                self.sess.destination,
                self.bytes_sent(),
                self.bytes_recvd(),
            );
        }
    }
}

impl Drop for Counter {
    fn drop(&mut self) {
        self.log_session_end();
    }
}

fn get_unix_timestamp() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|x| x.as_secs() as u32)
        .unwrap_or(0)
}

pub struct StatManager {
    pub counters: HashMap<u64, Counter>,
    pub recent_counters: VecDeque<Counter>,
    pub max_recent_connections: usize,
    pub next_id: u64,
    pub tx: mpsc::UnboundedSender<u64>,
    pub rx: Option<mpsc::UnboundedReceiver<u64>>,
    pub outbound_totals: OutboundTotals,
    pub host_stats: HostStats,
    pub host_events: HostEvents,
    /// Whether per-host stats and events are recorded (`HOST_STATS`).
    pub host_stats_enabled: bool,
}

impl Default for StatManager {
    fn default() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            counters: HashMap::new(),
            recent_counters: VecDeque::new(),
            max_recent_connections: *option::MAX_RECENT_CONNECTIONS,
            next_id: 1,
            tx,
            rx: Some(rx),
            outbound_totals: Arc::new(std::sync::Mutex::new(HashMap::new())),
            host_stats: Arc::new(std::sync::Mutex::new(HashMap::new())),
            host_events: Arc::new(std::sync::Mutex::new(HostEventLog {
                events: VecDeque::new(),
                next_seq: 1,
            })),
            host_stats_enabled: *option::HOST_STATS,
        }
    }
}

impl StatManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn move_to_recent(&mut self) {
        let mut to_move = Vec::new();
        for (id, c) in self.counters.iter() {
            if c.recv_completed() && c.send_completed() {
                to_move.push(*id);
            }
        }
        for id in to_move {
            if let Some(counter) = self.counters.remove(&id) {
                counter.log_session_end();
                if self.max_recent_connections > 0 {
                    self.recent_counters.push_back(counter);
                }
            }
        }
        if self.max_recent_connections > 0 {
            self.prune_recent();
        }
    }

    fn prune_recent(&mut self) {
        // Only prune when exceeding 2x the limit to reduce sorting frequency
        if self.recent_counters.len() > self.max_recent_connections * 2 {
            let mut recent_vec: Vec<Counter> = self.recent_counters.drain(..).collect();
            recent_vec.sort_by_key(|c| c.start_time());
            let to_remove = recent_vec.len() - self.max_recent_connections;
            self.recent_counters = recent_vec.into_iter().skip(to_remove).collect();
        }
    }

    pub fn cleanup_task(sm: SyncStatManager) -> crate::Runner {
        Box::pin(async move {
            let mut rx = {
                let mut sm_w = sm.write().await;
                sm_w.rx.take().expect("rx should be present")
            };
            loop {
                let mut ids = Vec::new();
                // Batch up to 100 IDs or wait for a bit
                match tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv()).await {
                    Ok(Some(id)) => {
                        ids.push(id);
                        // Try to collect more IDs without waiting
                        while let Ok(id) = rx.try_recv() {
                            ids.push(id);
                            if ids.len() >= 500 {
                                break;
                            }
                        }
                    }
                    Ok(None) => break, // Channel closed
                    Err(_) => {
                        // Timeout reached, check if we need to do periodic cleanup anyway
                        let mut sm_w = sm.write().await;
                        sm_w.move_to_recent();
                        continue;
                    }
                }

                if !ids.is_empty() {
                    let mut sm_w = sm.write().await;
                    for id in ids {
                        if let Some(counter) = sm_w.counters.remove(&id) {
                            counter.log_session_end();
                            if sm_w.max_recent_connections > 0 {
                                sm_w.recent_counters.push_back(counter);
                            }
                        }
                    }
                    if sm_w.max_recent_connections > 0 {
                        sm_w.prune_recent();
                    }
                }
            }
        })
    }

    pub fn stat_stream(&mut self, stream: AnyStream, sess: Session) -> AnyStream {
        let bytes_recvd = Arc::new(AtomicU64::new(0));
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let recv_completed = Arc::new(AtomicBool::new(false));
        let send_completed = Arc::new(AtomicBool::new(false));
        let logged = Arc::new(AtomicBool::new(false));
        let ts = get_unix_timestamp();
        let last_peer_active = Arc::new(AtomicU32::new(ts));
        let id = self.next_id;
        self.next_id += 1;
        let host = self.record_host(&sess);
        self.counters.insert(
            id,
            Counter {
                id,
                sess,
                start_time: ts,
                bytes_recvd: bytes_recvd.clone(),
                bytes_sent: bytes_sent.clone(),
                recv_completed: recv_completed.clone(),
                send_completed: send_completed.clone(),
                last_peer_active: last_peer_active.clone(),
                logged,
                totals: self.outbound_totals.clone(),
                hosts: self.host_stats.clone(),
                host,
            },
        );
        Box::new(Stream {
            inner: stream,
            bytes_recvd,
            bytes_sent,
            recv_completed,
            send_completed,
            last_peer_active,
            id,
            tx: self.tx.clone(),
        })
    }

    pub fn stat_inbound_stream(&mut self, stream: AnyStream, sess: Session) -> AnyStream {
        let bytes_recvd = Arc::new(AtomicU64::new(0));
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let recv_completed = Arc::new(AtomicBool::new(false));
        let send_completed = Arc::new(AtomicBool::new(false));
        let logged = Arc::new(AtomicBool::new(false));
        let ts = get_unix_timestamp();
        let last_peer_active = Arc::new(AtomicU32::new(ts));
        let id = self.next_id;
        self.next_id += 1;
        let host = self.record_host(&sess);
        self.counters.insert(
            id,
            Counter {
                id,
                sess,
                start_time: ts,
                bytes_recvd: bytes_recvd.clone(),
                bytes_sent: bytes_sent.clone(),
                recv_completed: recv_completed.clone(),
                send_completed: send_completed.clone(),
                last_peer_active: last_peer_active.clone(),
                logged,
                totals: self.outbound_totals.clone(),
                hosts: self.host_stats.clone(),
                host,
            },
        );
        Box::new(Stream {
            inner: stream,
            bytes_recvd: bytes_sent,
            bytes_sent: bytes_recvd,
            recv_completed: send_completed,
            send_completed: recv_completed,
            last_peer_active,
            id,
            tx: self.tx.clone(),
        })
    }

    pub fn stat_outbound_datagram(
        &mut self,
        dgram: AnyOutboundDatagram,
        sess: Session,
    ) -> AnyOutboundDatagram {
        let bytes_recvd = Arc::new(AtomicU64::new(0));
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let recv_completed = Arc::new(AtomicBool::new(false));
        let send_completed = Arc::new(AtomicBool::new(false));
        let logged = Arc::new(AtomicBool::new(false));
        let ts = get_unix_timestamp();
        let last_peer_active = Arc::new(AtomicU32::new(ts));
        let id = self.next_id;
        self.next_id += 1;
        let host = self.record_host(&sess);
        self.counters.insert(
            id,
            Counter {
                id,
                sess,
                start_time: ts,
                bytes_recvd: bytes_recvd.clone(),
                bytes_sent: bytes_sent.clone(),
                recv_completed: recv_completed.clone(),
                send_completed: send_completed.clone(),
                last_peer_active: last_peer_active.clone(),
                logged,
                totals: self.outbound_totals.clone(),
                hosts: self.host_stats.clone(),
                host,
            },
        );
        Box::new(Datagram {
            inner: Some(dgram),
            bytes_recvd,
            bytes_sent,
            recv_completed,
            send_completed,
            last_peer_active,
            id,
            tx: self.tx.clone(),
        })
    }

    pub fn get_last_peer_active(&self, outbound_tag: &str) -> Option<u32> {
        self.counters
            .values()
            .filter(|counter| counter.sess.outbound_tag == outbound_tag)
            .map(|counter| counter.last_peer_active())
            .max()
    }

    /// Per-outbound traffic since start: (tag, bytes_sent, bytes_recvd),
    /// including finished sessions and the current bytes of live ones.
    pub fn outbound_traffic(&self) -> Vec<(String, u64, u64)> {
        let mut map: HashMap<String, (u64, u64)> = self
            .outbound_totals
            .lock()
            .map(|t| t.clone())
            .unwrap_or_default();
        for c in self.counters.values() {
            if c.logged.load(Ordering::Relaxed) {
                continue;
            }
            let e = map.entry(c.sess.outbound_tag.clone()).or_insert((0, 0));
            e.0 += c.bytes_sent();
            e.1 += c.bytes_recvd();
        }
        let mut v: Vec<_> = map.into_iter().map(|(k, (s, r))| (k, s, r)).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// Counts a session whose outbound connection failed, so hosts that never
    /// connected (e.g. blocked direct destinations) still show up.
    pub fn record_failed_session(&self, sess: &Session) {
        self.record_host_inner(sess, true);
    }

    /// Counts a new session for its host and remembers the chosen outbound.
    fn record_host(&self, sess: &Session) -> Option<String> {
        self.record_host_inner(sess, false)
    }

    fn record_host_inner(&self, sess: &Session, failed: bool) -> Option<String> {
        if !self.host_stats_enabled {
            return None;
        }
        let host = host_key(sess);
        if let Ok(mut log) = self.host_events.lock() {
            let seq = log.next_seq;
            log.next_seq += 1;
            if log.events.len() >= MAX_HOST_EVENTS {
                log.events.pop_front();
            }
            let ts_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            log.events.push_back(HostEvent {
                seq,
                ts_ms,
                host: host.clone(),
                outbound: sess.outbound_tag.clone(),
            });
        }
        if let Ok(mut hosts) = self.host_stats.lock() {
            let now = get_unix_timestamp();
            if let Some(h) = hosts.get_mut(&host) {
                if failed {
                    h.failed += 1;
                } else {
                    h.count += 1;
                }
                h.last_seen = now;
                if h.outbound != sess.outbound_tag {
                    h.outbound = sess.outbound_tag.clone();
                }
                remember_ip(&mut h.ips, sess);
                remember_port(&mut h.ports, sess);
            } else {
                if hosts.len() >= MAX_HOST_STATS {
                    evict_oldest_hosts(&mut hosts, HOST_STATS_EVICT_BATCH);
                }
                let mut ips = Vec::new();
                remember_ip(&mut ips, sess);
                let mut ports = Vec::new();
                remember_port(&mut ports, sess);
                hosts.insert(
                    host.clone(),
                    HostStat {
                        count: if failed { 0 } else { 1 },
                        failed: if failed { 1 } else { 0 },
                        sent: 0,
                        recvd: 0,
                        outbound: sess.outbound_tag.clone(),
                        last_seen: now,
                        ips,
                        ports,
                    },
                );
            }
        }
        Some(host)
    }

    /// Per-host activity since start (or the last reset), including the
    /// current bytes of live sessions.
    pub fn host_stats(&self) -> Vec<(String, HostStat)> {
        let mut map: HashMap<String, HostStat> = self
            .host_stats
            .lock()
            .map(|h| h.clone())
            .unwrap_or_default();
        for c in self.counters.values() {
            if c.logged.load(Ordering::Relaxed) {
                continue;
            }
            let Some(host) = &c.host else { continue };
            if let Some(h) = map.get_mut(host) {
                h.sent += c.bytes_sent();
                h.recvd += c.bytes_recvd();
            }
        }
        map.into_iter().collect()
    }

    /// Session-start events with a sequence number greater than `since`, and the
    /// latest sequence number issued (0 if none yet).
    pub fn host_events_since(&self, since: u64) -> (Vec<HostEvent>, u64) {
        let Ok(log) = self.host_events.lock() else {
            return (Vec::new(), 0);
        };
        // Events are ordered by seq; skip the ones already seen.
        let start = log.events.partition_point(|e| e.seq <= since);
        (
            log.events.iter().skip(start).cloned().collect(),
            log.next_seq - 1,
        )
    }

    /// Forgets all per-host activity.
    pub fn reset_host_stats(&self) {
        if let Ok(mut hosts) = self.host_stats.lock() {
            hosts.clear();
        }
    }

    pub fn since_last_peer_active(&self, outbound_tag: &str) -> Option<u32> {
        self.get_last_peer_active(outbound_tag)
            .map(|ts| get_unix_timestamp().saturating_sub(ts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{OutboundDatagram, OutboundDatagramRecvHalf, OutboundDatagramSendHalf};
    use crate::session::SocksAddr;
    use async_trait::async_trait;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::io::ReadBuf;

    struct MockStream {
        data: Vec<u8>,
        read_pos: usize,
    }

    impl AsyncRead for MockStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context,
            buf: &mut ReadBuf,
        ) -> Poll<io::Result<()>> {
            let rem = self.data.len() - self.read_pos;
            if rem == 0 {
                return Poll::Ready(Ok(()));
            }
            let to_read = std::cmp::min(rem, buf.remaining());
            buf.put_slice(&self.data[self.read_pos..self.read_pos + to_read]);
            self.read_pos += to_read;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for MockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct MockOutboundDatagramRecvHalf;

    #[async_trait]
    impl OutboundDatagramRecvHalf for MockOutboundDatagramRecvHalf {
        async fn recv_from(&mut self, _buf: &mut [u8]) -> io::Result<(usize, SocksAddr)> {
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"))
        }
    }

    struct MockOutboundDatagramSendHalf;

    #[async_trait]
    impl OutboundDatagramSendHalf for MockOutboundDatagramSendHalf {
        async fn send_to(&mut self, _buf: &[u8], _dst_addr: &SocksAddr) -> io::Result<usize> {
            Ok(0)
        }

        async fn close(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct MockOutboundDatagram;

    impl OutboundDatagram for MockOutboundDatagram {
        fn split(
            self: Box<Self>,
        ) -> (
            Box<dyn OutboundDatagramRecvHalf>,
            Box<dyn OutboundDatagramSendHalf>,
        ) {
            (
                Box::new(MockOutboundDatagramRecvHalf),
                Box::new(MockOutboundDatagramSendHalf),
            )
        }
    }

    #[tokio::test]
    async fn test_stat_stream_non_empty_buf() {
        let mock = MockStream {
            data: vec![1, 2, 3, 4, 5],
            read_pos: 0,
        };
        let stream = Box::new(mock);

        let bytes_recvd = Arc::new(AtomicU64::new(0));
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let recv_completed = Arc::new(AtomicBool::new(false));
        let send_completed = Arc::new(AtomicBool::new(false));
        let last_peer_active = Arc::new(AtomicU32::new(0));

        let (tx, _rx) = mpsc::unbounded_channel();
        let mut stat_stream = Stream {
            inner: stream,
            bytes_recvd: bytes_recvd.clone(),
            bytes_sent: bytes_sent.clone(),
            recv_completed: recv_completed.clone(),
            send_completed: send_completed.clone(),
            last_peer_active: last_peer_active.clone(),
            id: 0,
            tx,
        };

        let mut data = vec![0u8; 20];
        // Simulate existing data in buffer
        let mut buf = ReadBuf::new(&mut data);
        buf.put_slice(&[0xAA; 5]);

        use futures::future::poll_fn;
        poll_fn(|cx| Pin::new(&mut stat_stream).poll_read(cx, &mut buf))
            .await
            .unwrap();

        assert_eq!(buf.filled().len(), 10);

        let received = bytes_recvd.load(Ordering::Relaxed);
        assert_eq!(received, 5, "Expected 5 bytes received, got {}", received);
    }

    #[test]
    fn stat_outbound_datagram_does_not_end_on_split() {
        let mut sm = StatManager::new();
        let sess = Session {
            outbound_tag: "ss-cabi".to_string(),
            destination: SocksAddr::from(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8001)),
            ..Default::default()
        };

        let dgram = sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), sess);
        assert_eq!(sm.counters.len(), 1);

        let (recv_half, send_half) = dgram.split();
        assert_eq!(sm.counters.len(), 1);
        assert!(
            sm.rx.as_mut().expect("rx should exist").try_recv().is_err(),
            "splitting datagram should not end the session immediately"
        );

        drop(recv_half);
        drop(send_half);
        sm.move_to_recent();

        assert!(sm.counters.is_empty());
        assert!(
            sm.rx.as_mut().expect("rx should exist").try_recv().is_err(),
            "split datagram retirement should be driven by half completion, not drop notifications"
        );
    }

    #[test]
    fn stat_outbound_datagram_unsplit_drop_ends_session() {
        let mut sm = StatManager::new();
        let sess = Session {
            outbound_tag: "ss-cabi".to_string(),
            destination: SocksAddr::from(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8001)),
            ..Default::default()
        };

        let dgram = sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), sess);
        drop(dgram);

        let id = sm
            .rx
            .as_mut()
            .expect("rx should exist")
            .try_recv()
            .expect("unsplit datagram drop should enqueue cleanup");
        assert_eq!(id, 1);
    }

    #[test]
    fn outbound_traffic_counts_closed_and_live_sessions() {
        let mut sm = StatManager::new();
        let mk = |tag: &str| Session {
            outbound_tag: tag.to_string(),
            ..Default::default()
        };
        let d1 = sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), mk("Direct"));
        let d2 = sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), mk("Proxy"));
        for (i, c) in sm.counters.values().enumerate() {
            c.bytes_sent.store(10 * (i as u64 + 1), Ordering::Relaxed);
            c.bytes_recvd.store(100 * (i as u64 + 1), Ordering::Relaxed);
        }
        let before = sm.outbound_traffic();
        // Close one session; its bytes must move into the totals exactly once.
        let id = *sm.counters.keys().next().unwrap();
        let closed = sm.counters.remove(&id).unwrap();
        closed.log_session_end();
        closed.log_session_end();
        drop(closed);
        assert_eq!(sm.outbound_traffic(), before);
        drop((d1, d2));
    }

    fn host_stats_manager() -> StatManager {
        let mut sm = StatManager::new();
        sm.host_stats_enabled = true;
        sm
    }

    fn host_session(host: &str) -> Session {
        Session {
            outbound_tag: "Direct".to_string(),
            destination: SocksAddr::try_from((host.to_string(), 443)).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn host_stats_off_records_nothing() {
        let mut sm = StatManager::new();
        sm.host_stats_enabled = false;
        let d = sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), host_session("a.com"));
        sm.record_failed_session(&host_session("b.com"));
        assert!(sm.host_stats().is_empty());
        assert_eq!(sm.host_events_since(0), (Vec::new(), 0));
        assert!(sm.counters.values().all(|c| c.host.is_none()));
        drop(d);
    }

    #[test]
    fn host_stats_evict_least_recently_seen_in_a_batch() {
        let sm = host_stats_manager();
        for i in 0..MAX_HOST_STATS {
            sm.record_failed_session(&host_session(&format!("h{}.com", i)));
        }
        // Make h0..h(BATCH-1) the oldest and everything else newer.
        {
            let mut hosts = sm.host_stats.lock().unwrap();
            for (k, h) in hosts.iter_mut() {
                let i: usize = k[1..k.len() - 4].parse().unwrap();
                h.last_seen = if i < HOST_STATS_EVICT_BATCH {
                    1
                } else {
                    1000 + i as u32
                };
            }
        }
        sm.record_failed_session(&host_session("new.com"));
        let hosts = sm.host_stats.lock().unwrap();
        assert_eq!(hosts.len(), MAX_HOST_STATS - HOST_STATS_EVICT_BATCH + 1);
        assert!(hosts.contains_key("new.com"));
        assert!((0..HOST_STATS_EVICT_BATCH).all(|i| !hosts.contains_key(&format!("h{}.com", i))));
        assert!(hosts.contains_key(&format!("h{}.com", HOST_STATS_EVICT_BATCH)));
    }

    #[test]
    fn host_stats_count_sessions_and_bytes_per_host() {
        let mut sm = host_stats_manager();
        let mk = |host: &str, out: &str| Session {
            outbound_tag: out.to_string(),
            destination: SocksAddr::try_from((host.to_string(), 443)).unwrap(),
            ..Default::default()
        };
        let a1 = sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), mk("a.com", "Direct"));
        let a2 = sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), mk("a.com", "Proxy"));
        let b = sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), mk("1.2.3.4", "Proxy"));
        for c in sm.counters.values() {
            c.bytes_sent.store(1, Ordering::Relaxed);
            c.bytes_recvd.store(10, Ordering::Relaxed);
        }
        let stats: HashMap<_, _> = sm.host_stats().into_iter().collect();
        let a = &stats["a.com"];
        assert_eq!(
            (a.count, a.sent, a.recvd, a.outbound.as_str()),
            (2, 2, 20, "Proxy")
        );
        assert_eq!(stats["1.2.3.4"].count, 1);

        // Finished sessions keep their bytes, exactly once.
        let ids: Vec<_> = sm.counters.keys().copied().collect();
        for id in ids {
            let c = sm.counters.remove(&id).unwrap();
            c.log_session_end();
            c.log_session_end();
        }
        let after: HashMap<_, _> = sm.host_stats().into_iter().collect();
        assert_eq!(after, stats);

        sm.reset_host_stats();
        assert!(sm.host_stats().is_empty());
        drop((a1, a2, b));
    }

    #[test]
    fn host_events_are_sequenced_and_bounded() {
        let mut sm = host_stats_manager();
        let mut keep = Vec::new();
        for i in 0..(MAX_HOST_EVENTS + 5) {
            let sess = Session {
                outbound_tag: "Direct".to_string(),
                destination: SocksAddr::try_from((format!("h{}.com", i % 7), 443)).unwrap(),
                ..Default::default()
            };
            keep.push(sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), sess));
        }
        let (all, latest) = sm.host_events_since(0);
        assert_eq!(latest, (MAX_HOST_EVENTS + 5) as u64);
        assert_eq!(all.len(), MAX_HOST_EVENTS);
        assert_eq!(all.first().unwrap().seq, 6);
        let (tail, _) = sm.host_events_since(latest - 3);
        assert_eq!(
            tail.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![latest - 2, latest - 1, latest]
        );
        assert!(sm.host_events_since(latest).0.is_empty());
        drop(keep);
    }

    #[test]
    fn host_stats_remember_destination_ips_under_sniffed_domain() {
        let mut sm = host_stats_manager();
        let mut keep = Vec::new();
        for ip in ["18.136.169.56", "18.136.169.57", "18.136.169.56"] {
            let sess = Session {
                outbound_tag: "Direct".to_string(),
                destination: SocksAddr::from(SocketAddr::new(ip.parse().unwrap(), 443)),
                dns_sniffed_domain: Some("app.slack.com".to_string()),
                ..Default::default()
            };
            keep.push(sm.stat_outbound_datagram(Box::new(MockOutboundDatagram), sess));
        }
        let stats: HashMap<_, _> = sm.host_stats().into_iter().collect();
        let h = &stats["app.slack.com"];
        assert_eq!(h.count, 3);
        assert_eq!(h.ips, vec!["18.136.169.56", "18.136.169.57"]);
        assert_eq!(h.ports, vec![443]);
        assert_eq!(h.failed, 0);
        drop(keep);
    }

    #[test]
    fn host_stats_count_failed_sessions() {
        let sm = host_stats_manager();
        let sess = Session {
            outbound_tag: "Direct".to_string(),
            destination: SocksAddr::try_from(("blocked.example".to_string(), 443)).unwrap(),
            ..Default::default()
        };
        sm.record_failed_session(&sess);
        sm.record_failed_session(&sess);
        let stats: HashMap<_, _> = sm.host_stats().into_iter().collect();
        let h = &stats["blocked.example"];
        assert_eq!((h.count, h.failed), (0, 2));
        assert_eq!(h.outbound, "Direct");
        assert_eq!(h.ports, vec![443]);
        let keep: Vec<()> = Vec::new();
        drop(keep);
    }
}
