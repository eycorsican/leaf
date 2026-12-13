//! Keeping a plugin's connections between sessions.
//!
//! A protocol that ends a stream with a message of its own leaves the
//! connection fit for another, and its engine says so with
//! [`STREAM_ENGINE_STATE_REUSABLE`]. The host then keeps the connection, with
//! the engine instance that holds its state, and starts the next session to the
//! same outbound on it: no TCP handshake, and none of the protocol's own.
//!
//! One connection carries one stream at a time. This is not multiplexing.
//!
//! A connection made on a network the device has left is dead, and nothing
//! arrives to say so. [`network_changed`] closes the ones kept, and those in use
//! at the time are not kept afterwards.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::AbortHandle;
use tracing::debug;

use super::*;

/// How long a stream the application abandoned may take to end before its
/// connection is given up instead.
const FINISH_TIMEOUT: Duration = Duration::from_secs(5);

/// The socket read buffer of a connection nobody is using. A keepalive fits.
const IDLE_READ_CHUNK: usize = 2 * 1024;

type Slot = Arc<Mutex<Option<Box<EngineStream>>>>;

struct Kept {
    id: u64,
    slot: Slot,
    /// The task that drives the connection while it is kept.
    watcher: AbortHandle,
}

impl Kept {
    /// Takes the connection away from its watcher, if that has not given it up.
    fn release(self) -> Option<Box<EngineStream>> {
        self.watcher.abort();
        lock(&self.slot).take()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

/// Which network a connection was made on: how many changes came before.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) struct NetworkEpoch(u64);

#[derive(Default)]
struct Inner {
    next_id: u64,
    epoch: NetworkEpoch,
    /// Oldest first, and all of the current epoch.
    kept: Vec<Kept>,
}

/// One outbound's connections between sessions.
pub(super) struct IdleConnections {
    max: usize,
    timeout: Duration,
    inner: Mutex<Inner>,
}

/// Every outbound's, for [`network_changed`]. Of the whole process, because the
/// device's network is.
static POOLS: Mutex<Vec<Weak<IdleConnections>>> = Mutex::new(Vec::new());

/// Closes every kept connection, and has none kept that was made before now.
pub(crate) fn network_changed() {
    let pools: Vec<_> = lock(&POOLS).iter().filter_map(Weak::upgrade).collect();
    for pool in pools {
        pool.start_epoch();
    }
}

impl IdleConnections {
    pub fn new(max: usize, timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            max,
            timeout,
            inner: Mutex::default(),
        })
    }

    /// Has [`network_changed`] reach this pool.
    pub fn registered(self: Arc<Self>) -> Arc<Self> {
        let mut pools = lock(&POOLS);
        pools.retain(|pool| pool.strong_count() > 0);
        pools.push(Arc::downgrade(&self));
        drop(pools);
        self
    }

    pub fn epoch(&self) -> NetworkEpoch {
        lock(&self.inner).epoch
    }

    fn start_epoch(&self) {
        let kept = {
            let mut inner = lock(&self.inner);
            inner.epoch.0 += 1;
            std::mem::take(&mut inner.kept)
        };
        if !kept.is_empty() {
            debug!(
                "the network changed, closing {} kept plugin connections",
                kept.len()
            );
        }
        // Outside the lock: dropping a connection calls into the plugin.
        for entry in kept {
            drop(entry.release());
        }
    }

    pub fn enabled(&self) -> bool {
        self.max > 0 && !self.timeout.is_zero()
    }

    /// The connection used most recently, which is the one most likely to be
    /// alive still.
    pub fn take(&self) -> Option<(Box<EngineStream>, NetworkEpoch)> {
        loop {
            let (kept, epoch) = {
                let mut inner = lock(&self.inner);
                (inner.kept.pop()?, inner.epoch)
            };
            let Some(mut conn) = kept.release() else {
                continue;
            };
            // Its end may have arrived without the watcher having run since.
            let waker = futures::task::noop_waker();
            if conn
                .poll_idle(&mut Context::from_waker(&waker))
                .is_pending()
            {
                return Some((conn, epoch));
            }
        }
    }

    /// Keeps a connection whose session is over, once the stream on it is too.
    /// Drops it if that cannot be.
    fn give_back(self: Arc<Self>, mut conn: Box<EngineStream>, epoch: NetworkEpoch) {
        if epoch != self.epoch() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // Almost always over already, and then the connection is there for a
        // session that starts right after this one.
        let waker = futures::task::noop_waker();
        match conn.poll_finish_stream(&mut Context::from_waker(&waker)) {
            Poll::Ready(Ok(())) => self.keep(&runtime, conn, epoch),
            Poll::Ready(Err(_)) => {}
            Poll::Pending => {
                let pool = Arc::downgrade(&self);
                let handle = runtime.clone();
                runtime.spawn(async move {
                    let finished = tokio::time::timeout(
                        FINISH_TIMEOUT,
                        std::future::poll_fn(|cx| conn.poll_finish_stream(cx)),
                    )
                    .await;
                    if let (Ok(Ok(())), Some(pool)) = (finished, pool.upgrade()) {
                        pool.keep(&handle, conn, epoch);
                    }
                });
            }
        }
    }

    fn keep(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        mut conn: Box<EngineStream>,
        epoch: NetworkEpoch,
    ) {
        conn.shrink_for_idling();
        let slot: Slot = Arc::new(Mutex::new(Some(conn)));
        let evicted = {
            // Held across the spawn, so that a watcher that ends at once finds
            // the entry it has to remove.
            let mut inner = lock(&self.inner);
            if inner.epoch != epoch {
                drop(inner);
                // The network changed while the stream was ending.
                drop(lock(&slot).take());
                return;
            }
            let evicted = (inner.kept.len() >= self.max).then(|| inner.kept.remove(0));
            let id = inner.next_id;
            inner.next_id += 1;
            let watcher = runtime
                .spawn(watch(
                    Arc::downgrade(self),
                    id,
                    Arc::clone(&slot),
                    self.timeout,
                ))
                .abort_handle();
            inner.kept.push(Kept { id, slot, watcher });
            debug!("keeping a plugin connection, {} kept", inner.kept.len());
            evicted
        };
        // Outside the lock: dropping a connection calls into the plugin.
        drop(evicted.and_then(Kept::release));
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        lock(&self.inner).kept.len()
    }
}

impl Drop for IdleConnections {
    fn drop(&mut self) {
        let kept = std::mem::take(&mut lock(&self.inner).kept);
        for entry in kept {
            drop(entry.release());
        }
    }
}

/// Drives a kept connection until it dies or has been kept long enough. Aborted
/// when the connection is taken.
async fn watch(pool: Weak<IdleConnections>, id: u64, slot: Slot, timeout: Duration) {
    let _ = tokio::time::timeout(
        timeout,
        std::future::poll_fn(|cx| match lock(&slot).as_mut() {
            Some(conn) => conn.poll_idle(cx),
            None => Poll::Ready(()),
        }),
    )
    .await;
    if let Some(pool) = pool.upgrade() {
        lock(&pool.inner).kept.retain(|kept| kept.id != id);
    }
    let conn = lock(&slot).take();
    drop(conn);
}

impl EngineStream {
    /// Ends the stream for an application that is no longer there, discarding
    /// what it did not read. Ready once the connection can be kept, or cannot.
    fn poll_finish_stream(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.register_both_wakers(cx);
        if !self.app_close_sent {
            self.close_engine(STREAM_ENGINE_CLOSE_APP)?;
            self.app_close_sent = true;
        }
        loop {
            if self.net_close_sent {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            if let Poll::Ready(Err(err)) = self.poll_flush_net(cx) {
                return Poll::Ready(Err(err));
            }
            self.read_decoded.clear();
            if self.drain_app_output()? > 0 || self.feed_engine_from_read_buffer()? > 0 {
                continue;
            }
            let flags = self.call_poll_state()?;
            if self.stream_is_over(flags) {
                if (flags & STREAM_ENGINE_STATE_HAS_APP_OUTPUT) != 0 && self.drain_app_output()? > 0
                {
                    continue;
                }
                return Poll::Ready(Ok(()));
            }
            if (flags & STREAM_ENGINE_STATE_BLOCKED) != 0 {
                return Poll::Pending;
            }
            if self.read_encoded.len() >= MAX_BUFFERED_NET_INPUT {
                return Poll::Ready(Err(self.stalled_engine_error(flags)));
            }
            if std::task::ready!(self.poll_read_net(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }

    /// Keeps a connection between streams alive: whatever the engine has to say
    /// goes out, and whatever the peer says goes in. Ready once the connection
    /// is no use any more.
    fn poll_idle(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.register_both_wakers(cx);
        loop {
            if let Poll::Ready(Err(_)) = self.poll_flush_net(cx) {
                return Poll::Ready(());
            }
            match self.feed_engine_from_read_buffer() {
                Ok(0) => {}
                Ok(_) => continue,
                Err(_) => return Poll::Ready(()),
            }
            let Ok(flags) = self.call_poll_state() else {
                return Poll::Ready(());
            };
            if !self.stream_is_over(flags)
                || (flags & STREAM_ENGINE_STATE_HAS_APP_OUTPUT) != 0
                || self.read_encoded.len() >= MAX_BUFFERED_NET_INPUT
            {
                return Poll::Ready(());
            }
            if (flags & STREAM_ENGINE_STATE_BLOCKED) != 0 {
                return Poll::Pending;
            }
            match self.poll_read_net(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(n)) if n > 0 => {}
                Poll::Ready(_) => return Poll::Ready(()),
            }
        }
    }

    fn register_both_wakers(&self, cx: &mut Context<'_>) {
        self.host_ctx.read_waker.register(cx.waker());
        self.host_ctx.write_waker.register(cx.waker());
    }

    fn shrink_for_idling(&mut self) {
        self.net_scratch = vec![0u8; IDLE_READ_CHUNK];
        self.read_decoded = BytesMut::new();
    }

    /// Starts a stream for `sess` on a connection that was kept.
    pub(super) fn reopen(&mut self, sess: &Session, engine_args: &str) -> io::Result<()> {
        let reopen = self
            .engine
            .reopen
            .ok_or_else(|| io::Error::other("stream engine has no reopen"))?;
        let engine_args = std::ffi::CString::new(engine_args)?;
        let (_destination_data, destination) = socks_addr_to_plugin_address(&sess.destination);
        // What the engine logs from here on belongs to the new session.
        self.host_ctx.set_span(sess.span());
        let host_callbacks = host_callbacks_for(&self._instance);
        let args = engine_create_args(&engine_args, &destination, &host_callbacks);
        let rc = unsafe { reopen(self.instance, &args) };
        self.calls += 1;
        self.output_hints = [None; 2];
        if rc != ENGINE_STATUS_OK {
            return Err(self.stream_error("reopen", rc));
        }
        self.app_close_sent = false;
        self.app_close_waiting = false;
        self.app_close_deadline = None;
        self.read_decoded.clear();
        self.net_scratch = Vec::new();
        // Says whether the engine failed at once, and replaces the flags the
        // last stream left behind.
        let flags = self.call_poll_state()?;
        if self.stream_is_over(flags) {
            return Err(io::Error::other(
                "stream engine still reports its last stream as over after reopen",
            ));
        }
        Ok(())
    }
}

/// A session's use of a connection that is kept once the session is done.
pub(super) struct KeptStream {
    /// `None` only while being dropped.
    conn: Option<Box<EngineStream>>,
    pool: Weak<IdleConnections>,
    epoch: NetworkEpoch,
    failed: bool,
}

impl KeptStream {
    /// `epoch` is the one the connection was made in.
    pub fn new(
        mut conn: Box<EngineStream>,
        pool: &Arc<IdleConnections>,
        epoch: NetworkEpoch,
    ) -> Self {
        conn.keep_socket_open = true;
        Self {
            conn: Some(conn),
            pool: Arc::downgrade(pool),
            epoch,
            failed: false,
        }
    }

    fn poll_conn<T>(
        &mut self,
        poll: impl FnOnce(Pin<&mut EngineStream>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let conn = self
            .conn
            .as_mut()
            .expect("the connection is there until drop");
        let result = poll(Pin::new(&mut **conn));
        self.failed |= matches!(result, Poll::Ready(Err(_)));
        result
    }
}

impl AsyncRead for KeptStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_conn(|conn| conn.poll_read(cx, buf))
    }
}

impl AsyncWrite for KeptStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_conn(|conn| conn.poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_conn(|conn| conn.poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_conn(|conn| conn.poll_shutdown(cx))
    }
}

impl Drop for KeptStream {
    fn drop(&mut self) {
        let (Some(conn), Some(pool)) = (self.conn.take(), self.pool.upgrade()) else {
            return;
        };
        if !self.failed && !conn.socket_shut {
            pool.give_back(conn, self.epoch);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SocksAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// What the engines of one test have in common. Their `args` is its address.
    #[derive(Default)]
    struct Shared {
        created: AtomicUsize,
        destroyed: AtomicUsize,
        last_port: AtomicUsize,
        refuse_reopen: AtomicBool,
        /// The most an engine takes from the network in one push, if not 0.
        take_at_most: AtomicUsize,
    }

    /// A codec that passes bytes through, with `.` from either side as the end
    /// of the stream in both directions.
    struct DotEngine {
        shared: &'static Shared,
        net_out: Vec<u8>,
        app_out: Vec<u8>,
        over: bool,
    }

    unsafe fn shared(args: *const EngineCreateArgs) -> &'static Shared {
        let args = &*args;
        let address = std::ffi::CStr::from_ptr(args.plugin_args).to_str().unwrap();
        let shared = &*(address.parse::<usize>().unwrap() as *const Shared);
        shared
            .last_port
            .store((*args.destination).port as usize, Ordering::SeqCst);
        shared
    }

    unsafe extern "C" fn create(args: *const EngineCreateArgs) -> *mut c_void {
        let shared = shared(args);
        shared.created.fetch_add(1, Ordering::SeqCst);
        Box::into_raw(Box::new(DotEngine {
            shared,
            net_out: Vec::new(),
            app_out: Vec::new(),
            over: false,
        })) as *mut c_void
    }

    unsafe extern "C" fn destroy(instance: *mut c_void) {
        let engine = Box::from_raw(instance as *mut DotEngine);
        engine.shared.destroyed.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn poll_state(instance: *mut c_void, flags: *mut u32) -> i32 {
        let engine = &*(instance as *const DotEngine);
        *flags = STREAM_ENGINE_STATE_WANT_NET_INPUT | STREAM_ENGINE_STATE_WANT_APP_INPUT;
        if !engine.net_out.is_empty() {
            *flags |= STREAM_ENGINE_STATE_HAS_NET_OUTPUT;
        }
        if !engine.app_out.is_empty() {
            *flags |= STREAM_ENGINE_STATE_HAS_APP_OUTPUT;
        }
        if engine.over {
            *flags |= STREAM_ENGINE_STATE_REUSABLE;
        }
        ENGINE_STATUS_OK
    }

    unsafe extern "C" fn push(
        instance: *mut c_void,
        side: u32,
        input: *const u8,
        len: usize,
        consumed: *mut usize,
    ) -> i32 {
        let engine = &mut *(instance as *mut DotEngine);
        let input = if len == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(input, len)
        };
        *consumed = len;
        if side == STREAM_SIDE_APP {
            engine.net_out.extend_from_slice(input);
            return ENGINE_STATUS_OK;
        }
        let most = engine.shared.take_at_most.load(Ordering::SeqCst);
        if most > 0 {
            *consumed = len.min(most);
        }
        for byte in &input[..*consumed] {
            match byte {
                b'.' => engine.over = true,
                // A keepalive, answered at any time.
                b'?' => engine.net_out.push(b'!'),
                _ => engine.app_out.push(*byte),
            }
        }
        ENGINE_STATUS_OK
    }

    unsafe extern "C" fn pull(
        instance: *mut c_void,
        side: u32,
        output: *mut u8,
        cap: usize,
        produced: *mut usize,
    ) -> i32 {
        let engine = &mut *(instance as *mut DotEngine);
        let source = if side == STREAM_SIDE_APP {
            &mut engine.app_out
        } else {
            &mut engine.net_out
        };
        let n = source.len().min(cap);
        std::ptr::copy_nonoverlapping(source.as_ptr(), output, n);
        source.drain(..n);
        *produced = n;
        ENGINE_STATUS_OK
    }

    unsafe extern "C" fn close(instance: *mut c_void, flags: u32) -> i32 {
        let engine = &mut *(instance as *mut DotEngine);
        if flags & STREAM_ENGINE_CLOSE_APP != 0 && !engine.over {
            engine.net_out.push(b'.');
            engine.over = true;
        }
        ENGINE_STATUS_OK
    }

    unsafe extern "C" fn last_error(
        _instance: *mut c_void,
        _code: *mut i32,
        _output: *mut u8,
        _cap: usize,
        _written: *mut usize,
    ) -> i32 {
        ENGINE_STATUS_UNSUPPORTED
    }

    unsafe extern "C" fn hint(_instance: *mut c_void, _side: u32) -> usize {
        1024
    }

    unsafe extern "C" fn reopen(instance: *mut c_void, args: *const EngineCreateArgs) -> i32 {
        let engine = &mut *(instance as *mut DotEngine);
        if shared(args).refuse_reopen.load(Ordering::SeqCst) {
            return ENGINE_STATUS_PLUGIN_FAILURE;
        }
        assert!(engine.over && engine.app_out.is_empty());
        engine.over = false;
        ENGINE_STATUS_OK
    }

    struct Outbound {
        handler: EngineOutboundStreamHandler,
        shared: &'static Shared,
    }

    impl Outbound {
        fn new(max: usize, timeout: Duration) -> Self {
            let shared: &'static Shared = Box::leak(Box::default());
            let engine = Arc::new(StreamEnginePlugin {
                size: std::mem::size_of::<StreamEnginePlugin>(),
                connect_type: STREAM_CONNECT_TYPE_PROXY_TCP,
                create_instance: Some(create),
                destroy_instance: Some(destroy),
                poll_state: Some(poll_state),
                push: Some(push),
                pull: Some(pull),
                close: Some(close),
                get_last_error: Some(last_error),
                suggest_output_size: Some(hint),
                suggest_output_batch: Some(hint),
                reopen: Some(reopen),
            });
            let plugin = LoadedPlugin {
                lib: None,
                metadata: Arc::new(LoadedPluginMetadata {
                    abi_major: PLUGIN_ABI_MAJOR,
                    abi_minor: PLUGIN_ABI_MINOR,
                    name: "dot".to_string(),
                    version: "0".to_string(),
                    embeds_runtime: false,
                }),
                stream_engine: Some(engine.clone()),
                datagram_engine: None,
            };
            let handler = EngineOutboundStreamHandler {
                plugin,
                engine,
                connect_addr: OutboundConnect::Proxy(Network::Tcp, "127.0.0.1".to_string(), 1),
                engine_args: (shared as *const Shared as usize).to_string(),
                idle: IdleConnections::new(max, timeout),
            };
            Self { handler, shared }
        }

        async fn dial(&self, sess: &Session) -> (AnyStream, DuplexStream) {
            let (near, far) = tokio::io::duplex(1024);
            let stream = self.handler.handle(sess, Some(Box::new(near))).await;
            (stream.unwrap(), far)
        }

        fn destroyed(&self) -> usize {
            self.shared.destroyed.load(Ordering::SeqCst)
        }

        async fn wait_for_kept(&self, want: usize) {
            for _ in 0..500 {
                if self.handler.idle.len() == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            panic!(
                "{} connections kept, want {}",
                self.handler.idle.len(),
                want
            );
        }
    }

    fn session(port: u16) -> Session {
        Session {
            destination: SocksAddr::Ip(([127, 0, 0, 1], port).into()),
            keep_conn: true,
            ..Default::default()
        }
    }

    async fn expect(stream: &mut (impl AsyncRead + Unpin), want: &[u8]) {
        let mut got = vec![0u8; want.len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .expect("nothing arrived")
            .unwrap();
        assert_eq!(got, want);
    }

    async fn expect_end(stream: &mut (impl AsyncRead + Unpin)) {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut [0u8; 8]))
            .await
            .expect("the stream did not end")
            .unwrap();
        assert_eq!(n, 0);
    }

    const LONG: Duration = Duration::from_secs(60);

    #[tokio::test]
    async fn a_connection_carries_one_session_after_another() {
        let out = Outbound::new(4, LONG);
        let (mut stream, mut server) = out.dial(&session(1000)).await;
        for port in 1000..1010u16 {
            assert_eq!(out.shared.last_port.load(Ordering::SeqCst), port as usize);
            stream.write_all(b"ping").await.unwrap();
            expect(&mut server, b"ping").await;
            server.write_all(b"pong").await.unwrap();
            expect(&mut stream, b"pong").await;
            stream.shutdown().await.unwrap();
            // The end of the stream reaches the peer; that of the socket must
            // not, or the next round has nothing to run on.
            expect(&mut server, b".").await;
            expect_end(&mut stream).await;
            drop(stream);
            // There at once, for a session that starts right after.
            stream = out.handler.reuse(&session(port + 1)).expect("nothing kept");
        }
        assert_eq!(out.shared.created.load(Ordering::SeqCst), 1);
        assert_eq!(out.destroyed(), 0);
    }

    /// Decoded bytes go straight to the reader's buffer when it is large enough
    /// and through the stream's own when it is not, and what the engine leaves
    /// of a socket read goes ahead of the next one. None of it may reorder.
    #[tokio::test]
    async fn bytes_keep_their_order_whatever_the_buffer_sizes() {
        for take_at_most in [0, 700] {
            let out = Outbound::new(4, LONG);
            out.shared
                .take_at_most
                .store(take_at_most, Ordering::SeqCst);
            let (mut stream, mut server) = out.dial(&session(1)).await;
            let want: Vec<u8> = (0..200_000u32)
                .map(|i| b'a' + (i.wrapping_mul(2_654_435_761) >> 27) as u8 % 26)
                .collect();
            let sent = want.clone();
            let writer = tokio::spawn(async move {
                for piece in sent.chunks(1777) {
                    server.write_all(piece).await.unwrap();
                }
                server.write_all(b".").await.unwrap();
                server
            });
            let mut got = Vec::new();
            for size in [1usize, 5000, 300, 1024, 1023, 70_000].iter().cycle() {
                let mut buf = vec![0u8; *size];
                let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                    .await
                    .expect("the stream stalled")
                    .unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert!(got == want, "{} bytes of {}", got.len(), want.len());
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn the_peer_can_end_the_stream_and_leave_the_connection() {
        let out = Outbound::new(4, LONG);
        let (mut stream, mut server) = out.dial(&session(1)).await;
        server.write_all(b"last.").await.unwrap();
        expect(&mut stream, b"last").await;
        expect_end(&mut stream).await;
        // Accepted and dropped: the application may not have noticed yet.
        stream.write_all(b"too late").await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);

        let mut stream = out.handler.reuse(&session(2)).expect("nothing kept");
        stream.write_all(b"next").await.unwrap();
        expect(&mut server, b"next").await;
    }

    #[tokio::test]
    async fn an_abandoned_stream_is_ended_and_its_connection_kept() {
        let out = Outbound::new(4, LONG);
        let (mut stream, mut server) = out.dial(&session(1)).await;
        stream.write_all(b"request").await.unwrap();
        server.write_all(b"unread").await.unwrap();
        drop(stream);
        out.wait_for_kept(1).await;
        expect(&mut server, b"request.").await;
    }

    #[tokio::test]
    async fn a_kept_connection_answers_the_peer_and_goes_when_it_does() {
        let out = Outbound::new(4, LONG);
        let (stream, mut server) = out.dial(&session(1)).await;
        drop(stream);
        out.wait_for_kept(1).await;
        server.write_all(b"?").await.unwrap();
        expect(&mut server, b".!").await;
        drop(server);
        out.wait_for_kept(0).await;
        assert!(out.handler.reuse(&session(2)).is_none());
        assert_eq!(out.destroyed(), 1);
    }

    /// The peer's end can be waiting in the socket when the next session comes,
    /// before the task that watches for it has run.
    #[tokio::test]
    async fn a_connection_that_just_died_is_not_handed_out() {
        let out = Outbound::new(4, LONG);
        let (mut stream, server) = out.dial(&session(1)).await;
        stream.shutdown().await.unwrap();
        drop(stream);
        drop(server);
        assert_eq!(out.handler.idle.len(), 1);
        assert!(out.handler.reuse(&session(2)).is_none());
        assert_eq!(out.destroyed(), 1);
    }

    #[tokio::test]
    async fn the_oldest_connection_makes_room_and_the_newest_is_used_first() {
        let out = Outbound::new(2, LONG);
        let mut servers = Vec::new();
        let mut streams = Vec::new();
        for port in 1..=3 {
            let (stream, server) = out.dial(&session(port)).await;
            streams.push(stream);
            servers.push(server);
        }
        for mut stream in streams {
            stream.shutdown().await.unwrap();
        }
        assert_eq!(out.handler.idle.len(), 2);
        assert_eq!(out.destroyed(), 1);
        let mut stream = out.handler.reuse(&session(4)).unwrap();
        stream.write_all(b"x").await.unwrap();
        expect(&mut servers[2], b".x").await;
    }

    #[tokio::test]
    async fn a_connection_is_kept_only_so_long() {
        let out = Outbound::new(4, Duration::from_millis(50));
        let (stream, _server) = out.dial(&session(1)).await;
        drop(stream);
        out.wait_for_kept(1).await;
        out.wait_for_kept(0).await;
        assert_eq!(out.destroyed(), 1);
    }

    #[tokio::test]
    async fn a_connection_the_engine_will_not_reopen_is_dropped() {
        let out = Outbound::new(4, LONG);
        let (stream, _server) = out.dial(&session(1)).await;
        drop(stream);
        out.wait_for_kept(1).await;
        out.shared.refuse_reopen.store(true, Ordering::SeqCst);
        assert!(out.handler.reuse(&session(2)).is_none());
        assert_eq!(out.destroyed(), 1);
    }

    /// A probe, or an actor in the middle of a chain: the stream still ends
    /// where the protocol says, and the connection ends with the session.
    #[tokio::test]
    async fn a_session_that_may_not_keep_its_connection_closes_it() {
        let out = Outbound::new(4, LONG);
        let mut sess = session(1);
        sess.keep_conn = false;
        let (mut stream, mut server) = out.dial(&sess).await;
        stream.shutdown().await.unwrap();
        expect(&mut server, b".").await;
        expect_end(&mut server).await;
        expect_end(&mut stream).await;
        drop(stream);
        assert_eq!(out.handler.idle.len(), 0);
        assert_eq!(out.destroyed(), 1);
    }

    #[tokio::test]
    async fn a_network_change_closes_what_is_kept() {
        let out = Outbound::new(4, LONG);
        let (stream, mut server) = out.dial(&session(1)).await;
        drop(stream);
        out.wait_for_kept(1).await;
        // From a thread of the application's, with no runtime around.
        let pool = Arc::clone(&out.handler.idle);
        std::thread::spawn(move || pool.start_epoch())
            .join()
            .unwrap();
        assert!(out.handler.reuse(&session(2)).is_none());
        assert_eq!(out.destroyed(), 1);
        expect(&mut server, b".").await;
        expect_end(&mut server).await;
    }

    /// One in use goes on, in case it still works, and is not kept: neither a
    /// new connection nor one that was reused. One made after the change is.
    #[tokio::test]
    async fn a_connection_from_before_a_network_change_is_not_kept() {
        let out = Outbound::new(4, LONG);
        let (first, _first_server) = out.dial(&session(1)).await;
        drop(first);
        out.wait_for_kept(1).await;
        let reused = out.handler.reuse(&session(2)).unwrap();
        let (mut fresh, mut server) = out.dial(&session(3)).await;
        out.handler.idle.start_epoch();

        fresh.write_all(b"still").await.unwrap();
        expect(&mut server, b"still").await;
        drop(fresh);
        drop(reused);
        assert_eq!(out.handler.idle.len(), 0);
        assert_eq!(out.destroyed(), 2);

        let (after, _after_server) = out.dial(&session(4)).await;
        drop(after);
        out.wait_for_kept(1).await;
    }

    #[tokio::test]
    async fn a_network_change_reaches_registered_pools() {
        let pool = IdleConnections::new(1, LONG).registered();
        let before = pool.epoch();
        network_changed();
        assert_ne!(pool.epoch(), before);
    }

    /// As a reload does.
    #[tokio::test]
    async fn dropping_the_handler_drops_what_it_kept() {
        let out = Outbound::new(4, LONG);
        let (stream, mut server) = out.dial(&session(1)).await;
        let (in_use, mut other) = out.dial(&session(2)).await;
        drop(stream);
        out.wait_for_kept(1).await;
        let shared = out.shared;
        drop(out);
        expect(&mut server, b".").await;
        expect_end(&mut server).await;
        // One still in use then has nowhere to go back to.
        drop(in_use);
        expect_end(&mut other).await;
        assert_eq!(shared.destroyed.load(Ordering::SeqCst), 2);
    }
}
