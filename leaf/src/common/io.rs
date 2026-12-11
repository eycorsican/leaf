use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::ready;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How much a direction carries before its buffer grows.
const GROW_AFTER: u64 = 512 * 1024;

/// One direction of a relay.
///
/// The buffer is there only while the direction has something to move. A
/// read that finds nothing gives it back, and the next read takes a new one:
/// an idle connection, which is most of them, holds no buffer at all, as with
/// a relay that borrows its buffers from a pool. Taking one is an allocation
/// the allocator serves from what the last one gave back, and is not zeroed.
#[derive(Debug)]
pub struct CopyBuffer {
    read_done: bool,
    need_flush: bool,
    pos: usize,
    cap: usize,
    amt: u64,
    /// Empty, with no capacity, while the direction is idle. Its length is
    /// what the last read filled.
    buf: Vec<u8>,
    /// The size of the buffer a read takes.
    size: usize,
    /// What the buffer grows to on a bulk transfer, if it is larger.
    grow_to: usize,
}

impl CopyBuffer {
    pub fn new() -> Self {
        Self::with_size(2 * 1024)
    }

    /// Takes no memory until there is something to read; see [`CopyBuffer`].
    /// A buffer that cannot be had then fails the read.
    pub fn new_with_capacity(size: usize) -> Result<Self, std::io::Error> {
        Ok(Self::with_size(size))
    }

    fn with_size(size: usize) -> Self {
        Self {
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
            buf: Vec::new(),
            size: size.max(1),
            grow_to: 0,
        }
    }

    /// Lets the buffer grow to `size` once enough was transferred to call it a
    /// bulk transfer. Those go faster with fewer, larger reads and writes; the
    /// many connections that carry little keep the small buffer.
    pub fn grow_to(mut self, size: usize) -> Self {
        self.grow_to = size;
        self
    }

    /// The size a buffer taken now has.
    fn due_size(&self) -> usize {
        if self.grow_to > self.size && self.amt >= GROW_AFTER {
            self.grow_to
        } else {
            self.size
        }
    }

    /// Only for when the buffer is empty: its content is not kept.
    fn take_buffer(&mut self) -> io::Result<()> {
        let due = self.due_size();
        if self.buf.capacity() >= due {
            return Ok(());
        }
        let mut buf = Vec::new();
        if buf.try_reserve_exact(due).is_err() {
            if due == self.size {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("no memory for a {} byte relay buffer", due),
                ));
            }
            // Short of memory for a larger one. The size it started with does
            // the job.
            self.grow_to = 0;
            return self.take_buffer();
        }
        self.buf = buf;
        Ok(())
    }

    /// Gives the buffer back while there is nothing in it.
    fn release_buffer(&mut self) {
        debug_assert_eq!(self.pos, self.cap);
        self.buf = Vec::new();
        self.pos = 0;
        self.cap = 0;
    }

    pub fn amount_transferred(&self) -> u64 {
        self.amt
    }

    pub fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        loop {
            // If our buffer is empty, then we need to read some data to
            // continue.
            if self.pos == self.cap && !self.read_done {
                self.take_buffer()?;
                self.buf.clear();
                let mut buf = ReadBuf::uninit(self.buf.spare_capacity_mut());

                match reader.as_mut().poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(_)) => (),
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        self.release_buffer();
                        // Try flushing when the reader has no progress to avoid deadlock
                        // when the reader depends on buffered writer.
                        if self.need_flush {
                            ready!(writer.as_mut().poll_flush(cx))?;
                            self.need_flush = false;
                        }

                        return Poll::Pending;
                    }
                }

                let n = buf.filled().len();
                // Safety: the reader initialized the first `n` bytes of the
                // spare capacity, which is what `filled` covers.
                unsafe { self.buf.set_len(n) };
                if n == 0 {
                    self.read_done = true;
                    self.release_buffer();
                } else {
                    self.pos = 0;
                    self.cap = n;
                }
            }

            // If our buffer has some data, let's write it out!
            while self.pos < self.cap {
                let me = &mut *self;
                let i = ready!(writer.as_mut().poll_write(cx, &me.buf[me.pos..me.cap]))?;
                if i == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                } else {
                    self.pos += i;
                    self.amt += i as u64;
                    self.need_flush = true;
                }
            }

            // If pos larger than cap, this loop will never stop.
            // In particular, user's wrong poll_write implementation returning
            // incorrect written length may lead to thread blocking.
            debug_assert!(
                self.pos <= self.cap,
                "writer returned length larger than input slice"
            );

            // If we've written all the data and we've seen EOF, flush out the
            // data and finish the transfer.
            if self.pos == self.cap && self.read_done {
                ready!(writer.as_mut().poll_flush(cx))?;
                return Poll::Ready(Ok(self.amt));
            }
        }
    }
}

impl Default for CopyBuffer {
    fn default() -> Self {
        Self::new()
    }
}

enum TransferState {
    Running(CopyBuffer),
    ShuttingDown(u64),
    Done,
}

struct CopyBidirectional<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: TransferState,
    b_to_a: TransferState,
    a_to_b_count: u64,
    b_to_a_count: u64,
    a_to_b_delay: Option<Pin<Box<tokio::time::Sleep>>>,
    b_to_a_delay: Option<Pin<Box<tokio::time::Sleep>>>,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
}

impl<'a, A, B> Future for CopyBidirectional<'a, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    type Output = io::Result<(u64, u64)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Unpack self into mut refs to each field to avoid borrow check issues.
        let CopyBidirectional {
            a,
            b,
            a_to_b,
            b_to_a,
            a_to_b_count,
            b_to_a_count,
            a_to_b_delay,
            b_to_a_delay,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
        } = &mut *self;

        let mut a = Pin::new(a);
        let mut b = Pin::new(b);

        loop {
            match a_to_b {
                TransferState::Running(buf) => {
                    let res = buf.poll_copy(cx, a.as_mut(), b.as_mut());
                    match res {
                        Poll::Ready(Ok(count)) => {
                            *a_to_b = TransferState::ShuttingDown(count);
                            continue;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => {
                            if let Some(delay) = a_to_b_delay {
                                match delay.as_mut().poll(cx) {
                                    Poll::Ready(()) => {
                                        *a_to_b =
                                            TransferState::ShuttingDown(buf.amount_transferred());
                                        continue;
                                    }
                                    Poll::Pending => (),
                                }
                            }
                        }
                    }
                }
                TransferState::ShuttingDown(count) => {
                    let res = b.as_mut().poll_shutdown(cx);
                    match res {
                        Poll::Ready(Ok(())) => {
                            *a_to_b_count += *count;
                            *a_to_b = TransferState::Done;
                            b_to_a_delay
                                .replace(Box::pin(tokio::time::sleep(*b_to_a_timeout_duration)));
                            continue;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => (),
                    }
                }
                TransferState::Done => (),
            }

            match b_to_a {
                TransferState::Running(buf) => {
                    let res = buf.poll_copy(cx, b.as_mut(), a.as_mut());
                    match res {
                        Poll::Ready(Ok(count)) => {
                            *b_to_a = TransferState::ShuttingDown(count);
                            continue;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => {
                            if let Some(delay) = b_to_a_delay {
                                match delay.as_mut().poll(cx) {
                                    Poll::Ready(()) => {
                                        *b_to_a =
                                            TransferState::ShuttingDown(buf.amount_transferred());
                                        continue;
                                    }
                                    Poll::Pending => (),
                                }
                            }
                        }
                    }
                }
                TransferState::ShuttingDown(count) => {
                    let res = a.as_mut().poll_shutdown(cx);
                    match res {
                        Poll::Ready(Ok(())) => {
                            *b_to_a_count += *count;
                            *b_to_a = TransferState::Done;
                            a_to_b_delay
                                .replace(Box::pin(tokio::time::sleep(*a_to_b_timeout_duration)));
                            continue;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => (),
                    }
                }
                TransferState::Done => (),
            }

            match (&a_to_b, &b_to_a) {
                (TransferState::Done, TransferState::Done) => break,
                _ => return Poll::Pending,
            }
        }

        Poll::Ready(Ok((*a_to_b_count, *b_to_a_count)))
    }
}

pub async fn copy_buf_bidirectional_with_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    size: usize,
    bulk_size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
) -> Result<(u64, u64), std::io::Error>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    CopyBidirectional {
        a,
        b,
        a_to_b: TransferState::Running(CopyBuffer::new_with_capacity(size)?.grow_to(bulk_size)),
        b_to_a: TransferState::Running(CopyBuffer::new_with_capacity(size)?.grow_to(bulk_size)),
        a_to_b_count: 0,
        b_to_a_count: 0,
        a_to_b_delay: None,
        b_to_a_delay: None,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
    }
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a counting pattern of `left` bytes, and keeps the size of every
    /// buffer it is given.
    struct Source {
        left: usize,
        next: u8,
        sizes: Vec<usize>,
    }

    impl AsyncRead for Source {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.sizes.push(buf.remaining());
            let n = buf.remaining().min(self.left);
            for _ in 0..n {
                buf.put_slice(&[self.next]);
                self.next = self.next.wrapping_add(1);
            }
            self.left -= n;
            Poll::Ready(Ok(()))
        }
    }

    async fn copy(mut buffer: CopyBuffer, len: usize) -> Vec<usize> {
        let mut source = Source {
            left: len,
            next: 0,
            sizes: Vec::new(),
        };
        let mut sink = Vec::new();
        let n = futures::future::poll_fn(|cx| {
            buffer.poll_copy(cx, Pin::new(&mut source), Pin::new(&mut sink))
        })
        .await
        .unwrap();
        assert_eq!(n as usize, len);
        assert_eq!(sink.len(), len);
        assert!(sink.iter().enumerate().all(|(i, b)| *b == i as u8));
        source.sizes
    }

    #[tokio::test]
    async fn the_buffer_grows_on_a_bulk_transfer_only() {
        const KIB: usize = 1024;
        let buffer = || CopyBuffer::new_with_capacity(32 * KIB).unwrap();

        let sizes = copy(buffer().grow_to(64 * KIB), 2048 * KIB).await;
        assert!(sizes[..16].iter().all(|n| *n == 32 * KIB));
        assert!(sizes[16..].iter().all(|n| *n == 64 * KIB));

        let sizes = copy(buffer().grow_to(64 * KIB), 500 * KIB).await;
        assert!(sizes.iter().all(|n| *n == 32 * KIB));

        // Not above what it starts with: never smaller than that.
        let sizes = copy(buffer().grow_to(16 * KIB), 2048 * KIB).await;
        assert!(sizes.iter().all(|n| *n == 32 * KIB));
    }

    #[tokio::test]
    async fn an_idle_direction_holds_no_buffer() {
        let (mut near, far) = tokio::io::duplex(64);
        let (mut far_read, _far_write) = tokio::io::split(far);
        let mut sink = Vec::new();
        let mut buffer = CopyBuffer::new_with_capacity(32 * 1024).unwrap();
        assert_eq!(buffer.buf.capacity(), 0);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Nothing to read: nothing held.
        let polled = buffer.poll_copy(&mut cx, Pin::new(&mut far_read), Pin::new(&mut sink));
        assert!(polled.is_pending());
        assert_eq!(buffer.buf.capacity(), 0);

        // Something to read: taken, moved, and given back once there is no more.
        tokio::io::AsyncWriteExt::write_all(&mut near, b"hello")
            .await
            .unwrap();
        let polled = buffer.poll_copy(&mut cx, Pin::new(&mut far_read), Pin::new(&mut sink));
        assert!(polled.is_pending());
        assert_eq!(buffer.buf.capacity(), 0);
        assert_eq!(buffer.amount_transferred(), 5);
        assert_eq!(sink, b"hello");

        drop(near);
        let polled = buffer.poll_copy(&mut cx, Pin::new(&mut far_read), Pin::new(&mut sink));
        assert!(matches!(polled, Poll::Ready(Ok(5))));
    }
}
