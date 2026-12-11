use std::{cmp::min, io, pin::Pin};

use bytes::{Bytes, BytesMut};
use futures::{
    ready,
    task::{Context, Poll},
};
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

use crate::common::crypto::{
    aead::{AeadCipher, AeadDecryptor, AeadEncryptor},
    Cipher, Decryptor, Encryptor, SizedCipher,
};

use super::crypto::{hkdf_sha1, kdf, ShadowsocksNonceSequence};

/// The most plaintext a chunk may carry, from the shadowsocks specification.
const MAX_CHUNK: usize = 0x3fff;

/// A write buffer up to this size is kept for the next write; a larger one,
/// which a bulk transfer leaves, is given back.
const KEPT_WRITE_BUFFER: usize = 4 * 1024;

/// How much ciphertext to read at a time: two full chunks, or one on iOS, where
/// every connection's buffers count against a network extension's memory limit.
/// Grown for a peer that sends larger chunks than it should.
const READ_BUFFER: usize = (2 + 16 + MAX_CHUNK + 16) * if cfg!(target_os = "ios") { 1 } else { 2 };

/// The most plaintext to seal into one write.
const MAX_WRITE: usize = 4 * MAX_CHUNK;

#[derive(Clone, Copy)]
enum ReadState {
    Salt,
    Length,
    Data(usize),
    /// The last chunk did not authenticate. Nothing after it can be trusted.
    Failed,
}

/// The tail of a buffer, for a cipher to seal in place and append its tag to.
struct Tail<'a> {
    buf: &'a mut Vec<u8>,
    start: usize,
}

impl AsRef<[u8]> for Tail<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}

impl AsMut<[u8]> for Tail<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..]
    }
}

impl<'b> Extend<&'b u8> for Tail<'_> {
    fn extend<I: IntoIterator<Item = &'b u8>>(&mut self, iter: I) {
        self.buf.extend(iter);
    }
}

/// Part of a buffer, for a cipher to open in place.
struct Part<'a>(&'a mut [u8]);

impl AsRef<[u8]> for Part<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl AsMut<[u8]> for Part<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0
    }
}

impl<'b> Extend<&'b u8> for Part<'_> {
    fn extend<I: IntoIterator<Item = &'b u8>>(&mut self, _iter: I) {
        unreachable!("opening never appends");
    }
}

/// A shadowsocks AEAD stream.
///
/// A chunk is at most 16 KiB, with its length sealed separately in front of it.
/// Reading and writing those one by one takes several system calls for every
/// buffer relayed, and they are most of what a transfer costs. So a read takes
/// whatever the socket has, and opens every chunk that is complete and fits the
/// caller's buffer; a write seals the caller's whole buffer and sends it at
/// once.
pub struct ShadowedStream<T> {
    inner: T,
    cipher: AeadCipher,
    psk: Vec<u8>,
    enc: Option<AeadEncryptor<ShadowsocksNonceSequence>>,
    dec: Option<AeadDecryptor<ShadowsocksNonceSequence>>,

    /// `read_buf[read_start..read_end]` is what was received and not used yet;
    /// `read_end` is the buffer's length, and its capacity is the room to read
    /// into. It is given back whenever it is empty and the next read has to
    /// wait, so that an idle connection holds none.
    read_buf: Vec<u8>,
    read_start: usize,
    read_end: usize,
    /// How much at the front of that is opened already.
    plain: usize,
    read_state: ReadState,

    /// `write_buf[write_pos..]` is sealed and not sent yet, and stands for
    /// `write_consumed` bytes of the caller's. Given back once sent, unless it
    /// is small.
    write_buf: Vec<u8>,
    write_pos: usize,
    write_consumed: usize,
    prefix: Option<Box<[u8]>>,
}

impl<T> ShadowedStream<T> {
    pub fn new(s: T, cipher: &str, password: &str, prefix: Option<Box<[u8]>>) -> io::Result<Self> {
        let cipher = AeadCipher::new(cipher)
            .map_err(|e| io::Error::other(format!("create AEAD cipher failed: {}", e)))?;
        let psk = kdf(password, cipher.key_len())
            .map_err(|e| io::Error::other(format!("derive key failed: {}", e)))?;
        if let Some(prefix) = prefix.as_ref() {
            if prefix.len() > cipher.key_len() {
                return Err(io::Error::other(format!(
                    "prefix length exceeding cipher key length: {} > {}",
                    prefix.len(),
                    cipher.key_len()
                )));
            }
        }
        Ok(ShadowedStream {
            inner: s,
            cipher,
            psk,
            enc: None,
            dec: None,

            read_buf: Vec::new(),
            read_start: 0,
            read_end: 0,
            plain: 0,
            read_state: ReadState::Salt,

            write_buf: Vec::new(),
            write_pos: 0,
            write_consumed: 0,
            prefix,
        })
    }

    fn subkey(&self, salt: &[u8]) -> io::Result<Vec<u8>> {
        hkdf_sha1(
            &self.psk,
            salt,
            b"ss-subkey".to_vec(),
            self.cipher.key_len(),
        )
        .map_err(|_| crypto_err())
    }

    /// How many received bytes the current state needs.
    fn needed(&self) -> usize {
        match self.read_state {
            ReadState::Salt => self.cipher.key_len(),
            ReadState::Length => 2 + self.cipher.tag_len(),
            ReadState::Data(n) => n + self.cipher.tag_len(),
            ReadState::Failed => 0,
        }
    }

    /// Opens what was received up to and including the next chunk. False if it
    /// is not all there yet.
    fn open_chunk(&mut self) -> io::Result<bool> {
        debug_assert_eq!(self.plain, 0);
        loop {
            if matches!(self.read_state, ReadState::Failed) {
                return Err(crypto_err());
            }
            let needed = self.needed();
            if self.read_end - self.read_start < needed {
                return Ok(false);
            }
            let start = self.read_start;
            if matches!(self.read_state, ReadState::Salt) {
                let key = self.subkey(&self.read_buf[start..start + needed])?;
                let nonce = ShadowsocksNonceSequence::new(self.cipher.nonce_len());
                let dec = self
                    .cipher
                    .decryptor(&key, nonce)
                    .map_err(|_| crypto_err())?;
                self.dec.replace(dec);
                self.read_start += needed;
                self.read_state = ReadState::Length;
                continue;
            }
            let dec = self.dec.as_mut().expect("uninitialized cipher");
            let mut sealed = Part(&mut self.read_buf[start..start + needed]);
            if dec.decrypt(&mut sealed).is_err() {
                self.read_state = ReadState::Failed;
                return Err(crypto_err());
            }
            if let ReadState::Data(n) = self.read_state {
                self.plain = n;
                self.read_state = ReadState::Length;
                if n > 0 {
                    return Ok(true);
                }
                self.take_plain(0);
            } else {
                let length = u16::from_be_bytes([sealed.0[0], sealed.0[1]]) as usize;
                self.read_start += needed;
                self.read_state = ReadState::Data(length);
            }
        }
    }

    /// Drops `n` opened bytes, and the chunk's tag after the last of them.
    fn take_plain(&mut self, n: usize) {
        self.plain -= n;
        self.read_start += n;
        if self.plain == 0 {
            self.read_start += self.cipher.tag_len();
        }
    }

    /// Makes room in the read buffer for what the current state needs.
    fn make_room(&mut self) {
        let size = self.needed().max(READ_BUFFER);
        if self.read_start == self.read_end {
            self.read_buf.clear();
        } else if self.read_start > 0 {
            // The beginning of a chunk. Moved to the front, so that the read
            // can be a long one.
            self.read_buf.copy_within(self.read_start..self.read_end, 0);
            self.read_buf.truncate(self.read_end - self.read_start);
        }
        self.read_start = 0;
        self.read_end = self.read_buf.len();
        // Not zeroed: a read fills what it reports.
        self.read_buf.reserve_exact(size - self.read_end);
    }

    /// Gives the read buffer back if nothing in it is left to use.
    fn release_read_buffer(&mut self) {
        if self.read_start == self.read_end {
            self.read_buf = Vec::new();
            self.read_start = 0;
            self.read_end = 0;
        }
    }

    /// Seals `buf`, or as much of it as goes into one write, into `write_buf`.
    fn seal(&mut self, buf: &[u8]) -> io::Result<()> {
        self.write_buf.clear();
        self.write_pos = 0;
        if self.enc.is_none() {
            // The salt goes out together with the first chunk.
            let mut salt = vec![0u8; self.cipher.key_len()];
            let prefix_len = self.prefix.as_ref().map_or(0, |prefix| {
                salt[..prefix.len()].copy_from_slice(prefix);
                prefix.len()
            });
            StdRng::from_entropy().fill_bytes(&mut salt[prefix_len..]);
            let key = self.subkey(&salt)?;
            let nonce = ShadowsocksNonceSequence::new(self.cipher.nonce_len());
            let enc = self
                .cipher
                .encryptor(&key, nonce)
                .map_err(|_| crypto_err())?;
            self.enc.replace(enc);
            self.write_buf.extend_from_slice(&salt);
        }
        let buf = &buf[..min(buf.len(), MAX_WRITE)];
        let overhead = 2 + 2 * self.cipher.tag_len();
        self.write_buf
            .reserve(buf.len() + buf.len().div_ceil(MAX_CHUNK) * overhead);
        let enc = self.enc.as_mut().expect("uninitialized cipher");
        for chunk in buf.chunks(MAX_CHUNK) {
            for part in [&(chunk.len() as u16).to_be_bytes()[..], chunk] {
                let start = self.write_buf.len();
                self.write_buf.extend_from_slice(part);
                enc.encrypt(&mut Tail {
                    buf: &mut self.write_buf,
                    start,
                })
                .map_err(|_| crypto_err())?;
            }
        }
        self.write_consumed = buf.len();
        Ok(())
    }
}

fn early_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "early eof")
}

pub fn crypto_err() -> io::Error {
    io::Error::other("crypto error")
}

impl<T> AsyncRead for ShadowedStream<T>
where
    T: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        loop {
            while buf.remaining() > 0 {
                if me.plain == 0 {
                    match me.open_chunk() {
                        Ok(true) => {}
                        Ok(false) => break,
                        // What came before it is good, and the failure is
                        // reported again by the next read.
                        Err(_) if buf.filled().len() > before => break,
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
                let n = min(buf.remaining(), me.plain);
                buf.put_slice(&me.read_buf[me.read_start..me.read_start + n]);
                me.take_plain(n);
            }
            if buf.filled().len() > before {
                return Poll::Ready(Ok(()));
            }

            me.make_room();
            let mut received = ReadBuf::uninit(me.read_buf.spare_capacity_mut());
            if Pin::new(&mut me.inner)
                .poll_read(cx, &mut received)?
                .is_pending()
            {
                me.release_read_buffer();
                return Poll::Pending;
            }
            let n = received.filled().len();
            // Safety: the reader initialized the first `n` bytes of the spare
            // capacity, which is what `filled` covers.
            unsafe { me.read_buf.set_len(me.read_end + n) };
            if n == 0 {
                // Between chunks is where a stream ends.
                return Poll::Ready(match me.read_state {
                    ReadState::Length => Ok(()),
                    _ => Err(early_eof()),
                });
            }
            me.read_end += n;
        }
    }
}

impl<T> AsyncWrite for ShadowedStream<T>
where
    T: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if me.write_pos == me.write_buf.len() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            me.seal(buf)?;
        }
        // Reported as written only once all of it is sent, so that a caller
        // need not flush. After a Pending the caller comes back with the same
        // bytes, which are the ones sealed already.
        while me.write_pos < me.write_buf.len() {
            let n = ready!(Pin::new(&mut me.inner).poll_write(cx, &me.write_buf[me.write_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(early_eof()));
            }
            me.write_pos += n;
        }
        if me.write_buf.capacity() > KEPT_WRITE_BUFFER {
            me.write_buf = Vec::new();
            me.write_pos = 0;
        }
        Poll::Ready(Ok(me.write_consumed))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn short_packet() -> io::Error {
    io::Error::other("short packet")
}

pub struct ShadowedDatagram {
    cipher: AeadCipher,
    psk: Vec<u8>,
}

impl ShadowedDatagram {
    pub fn new(cipher: &str, password: &str) -> io::Result<Self> {
        let cipher = AeadCipher::new(cipher)
            .map_err(|e| io::Error::other(format!("create AEAD cipher failed: {}", e)))?;
        let psk = kdf(password, cipher.key_len())
            .map_err(|e| io::Error::other(format!("derive key failed: {}", e)))?;
        Ok(ShadowedDatagram { cipher, psk })
    }

    /// Decrypts a message. On success, returns the plaintext.
    pub fn decrypt(&self, mut buf: BytesMut) -> io::Result<Bytes> {
        let salt_size = self.cipher.key_len();
        let tag_len = self.cipher.tag_len();
        let buf_len = buf.len();

        if buf.len() < salt_size {
            return Err(short_packet());
        }

        let salt = buf.split_to(salt_size);

        let key = hkdf_sha1(
            &self.psk,
            &salt,
            String::from("ss-subkey").as_bytes().to_vec(),
            self.cipher.key_len(),
        )
        .map_err(|_| crypto_err())?;
        let nonce = ShadowsocksNonceSequence::new(self.cipher.nonce_len());
        let mut dec = self
            .cipher
            .decryptor(&key, nonce)
            .map_err(|_| crypto_err())?;

        if buf.len() < tag_len {
            debug!("buffer size {}", buf.len());
            return Err(short_packet());
        }

        dec.decrypt(&mut buf).map_err(|_| crypto_err())?;

        let _ = buf.split_off(buf_len - salt_size - tag_len);

        Ok(buf.freeze())
    }

    /// Encrypts a message. On success, returns the ciphertext.
    pub fn encrypt(&self, mut buf: BytesMut) -> io::Result<Bytes> {
        if buf.is_empty() {
            return Ok(Bytes::new());
        }

        let salt_size = self.cipher.key_len();

        let mut buffer = BytesMut::new(); // TODO optimize
        buffer.resize(salt_size, 0);

        // generate random salt
        let mut rng = StdRng::from_entropy();
        for i in 0..salt_size {
            buffer[i] = rng.gen();
        }

        let key = hkdf_sha1(
            &self.psk,
            &buffer[..salt_size],
            String::from("ss-subkey").as_bytes().to_vec(),
            self.cipher.key_len(),
        )
        .map_err(|_| crypto_err())?;
        let nonce = ShadowsocksNonceSequence::new(self.cipher.nonce_len());
        let mut enc = self
            .cipher
            .encryptor(&key, nonce)
            .map_err(|_| crypto_err())?;

        enc.encrypt(&mut buf).map_err(|_| crypto_err())?;

        buffer.extend_from_slice(&buf[..]);

        Ok(buffer.freeze())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CIPHERS: [&str; 3] = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"];

    fn pattern(len: usize) -> Vec<u8> {
        (0..len as u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect()
    }

    fn stream<T>(inner: T, cipher: &str) -> ShadowedStream<T> {
        ShadowedStream::new(inner, cipher, "password", None).unwrap()
    }

    /// What `stream` puts on the wire for each of `writes`.
    async fn sealed(cipher: &str, writes: &[&[u8]]) -> Vec<u8> {
        let mut out = stream(Vec::new(), cipher);
        for write in writes {
            out.write_all(write).await.unwrap();
        }
        out.inner
    }

    /// Hands out `data` in reads of at most `sizes`, over and over, and counts
    /// them.
    struct Pieces {
        data: Vec<u8>,
        pos: usize,
        sizes: Vec<usize>,
        reads: usize,
    }

    impl Pieces {
        fn new(data: Vec<u8>, sizes: &[usize]) -> Self {
            Self {
                data,
                pos: 0,
                sizes: sizes.to_vec(),
                reads: 0,
            }
        }
    }

    impl AsyncRead for Pieces {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context,
            buf: &mut ReadBuf,
        ) -> Poll<io::Result<()>> {
            let size = self.sizes[self.reads % self.sizes.len()];
            let n = size.min(buf.remaining()).min(self.data.len() - self.pos);
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            self.reads += 1;
            Poll::Ready(Ok(()))
        }
    }

    /// Takes at most `most` bytes a write, pending every other time.
    struct Slow {
        data: Vec<u8>,
        most: usize,
        ready: bool,
        writes: usize,
    }

    impl AsyncWrite for Slow {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.ready = !self.ready;
            if !self.ready {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = buf.len().min(self.most);
            self.data.extend_from_slice(&buf[..n]);
            self.writes += 1;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn bytes_survive_any_split_on_the_wire_and_any_read_size() {
        let data = pattern(150_000);
        for cipher in CIPHERS {
            let wire = sealed(cipher, &[&data[..1], &data[1..70_000], &data[70_000..]]).await;
            for sizes in [&[1usize, 17, 5000][..], &[19], &[40_000], &[usize::MAX]] {
                for read in [1usize, 100, 16_383, 32_768, 100_000] {
                    let mut input = stream(Pieces::new(wire.clone(), sizes), cipher);
                    let mut got = Vec::new();
                    let mut buf = vec![0u8; read];
                    loop {
                        let n = input.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&buf[..n]);
                    }
                    assert!(got == data, "{} {:?} {}", cipher, sizes, read);
                }
            }
        }
    }

    #[tokio::test]
    async fn a_slow_socket_gets_every_byte_once() {
        let data = pattern(200_000);
        let slow = Slow {
            data: Vec::new(),
            most: 1000,
            ready: false,
            writes: 0,
        };
        let mut out = stream(slow, "aes-128-gcm");
        out.write_all(&data).await.unwrap();
        let wire = out.inner.data;
        let mut got = Vec::new();
        stream(&wire[..], "aes-128-gcm")
            .read_to_end(&mut got)
            .await
            .unwrap();
        assert!(got == data);
    }

    /// The point of the buffers: a relay's 32 KiB, which is two chunks and two
    /// bytes, goes out in one write, and comes in with about as many reads as
    /// the buffer takes to fill.
    #[tokio::test]
    async fn a_relay_buffer_takes_one_write() {
        let slow = Slow {
            data: Vec::new(),
            most: usize::MAX,
            ready: false,
            writes: 0,
        };
        let mut out = stream(slow, "aes-128-gcm");
        let data = pattern(32 * 1024);
        for _ in 0..10 {
            assert_eq!(out.write(&data).await.unwrap(), data.len());
        }
        assert_eq!(out.inner.writes, 10);

        let wire = out.inner.data;
        let expected = wire.len() / (READ_BUFFER / 2) + 2;
        let mut input = stream(Pieces::new(wire, &[usize::MAX]), "aes-128-gcm");
        let mut got = Vec::new();
        input.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 10 * data.len());
        assert!(input.inner.reads <= expected, "{} reads", input.inner.reads);
    }

    /// Salt, then sealed length and sealed payload, chunk by chunk: checked
    /// against the specification rather than against the reader above.
    #[tokio::test]
    async fn the_wire_format_is_the_specified_one() {
        let data = pattern(MAX_CHUNK + 10);
        let prefix = b"GET /".to_vec().into_boxed_slice();
        let mut out =
            ShadowedStream::new(Vec::new(), "aes-128-gcm", "password", Some(prefix)).unwrap();
        out.write_all(&data).await.unwrap();
        let wire = out.inner;
        assert_eq!(&wire[..5], b"GET /");

        let cipher = AeadCipher::new("aes-128-gcm").unwrap();
        let psk = kdf("password", 16).unwrap();
        let key = hkdf_sha1(&psk, &wire[..16], b"ss-subkey".to_vec(), 16).unwrap();
        let mut dec = cipher
            .decryptor(&key, ShadowsocksNonceSequence::new(12))
            .unwrap();
        let mut rest = &wire[16..];
        let mut got = Vec::new();
        let mut lengths = Vec::new();
        while !rest.is_empty() {
            let mut length = rest[..18].to_vec();
            dec.decrypt(&mut length).unwrap();
            let n = u16::from_be_bytes([length[0], length[1]]) as usize;
            let mut payload = rest[18..18 + n + 16].to_vec();
            dec.decrypt(&mut payload).unwrap();
            got.extend_from_slice(&payload[..n]);
            lengths.push(n);
            rest = &rest[18 + n + 16..];
        }
        assert_eq!(lengths, [MAX_CHUNK, 10]);
        assert!(got == data);
    }

    /// The chunks before a forged one are delivered, and nothing from it on.
    #[tokio::test]
    async fn a_forged_chunk_fails_the_stream_for_good() {
        let mut wire = sealed("aes-128-gcm", &[b"good", b"forged", b"after"]).await;
        let second = 16 + (18 + 4 + 16);
        wire[second + 18] ^= 1;
        let mut input = stream(&wire[..], "aes-128-gcm");
        let mut buf = [0u8; 100];
        assert_eq!(input.read(&mut buf).await.unwrap(), 4);
        assert_eq!(&buf[..4], b"good");
        for _ in 0..3 {
            assert!(input.read(&mut buf).await.is_err());
        }
    }

    #[tokio::test]
    async fn a_stream_cut_inside_a_chunk_is_an_error_and_between_chunks_an_end() {
        let wire = sealed("aes-128-gcm", &[b"one", b"two"]).await;
        let first = 16 + 18 + 3 + 16;
        for (cut, ok) in [
            (5, false),
            (first - 1, false),
            (first, true),
            (first + 18 + 1, false),
            (wire.len(), true),
        ] {
            let mut got = Vec::new();
            let result = stream(&wire[..cut], "aes-128-gcm")
                .read_to_end(&mut got)
                .await;
            assert_eq!(result.is_ok(), ok, "cut at {}", cut);
        }
    }

    #[tokio::test]
    async fn an_idle_stream_holds_no_buffers() {
        let (mut near, far) = tokio::io::duplex(256 * 1024);
        let mut input = stream(far, "aes-128-gcm");
        near.write_all(&sealed("aes-128-gcm", &[b"hello"]).await)
            .await
            .unwrap();
        let mut got = [0u8; 5];
        input.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");

        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut more = [0u8; 16];
        let mut more = ReadBuf::new(&mut more);
        assert!(Pin::new(&mut input)
            .poll_read(&mut cx, &mut more)
            .is_pending());
        assert_eq!(input.read_buf.capacity(), 0);

        // A bulk write's buffer goes back once it is sent; a small one stays.
        input.write_all(&pattern(60 * 1024)).await.unwrap();
        assert_eq!(input.write_buf.capacity(), 0);
        input.write_all(b"small").await.unwrap();
        assert!(input.write_buf.capacity() <= KEPT_WRITE_BUFFER);
    }
}
