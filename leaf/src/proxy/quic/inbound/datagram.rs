use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::{io, pin::Pin};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use futures::stream::Stream;
use futures::task::{Context, Poll};
use quinn::{RecvStream, SendStream};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::{certs, ec_private_keys, pkcs8_private_keys, rsa_private_keys};
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::time::{timeout, Duration};
use tracing::{debug, trace, warn};

use crate::{proxy::*, session::Session, session::StreamId};

use super::QuicProxyStream;

struct Incoming {
    stream_rx: Receiver<(SocketAddr, (SendStream, RecvStream))>,
}

impl Stream for Incoming {
    type Item = AnyBaseInboundTransport;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.stream_rx.poll_recv(cx) {
            Poll::Ready(Some((source, (send, recv)))) => {
                let mut sess = Session {
                    source,
                    ..Default::default()
                };
                sess.stream_id = Some(StreamId::U64(send.id().index()));
                Poll::Ready(Some(AnyBaseInboundTransport::Stream(
                    Box::new(QuicProxyStream { recv, send }),
                    sess,
                )))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn quic_err<E>(error: E) -> io::Error
where
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    io::Error::other(error)
}

pub struct Handler {
    server_config: quinn::ServerConfig,
}

impl Handler {
    pub fn new(certificate: String, certificate_key: String, alpns: Vec<String>) -> Result<Self> {
        let cert = if certificate.contains("-----BEGIN") {
            certificate.as_bytes().to_vec()
        } else {
            fs::read(&certificate)?
        };

        let key = if certificate_key.contains("-----BEGIN") {
            certificate_key.as_bytes().to_vec()
        } else {
            fs::read(&certificate_key)?
        };

        let cert = if !certificate.contains("-----BEGIN")
            && Path::new(&certificate).extension().map(|ext| ext.to_str()) == Some(Some("der"))
        {
            vec![CertificateDer::from(cert)]
        } else {
            certs(&mut io::BufReader::new(&*cert)).collect::<Result<Vec<_>, _>>()?
        };

        let key = if !certificate_key.contains("-----BEGIN")
            && Path::new(&certificate_key)
                .extension()
                .map(|ext| ext.to_str())
                == Some(Some("der"))
        {
            PrivateKeyDer::Pkcs8(key.into())
        } else {
            let pkcs8 = pkcs8_private_keys(&mut io::BufReader::new(&*key))
                .collect::<Result<Vec<_>, _>>()?;
            match pkcs8.into_iter().next() {
                Some(x) => PrivateKeyDer::Pkcs8(x),
                None => {
                    let rsa = rsa_private_keys(&mut io::BufReader::new(&*key))
                        .collect::<Result<Vec<_>, _>>()?;
                    match rsa.into_iter().next() {
                        Some(x) => PrivateKeyDer::Pkcs1(x),
                        None => {
                            // A SEC1 key -- "BEGIN EC PRIVATE KEY", what
                            // openssl and rcgen hand out for an elliptic curve
                            // by default. The TLS inbound has always taken
                            // one; without this the same key file works there
                            // and fails here with "no private keys found",
                            // which says nothing about what is wrong with it.
                            let ec = ec_private_keys(&mut io::BufReader::new(&*key))
                                .collect::<Result<Vec<_>, _>>()?;
                            match ec.into_iter().next() {
                                Some(x) => PrivateKeyDer::Sec1(x),
                                None => {
                                    return Err(anyhow!(
                                        "no private key found: expected a PKCS#8, PKCS#1 or SEC1 key"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        };

        #[cfg(feature = "rustls-tls-aws-lc")]
        let provider = rustls::crypto::aws_lc_rs::default_provider().into();
        #[cfg(not(feature = "rustls-tls-aws-lc"))]
        let provider = rustls::crypto::ring::default_provider().into();

        let mut crypto = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert, key)?;
        for alpn in alpns {
            crypto.alpn_protocols.push(alpn.as_bytes().to_vec());
        }
        // Resumption. A resumed handshake skips the certificate signature,
        // which dominates handshake cost (an RSA-2048 signature is ~1.5 ms of
        // CPU on a small VM). rustls only keeps 256 sessions by default; a
        // server with thousands of clients needs far more, plus stateless
        // tickets for clients whose cache entry was evicted.
        crypto.session_storage = rustls::server::ServerSessionMemoryCache::new(
            *crate::option::QUIC_SERVER_SESSION_CACHE_SIZE,
        );
        #[cfg(feature = "rustls-tls-aws-lc")]
        let ticketer = rustls::crypto::aws_lc_rs::Ticketer::new();
        #[cfg(not(feature = "rustls-tls-aws-lc"))]
        let ticketer = rustls::crypto::ring::Ticketer::new();
        match ticketer {
            Ok(t) => crypto.ticketer = t,
            Err(e) => warn!("quic: session tickets disabled: {}", e),
        }

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(crypto).unwrap(),
        ));
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
            *crate::option::QUIC_MAX_CONCURRENT_BIDI_STREAMS,
        ));
        transport_config.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
            crate::option::get_env_var_or("QUIC_SERVER_MAX_IDLE_TIMEOUT_MS", 120_000),
        ))));
        // 0 means off. quinn takes `Some(Duration::ZERO)` literally and pings
        // again as soon as the previous ping is sent, so passing the default
        // through turned every connection into a stream of PINGs that also
        // kept abandoned connections from ever idling out.
        let keep_alive: u64 =
            crate::option::get_env_var_or("QUIC_SERVER_KEEP_ALIVE_INTERVAL_MS", 0);
        transport_config
            .keep_alive_interval((keep_alive > 0).then(|| Duration::from_millis(keep_alive)));
        transport_config
            .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        // quinn's windows suit one fast peer: a 10 MB send buffer and an
        // unbounded receive window per connection. A server multiplies them
        // by every connected client, and slow clients keep the send buffer
        // full, so bound both.
        transport_config.send_window(*crate::option::QUIC_SERVER_SEND_WINDOW);
        transport_config.receive_window(
            quinn::VarInt::from_u64(*crate::option::QUIC_SERVER_RECEIVE_WINDOW)
                .unwrap_or(quinn::VarInt::MAX),
        );
        transport_config.stream_receive_window(
            quinn::VarInt::from_u64(*crate::option::QUIC_SERVER_STREAM_RECEIVE_WINDOW)
                .unwrap_or(quinn::VarInt::MAX),
        );
        server_config.transport_config(Arc::new(transport_config));

        Ok(Self { server_config })
    }
}

/// Counts a handshake in progress for as long as it lives.
struct HandshakeGuard(Arc<AtomicUsize>);

impl HandshakeGuard {
    fn new(count: Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count)
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_conn(
    stream_tx: Sender<(SocketAddr, (SendStream, RecvStream))>,
    remote_addr: SocketAddr,
    conn: quinn::Connecting,
    handshake: HandshakeGuard,
) -> Result<()> {
    let (conn, established) = conn
        .into_0rtt()
        .map_err(|_| anyhow!("convert 0rtt failed"))?;
    // Streams are accepted as 0.5-RTT data, before the handshake is done, so
    // count the handshake until it actually completes or fails.
    tokio::spawn(async move {
        let _ = timeout(Duration::from_secs(10), established).await;
        drop(handshake);
    });
    let send_timeout = Duration::from_secs(*crate::option::QUIC_ACCEPT_QUEUE_TIMEOUT);
    trace!("quic handling connection from {}", remote_addr);
    loop {
        let s = conn.accept_bi().await?;
        trace!("quic accepted stream from {}", remote_addr);
        if stream_tx.capacity() == 0 {
            warn!("quic accept channel full");
        }
        match timeout(send_timeout, stream_tx.send((remote_addr, s))).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Ok(()),
            Err(_) => {
                return Err(anyhow!(
                    "quic accept queue remained full for {:?}, dropping connection",
                    send_timeout
                ));
            }
        }
    }
}

#[async_trait]
impl InboundDatagramHandler for Handler {
    async fn handle<'a>(&'a self, socket: AnyInboundDatagram) -> io::Result<AnyInboundTransport> {
        tracing::trace!("handling inbound datagram");
        let (stream_tx, stream_rx) = channel(*crate::option::QUIC_ACCEPT_CHANNEL_SIZE);
        let socket = socket.into_std()?;
        super::super::set_socket_buffers(&socket);
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(self.server_config.clone()),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(quic_err)?;
        let handshakes = Arc::new(AtomicUsize::new(0));
        let max_handshakes = *crate::option::QUIC_SERVER_MAX_HANDSHAKES;
        let retry_threshold = *crate::option::QUIC_SERVER_RETRY_THRESHOLD;
        let max_connections = *crate::option::QUIC_SERVER_MAX_CONNECTIONS;
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                // Admission control. Every accepted handshake costs a
                // signature; once they queue up, all of them finish late,
                // clients time out and reconnect, and the load feeds itself.
                // Refusing the excess keeps the handshakes in progress fast.
                let in_flight = handshakes.load(Ordering::Relaxed);
                if in_flight >= max_handshakes || endpoint.open_connections() >= max_connections {
                    debug!(
                        "quic: refusing {} ({} handshakes, {} connections)",
                        incoming.remote_address(),
                        in_flight,
                        endpoint.open_connections()
                    );
                    incoming.refuse();
                    continue;
                }
                if retry_threshold > 0
                    && in_flight >= retry_threshold
                    && !incoming.remote_address_validated()
                    && incoming.may_retry()
                {
                    // A Retry costs one packet and proves the address before
                    // any cryptography is spent on it.
                    if let Err(e) = incoming.retry() {
                        e.into_incoming().ignore();
                    }
                    continue;
                }
                let guard = HandshakeGuard::new(handshakes.clone());
                let stream_tx_c = stream_tx.clone();
                tokio::spawn(async move {
                    let remote_addr = incoming.remote_address();
                    match incoming.accept() {
                        Ok(connecting) => {
                            if let Err(e) =
                                handle_conn(stream_tx_c, remote_addr, connecting, guard).await
                            {
                                debug!(
                                    "handle quic connection from {} failed: {}",
                                    &remote_addr, e
                                );
                            }
                        }
                        Err(e) => {
                            debug!("accept quic connection from {} failed: {}", &remote_addr, e);
                        }
                    }
                });
            }
        });
        Ok(InboundTransport::Incoming(Box::new(Incoming { stream_rx })))
    }
}
