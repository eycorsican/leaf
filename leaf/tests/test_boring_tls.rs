//! The BoringSSL backend (`boring-tls`) end to end: leaf instances started
//! from a conf or JSON, with TLS done by BoringSSL on both sides.

#![cfg(all(
    feature = "boring-tls",
    feature = "base64",
    feature = "config-conf",
    feature = "config-json",
    feature = "inbound-socks",
    feature = "outbound-socks",
    feature = "inbound-tls",
    feature = "outbound-tls",
    feature = "inbound-trojan",
    feature = "outbound-trojan",
    feature = "inbound-chain",
    feature = "outbound-chain",
    feature = "outbound-direct",
))]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use boring::hpke::HpkeKey;
use boring::pkey::PKey;
use boring::ssl::{NameType, SslAcceptor, SslEchKeys, SslMethod};
use boring::x509::X509;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

const T: Duration = Duration::from_secs(10);

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A trojan-over-TLS server: chain(tls, trojan) inbound, direct outbound.
fn tls_trojan_server(port: u16, cert_pem: &str, key_pem: &str) -> String {
    format!(
        r#"{{
  "inbounds": [
    {{ "protocol": "chain", "address": "127.0.0.1", "port": {port}, "settings": {{ "actors": ["tls", "trojan"] }} }},
    {{ "protocol": "tls", "tag": "tls", "settings": {{ "certificate": {cert}, "certificateKey": {key} }} }},
    {{ "protocol": "trojan", "tag": "trojan", "settings": {{ "passwords": ["pw"] }} }}
  ],
  "outbounds": [ {{ "protocol": "direct" }} ]
}}"#,
        cert = json_string(cert_pem),
        key = json_string(key_pem),
    )
}

/// TCP and UDP through a SOCKS inbound and trojan over TLS to a second leaf,
/// the client from a conf (`tls-cert`) and from JSON (`certificate`).
#[test]
fn tls_trojan_between_two_leafs() -> anyhow::Result<()> {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let (cert_pem, key_pem) = (cert.pem(), key_pair.serialize_pem());

    let (socks, server) = (free_port(), free_port());
    let client = format!(
        "[General]\nsocks-interface = 127.0.0.1\nsocks-port = {socks}\n\n\
         [Certificate.test]\n{cert_pem}\n\
         [Proxy]\nTls = trojan, 127.0.0.1, {server}, password=pw, sni=localhost, tls=true, tls-cert=test\n\n\
         [Rule]\nFINAL, Tls\n"
    );
    common::test_configs(
        vec![client, tls_trojan_server(server, &cert_pem, &key_pem)],
        "127.0.0.1",
        socks,
    )?;

    let (socks, server) = (free_port(), free_port());
    let client = format!(
        r#"{{
  "inbounds": [ {{ "protocol": "socks", "address": "127.0.0.1", "port": {socks} }} ],
  "outbounds": [
    {{ "protocol": "chain", "settings": {{ "actors": ["tls", "trojan"] }} }},
    {{ "protocol": "tls", "tag": "tls", "settings": {{ "serverName": "localhost", "certificate": {cert} }} }},
    {{ "protocol": "trojan", "tag": "trojan", "settings": {{ "address": "127.0.0.1", "port": {server}, "password": "pw" }} }}
  ]
}}"#,
        cert = json_string(&cert_pem),
    );
    common::test_configs(
        vec![client, tls_trojan_server(server, &cert_pem, &key_pem)],
        "127.0.0.1",
        socks,
    )
}

const INNER: &str = "secret.example";
const PUBLIC: &str = "public.example";

/// A fresh X25519 ECH key and its ECHConfig, both made by BoringSSL.
struct EchKey {
    config: Vec<u8>,
    private: Vec<u8>,
}

impl EchKey {
    fn new(config_id: u8) -> Self {
        let name = std::ffi::CString::new(PUBLIC).unwrap();
        // Safe: pointers checked, freed once, buffers sized as required.
        unsafe {
            let key = boring_sys::EVP_HPKE_KEY_new();
            assert!(!key.is_null());
            assert_eq!(
                boring_sys::EVP_HPKE_KEY_generate(key, boring_sys::EVP_hpke_x25519_hkdf_sha256()),
                1
            );
            let mut private = vec![0u8; boring_sys::EVP_HPKE_MAX_PRIVATE_KEY_LENGTH as usize];
            let mut len = 0usize;
            assert_eq!(
                boring_sys::EVP_HPKE_KEY_private_key(
                    key,
                    private.as_mut_ptr(),
                    &mut len,
                    private.len()
                ),
                1
            );
            private.truncate(len);
            let (mut out, mut out_len) = (std::ptr::null_mut::<u8>(), 0usize);
            let ok = boring_sys::SSL_marshal_ech_config(
                &mut out,
                &mut out_len,
                config_id,
                key,
                name.as_ptr(),
                0,
            );
            boring_sys::EVP_HPKE_KEY_free(key);
            assert_eq!(ok, 1);
            let config = std::slice::from_raw_parts(out, out_len).to_vec();
            boring_sys::OPENSSL_free(out.cast());
            Self { config, private }
        }
    }

    /// The ECHConfigList as a conf value: URL-safe base64 without padding
    /// (a conf proxy line cannot hold `=` in a value).
    fn conf_value(&self) -> String {
        let mut list = (self.config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&self.config);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(list)
    }
}

/// What the TLS server saw of one handshake and the client's first bytes.
#[derive(Debug)]
struct Seen {
    sni: Option<String>,
    ech_accepted: bool,
    client_hello: Vec<u8>,
}

/// A TLS server on BoringSSL with `key` for ECH; each connection's plaintext
/// goes to `upstream`. Sends None for a failed handshake.
async fn ech_tls_server(
    key: &EchKey,
    cert_pem: &str,
    key_pem: &str,
    upstream: SocketAddr,
) -> (SocketAddr, mpsc::UnboundedReceiver<Option<Seen>>) {
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    b.set_certificate(&X509::from_pem(cert_pem.as_bytes()).unwrap())
        .unwrap();
    b.set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
        .unwrap();
    let mut keys = SslEchKeys::builder().unwrap();
    keys.add_key(
        true,
        &key.config,
        HpkeKey::dhkem_p256_sha256(&key.private).unwrap(),
    )
    .unwrap();
    b.set_ech_keys(&keys.build()).unwrap();
    let acceptor = std::sync::Arc::new(b.build());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                // The ClientHello as it arrived (peeked, not consumed).
                let mut hello = vec![0u8; 4096];
                let n = timeout(Duration::from_secs(5), tcp.peek(&mut hello))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(0);
                hello.truncate(n);
                match tokio_boring::accept(&acceptor, tcp).await {
                    Ok(mut tls) => {
                        let _ = tx.send(Some(Seen {
                            sni: tls
                                .ssl()
                                .servername(NameType::HOST_NAME)
                                .map(str::to_string),
                            ech_accepted: tls.ssl().ech_accepted(),
                            client_hello: hello,
                        }));
                        let mut up = TcpStream::connect(upstream).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
                    }
                    Err(_) => {
                        let _ = tx.send(None);
                    }
                }
            });
        }
    });
    (addr, rx)
}

async fn wait_listening(addr: SocketAddr) {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{addr} not listening");
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

fn ech_client_conf(socks: u16, server: SocketAddr, cert_pem: &str, ech: &str) -> String {
    format!(
        "[General]\nsocks-interface = 127.0.0.1\nsocks-port = {socks}\n\n\
         [Certificate.test]\n{cert_pem}\n\
         [Proxy]\nTls = trojan, 127.0.0.1, {}, password=pw, sni={INNER}, tls=true, tls-cert=test, \
         tls-ech=true, tls-ech-disable-dns-lookup=true, tls-ech-config-list={ech}\n\n\
         [Rule]\nFINAL, Tls\n",
        server.port()
    )
}

/// SOCKS5 CONNECT to 127.0.0.1:`port` with `payload` sent right behind the
/// request; returns everything that came back (replies and data).
async fn socks_exchange(proxy: SocketAddr, port: u16, payload: &[u8], want: usize) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let mut req = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
    req.extend(port.to_be_bytes());
    req.extend(payload);
    let _ = s.write_all(&req).await;
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    let _ = timeout(T, async {
        while answer.len() < want {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => answer.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    answer
}

/// Shuts the leaf instances down when dropped, also on a failed assertion:
/// the runtime they run on waits for them when it is dropped.
struct Leafs(Vec<leaf::RuntimeId>);

impl Drop for Leafs {
    fn drop(&mut self) {
        for id in &self.0 {
            leaf::shutdown(*id);
        }
    }
}

/// Client ECH from a conf: `tls-ech=true` with a fixed `tls-ech-config-list`
/// (DNS lookup off) reaches a BoringSSL server holding the ECH key, and
/// through it a trojan leaf and an echo. The server accepts ECH and sees the
/// inner name; on the wire the ClientHello carries only the public name. A
/// stale config (the server has another key) gets nothing through.
#[test]
fn tls_outbound_ech_from_a_conf() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![INNER.to_string(), PUBLIC.to_string()]).unwrap();
    let (cert_pem, key_pem) = (cert.pem(), key_pair.serialize_pem());
    let (echo, echo_fut) = rt
        .block_on(common::run_tcp_echo_server("127.0.0.1:0"))
        .unwrap();
    rt.spawn(echo_fut);

    let trojan_port = free_port();
    let trojan: SocketAddr = format!("127.0.0.1:{trojan_port}").parse().unwrap();
    let key = EchKey::new(5);
    let stale = EchKey::new(5);
    let (server, mut seen) = rt.block_on(ech_tls_server(&key, &cert_pem, &key_pem, trojan));
    let (good_socks, stale_socks) = (free_port(), free_port());
    let _leafs = Leafs(
        common::run_leaf_instances(
        &rt,
        vec![
            format!(
                r#"{{ "inbounds": [ {{ "protocol": "trojan", "address": "127.0.0.1", "port": {trojan_port}, "settings": {{ "passwords": ["pw"] }} }} ],
                     "outbounds": [ {{ "protocol": "direct" }} ] }}"#
            ),
            ech_client_conf(good_socks, server, &cert_pem, &key.conf_value()),
            ech_client_conf(stale_socks, server, &cert_pem, &stale.conf_value()),
        ],
        )
        .unwrap(),
    );

    rt.block_on(async {
        let good: SocketAddr = format!("127.0.0.1:{good_socks}").parse().unwrap();
        let stale: SocketAddr = format!("127.0.0.1:{stale_socks}").parse().unwrap();
        for addr in [trojan, good, stale] {
            wait_listening(addr).await;
        }

        // With the server's config: echoed, ECH accepted, inner name hidden.
        let data: Vec<u8> = (0..64 * 1024u32).map(|i| (i * 7 + 3) as u8).collect();
        let answer = socks_exchange(good, echo.port(), &data, 12 + data.len()).await;
        assert!(answer.len() >= 12, "no SOCKS reply");
        assert!(answer[12..] == data[..], "echo through ECH");
        let s = timeout(T, seen.recv())
            .await
            .unwrap()
            .unwrap()
            .expect("handshake");
        assert!(s.ech_accepted, "ECH accepted");
        assert_eq!(s.sni.as_deref(), Some(INNER), "inner name");
        assert!(
            contains(&s.client_hello, PUBLIC),
            "outer SNI is the public name"
        );
        assert!(
            !contains(&s.client_hello, INNER),
            "inner name not in the clear"
        );

        // A stale config: the server rejects ECH and nothing gets through
        // (no plaintext fallback).
        let answer = socks_exchange(stale, echo.port(), b"hello", 17).await;
        assert!(
            !contains(&answer, "hello"),
            "echo through a rejected ECH handshake"
        );
        while let Ok(Some(s)) = timeout(Duration::from_secs(1), seen.recv()).await {
            if let Some(s) = s {
                assert!(!s.ech_accepted);
                assert_ne!(s.sni.as_deref(), Some(INNER));
            }
        }
    });
}
