use std::env;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::AtomicBool;

use lazy_static::lazy_static;

// Gets an environment variable by a key and parses as type `T` or returns
// the provided default value.
pub fn get_env_var_or<T>(key: &str, default: T) -> T
where
    T: FromStr,
{
    if let Ok(v) = env::var(key) {
        if let Ok(v) = v.parse::<T>() {
            return v;
        }
    }
    default
}

/// Reads a boolean option, accepting the spellings people actually use.
///
/// `bool::from_str` takes `true` and `false` and nothing else, so a `FOO=1`
/// reads as the default and says nothing about it. An option that is silently
/// ignored is worse than one that is missing.
pub fn get_env_bool(key: &str, default: bool) -> bool {
    match env::var(key) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

fn get_env_var_or_else<T, F>(key: &str, f: F) -> T
where
    T: FromStr,
    F: FnOnce() -> T,
{
    if let Ok(v) = env::var(key) {
        if let Ok(v) = v.parse::<T>() {
            return v;
        }
    }
    f()
}

#[cfg(target_os = "ios")]
lazy_static! {
    /// Maximum number of proxy outbound TCP connections allowed at the same time.
    pub static ref ENDPOINT_TCP_CONCURRENCY: usize = {
        get_env_var_or("ENDPOINT_TCP_CONCURRENCY", 45)
    };

    /// Maximum number of direct outbound TCP connections allowed at the same time.
    pub static ref DIRECT_TCP_CONCURRENCY: usize = {
        get_env_var_or("DIRECT_TCP_CONCURRENCY", 64)
    };

    /// DNS cache size in the built-in DNS client.
    pub static ref DNS_CACHE_SIZE: usize = {
        get_env_var_or("DNS_CACHE_SIZE", 64)
    };

    /// Relay buffer for each direction of a TCP connection, in KiB, held only
    /// while the direction has data to move. Smaller on iOS, where a network
    /// extension has a hard memory limit and each busy connection holds two of
    /// these: about 3.4 MiB at the connection limits above.
    pub static ref LINK_BUFFER_SIZE: usize = {
        get_env_var_or("LINK_BUFFER_SIZE", 16)
    };

    /// What the relay buffer of a direction grows to after 512 KiB, in KiB.
    /// Here it does not grow.
    pub static ref LINK_BULK_BUFFER_SIZE: usize = {
        get_env_var_or("LINK_BULK_BUFFER_SIZE", 16)
    };

    /// Receive buffer for a UDP datagram, in KiB. A datagram larger than this
    /// is truncated; small on iOS for the same reason as LINK_BUFFER_SIZE.
    pub static ref DATAGRAM_BUFFER_SIZE: usize = {
        get_env_var_or("DATAGRAM_BUFFER_SIZE", 2)
    };

    /// How many idle connections a plugin outbound keeps for later sessions,
    /// when its protocol can reuse them. `0` keeps none.
    pub static ref PLUGIN_IDLE_CONNECTIONS: usize = {
        get_env_var_or("PLUGIN_IDLE_CONNECTIONS", 8)
    };
}

#[cfg(not(target_os = "ios"))]
lazy_static! {
    /// Maximum number of proxy outbound TCP connections allowed at the same time.
    pub static ref ENDPOINT_TCP_CONCURRENCY: usize = {
        get_env_var_or("ENDPOINT_TCP_CONCURRENCY", 1024)
    };

    /// Maximum number of direct outbound TCP connections allowed at the same time.
    pub static ref DIRECT_TCP_CONCURRENCY: usize = {
        get_env_var_or("DIRECT_TCP_CONCURRENCY", 1024)
    };

    /// DNS cache size in the built-in DNS client.
    pub static ref DNS_CACHE_SIZE: usize = {
        get_env_var_or("DNS_CACHE_SIZE", 512)
    };

    /// Relay buffer for each direction of a TCP connection, in KiB. Large
    /// enough that a bulk transfer is not paced by it: at 2 KiB a loopback
    /// relay spends most of its time in send and receive calls and carries
    /// about a third of what it does at 32.
    pub static ref LINK_BUFFER_SIZE: usize = {
        get_env_var_or("LINK_BUFFER_SIZE", 32)
    };

    /// What the relay buffer of a direction grows to after 512 KiB, in KiB.
    /// No growth if it is not above LINK_BUFFER_SIZE.
    pub static ref LINK_BULK_BUFFER_SIZE: usize = {
        get_env_var_or("LINK_BULK_BUFFER_SIZE", 64)
    };

    /// Receive buffer for a UDP datagram, in KiB. 64 holds the largest
    /// datagram there is, so nothing is truncated.
    pub static ref DATAGRAM_BUFFER_SIZE: usize = {
        get_env_var_or("DATAGRAM_BUFFER_SIZE", 64)
    };

    /// How many idle connections a plugin outbound keeps for later sessions,
    /// when its protocol can reuse them. `0` keeps none.
    pub static ref PLUGIN_IDLE_CONNECTIONS: usize = {
        get_env_var_or("PLUGIN_IDLE_CONNECTIONS", 32)
    };
}

lazy_static! {
    /// Maximum number of recent connections stored in StatManager.
    pub static ref MAX_RECENT_CONNECTIONS: usize = {
        get_env_var_or("MAX_RECENT_CONNECTIONS", 0)
    };

    /// Track per-host activity (sessions, traffic, destination IPs and ports)
    /// and a ring of recent session-start events, as reported by
    /// `leaf_get_host_stats` / `leaf_get_host_events`. Meant for clients; off by
    /// default so servers don't pay for it.
    pub static ref HOST_STATS: bool = {
        get_env_bool("HOST_STATS", false)
    };

    pub static ref HTTP_USER_AGENT: String = {
        get_env_var_or_else(
            "HTTP_USER_AGENT",
            || get_env_var_or("USER_AGENT", "".to_string()), // legacy support
        )
    };

    // The purpose is not to propagate the header, but to extract the forwarded
    // source IP. Expects only comma separated IP list and only the first IP is
    // taken as the forwarded source. Having this value customizable would benefit
    // in case you don't trust the X-Forwarded-For header but there is another header
    // which you can trust, for example the CF-Connecting-IP provided by Cloudflare.
    pub static ref HTTP_FORWARDED_HEADER: String = {
        get_env_var_or("HTTP_FORWARDED_HEADER", "X-Forwarded-For".to_string())
    };

    pub static ref LOG_CONSOLE_OUT: bool = {
        get_env_var_or("LOG_CONSOLE_OUT", false)
    };

    /// Turn on TLS SNI sniffing, the sniffed SNI would override the original
    /// destination address, by default the sniffing would perform only on
    /// connections with destination port 443, set also TLS_DOMAIN_SNIFFING_ALL
    /// to make the sniffing work on all connections.
    pub static ref TLS_DOMAIN_SNIFFING: AtomicBool = {
        let v: bool = get_env_var_or_else(
            "TLS_DOMAIN_SNIFFING",
            || get_env_var_or("DOMAIN_SNIFFING", false), // deprecated env var
        );
        AtomicBool::new(v)
    };

    /// Turn on TLS SNI sniffing for all TCP connections, this may slow down the
    /// connections a little bit, depending on whether the sniff can make an early
    /// return.
    pub static ref TLS_DOMAIN_SNIFFING_ALL: AtomicBool = {
        let v: bool = get_env_var_or("TLS_DOMAIN_SNIFFING_ALL", false);
        AtomicBool::new(v)
    };

    /// Turn on HTTP host sniffing, by default only perform on connections with
    /// destination port 80.
    pub static ref HTTP_DOMAIN_SNIFFING: AtomicBool = {
        let v: bool = get_env_var_or("HTTP_DOMAIN_SNIFFING", false);
        AtomicBool::new(v)
    };

    /// Turn on HTTP host sniffing for all TCP connections, this may slow down the
    /// connections a little bit, depending on whether the sniff can make an early
    /// return.
    pub static ref HTTP_DOMAIN_SNIFFING_ALL: AtomicBool = {
        let v: bool = get_env_var_or("HTTP_DOMAIN_SNIFFING_ALL", false);
        AtomicBool::new(v)
    };

    /// Override the original destination with the sniffed domain.
    pub static ref DOMAIN_OVERRIDE: AtomicBool = {
        let v: bool = get_env_var_or("DOMAIN_OVERRIDE", false);
        AtomicBool::new(v)
    };

    /// Turn on DNS sniffing, if the destination is an IP, we try to find the
    /// domain from the DNS cache.
    pub static ref DNS_DOMAIN_SNIFFING: AtomicBool = {
        let v: bool = get_env_var_or("DNS_DOMAIN_SNIFFING", false);
        AtomicBool::new(v)
    };

    /// Uplink timeout after downlink EOF.
    pub static ref TCP_UPLINK_TIMEOUT: u64 = {
        get_env_var_or("TCP_UPLINK_TIMEOUT", 10)
    };

    /// Downlink timeout after uplink EOF.
    pub static ref TCP_DOWNLINK_TIMEOUT: u64 = {
        get_env_var_or("TCP_DOWNLINK_TIMEOUT", 10)
    };

    /// Whether an outbound that sends a request header -- shadowsocks,
    /// trojan, a plugin proxy -- waits briefly for the application's first
    /// bytes so that the two go out together. Off sends the header at once:
    /// a server that speaks first is answered 10 ms sooner, and the header
    /// goes out as a packet of its own.
    pub static ref TCP_FIRST_PAYLOAD_WAIT: bool = {
        get_env_bool("TCP_FIRST_PAYLOAD_WAIT", true)
    };

    /// Seconds a plugin stream engine may go without making progress while it
    /// finishes sending after the local side closed -- completing a handshake,
    /// encoding what the application wrote last. `0` for no limit.
    pub static ref PLUGIN_APP_CLOSE_TIMEOUT: u64 = {
        get_env_var_or("PLUGIN_APP_CLOSE_TIMEOUT", 30)
    };

    /// Seconds a plugin outbound keeps an idle connection. `0` keeps none.
    pub static ref PLUGIN_IDLE_TIMEOUT: u64 = {
        get_env_var_or("PLUGIN_IDLE_TIMEOUT", 30)
    };

    /// Whether to abort inbound TCP connections instead of closing them
    /// gracefully.
    ///
    /// With this on, every accepted socket gets `SO_LINGER = 0`, so closing it
    /// sends a reset: no TIME_WAIT, nothing left waiting on a peer that has
    /// gone away, and the socket reclaimed at once. It also discards whatever
    /// is still queued for that peer, which is why it is off by default. A
    /// response whose end is marked by the close itself -- HTTP/1.0, a body
    /// with no length, anything read to EOF -- can be truncated, and a peer
    /// that has received every byte but not yet read them can still see the
    /// transfer fail.
    ///
    /// The reclaim is only ever paid for on the paths where leaf closes first,
    /// which are the idle timeouts and the error teardowns. When the peer
    /// closes first, leaf is the passive closer and has no TIME_WAIT to avoid.
    /// So turn this on where a device cannot afford the sockets, not as a
    /// matter of course.
    pub static ref TCP_INBOUND_ABORT_ON_CLOSE: bool = {
        get_env_bool("TCP_INBOUND_ABORT_ON_CLOSE", false)
    };

    /// Whether a websocket transport tells the far end when its side of the
    /// conversation has ended.
    ///
    /// A client that has finished sending says so by closing its write side
    /// and going on reading, and plenty of protocols end a request that way
    /// and no other. WebSocket has no half-close: the nearest thing is a Close
    /// frame, which RFC 6455 defines as the start of closing the whole
    /// connection. leaf's own websocket transport reads a Close frame as the
    /// end of the peer's side alone and keeps carrying the other direction, so
    /// between two leaf nodes a Close frame is exactly the missing signal.
    ///
    /// Against anything else it may not be. A strict peer answers a Close
    /// frame with its own and closes, which would cut off a reply that is
    /// still coming -- and that reply arrives today, because leaf sends
    /// nothing and lets the session run on until its downlink grace expires.
    /// Turning a working session into a broken one is worse than a request
    /// whose end never arrives, so this is off unless a deployment knows what
    /// is at the other end.
    ///
    /// With it off, a request that ends in a half-close is never signalled
    /// over a websocket transport at all: the far end learns only when the
    /// connection itself goes away.
    pub static ref WS_HALF_CLOSE: bool = {
        get_env_bool("WS_HALF_CLOSE", false)
    };

    pub static ref UDP_UPLINK_CHANNEL_SIZE: usize = {
        get_env_var_or("UDP_UPLINK_CHANNEL_SIZE", 256)
    };

    pub static ref UDP_DOWNLINK_CHANNEL_SIZE: usize = {
        get_env_var_or("UDP_DOWNLINK_CHANNEL_SIZE", 256)
    };

    pub static ref QUIC_ACCEPT_CHANNEL_SIZE: usize = {
        get_env_var_or("QUIC_ACCEPT_CHANNEL_SIZE", 1024)
    };

    pub static ref INCOMING_ACCEPT_CONCURRENCY: usize = {
        get_env_var_or("INCOMING_ACCEPT_CONCURRENCY", 256)
    };

    pub static ref QUIC_MAX_CONCURRENT_BIDI_STREAMS: u32 = {
        get_env_var_or("QUIC_MAX_CONCURRENT_BIDI_STREAMS", 1024)
    };

    pub static ref QUIC_MAX_IDLE_TIMEOUT_MS: u32 = {
        get_env_var_or("QUIC_MAX_IDLE_TIMEOUT_MS", 15_000)
    };

    pub static ref QUIC_KEEP_ALIVE_INTERVAL_MS: u64 = {
        get_env_var_or("QUIC_KEEP_ALIVE_INTERVAL_MS", 3_000)
    };

    pub static ref QUIC_ACCEPT_QUEUE_TIMEOUT: u64 = {
        get_env_var_or("QUIC_ACCEPT_QUEUE_TIMEOUT", 5)
    };

    pub static ref AMUX_ACCEPT_CHANNEL_SIZE: usize = {
        get_env_var_or("AMUX_ACCEPT_CHANNEL_SIZE", 1024)
    };

    pub static ref AMUX_STREAM_CHANNEL_SIZE: usize = {
        get_env_var_or("AMUX_STREAM_CHANNEL_SIZE", 16)
    };

    pub static ref AMUX_FRAME_CHANNEL_SIZE: usize = {
        get_env_var_or("AMUX_FRAME_CHANNEL_SIZE", 32)
    };

    /// The timeout for an accepted inbound TCP connection to finish the proxy
    /// protocol handshake.
    pub static ref INBOUND_ACCEPT_TIMEOUT: u64 = {
        get_env_var_or("INBOUND_ACCEPT_TIMEOUT", 60)
    };

    pub static ref OUTBOUND_DIAL_TIMEOUT: u64 = {
        get_env_var_or("OUTBOUND_DIAL_TIMEOUT", 8)
    };

    /// Seconds an outbound's protocol handshake may take once its connection
    /// is up, `0` for no limit. Without one, a server that accepts and never
    /// answers holds the session, and every plugin instance in its chain, for
    /// as long as the server stays up.
    pub static ref OUTBOUND_HANDSHAKE_TIMEOUT: u64 = {
        get_env_var_or("OUTBOUND_HANDSHAKE_TIMEOUT", 30)
    };

    pub static ref OUTBOUND_DIAL_ORDER: crate::proxy::DialOrder = {
        match get_env_var_or("OUTBOUND_DIAL_ORDER", "ordered".to_string()).as_str() {
            "random" => crate::proxy::DialOrder::Random,
            "partial-random" => crate::proxy::DialOrder::PartialRandom,
            _ => crate::proxy::DialOrder::Ordered,
        }
    };

    /// Maximum outbound dial concurrency.
    pub static ref OUTBOUND_DIAL_CONCURRENCY: usize = {
        get_env_var_or("OUTBOUND_DIAL_CONCURRENCY", 1)
    };

    pub static ref ASSET_LOCATION: String = {
        get_env_var_or_else("ASSET_LOCATION", || {
            let mut file = std::env::current_exe().unwrap();
            file.pop();
            file.to_str().unwrap().to_string()
        })
    };

    pub static ref CACHE_LOCATION: String = {
        get_env_var_or("CACHE_LOCATION", "".to_string())
    };

    pub static ref API_LISTEN: String = {
        get_env_var_or("API_LISTEN", "".to_string())
    };

    pub static ref ENABLE_IPV6: bool = {
        get_env_var_or("ENABLE_IPV6", false)
    };

    pub static ref PREFER_IPV6: bool = {
        get_env_var_or("PREFER_IPV6", false)
    };

    pub static ref UNSPECIFIED_BIND_ADDR: SocketAddr = {
        get_env_var_or_else("UNSPECIFIED_BIND_ADDR", || {
            if *ENABLE_IPV6 {
                "[::]:0".to_string().parse().unwrap()
            } else {
                "0.0.0.0:0".to_string().parse().unwrap()
            }
        })
    };

    pub static ref OUTBOUND_BINDS: Vec<crate::proxy::OutboundBind> = {
        let binds = get_env_var_or("OUTBOUND_INTERFACE", "".to_string());
        if binds.is_empty() {
            return Vec::new();
        }
        let mut outbound_binds = Vec::new();
        for item in binds.split(',').map(str::trim) {
            if let Ok(addr) = crate::common::net::parse_bind_addr(item) {
                outbound_binds.push(crate::proxy::OutboundBind::Ip(addr));
            } else {
                outbound_binds.push(crate::proxy::OutboundBind::Interface(item.to_owned()));
            }
        }
        outbound_binds
    };

    /// Sets the RPC service endpoint for protecting outbound sockets on Android to
    /// avoid infinite loop. The `path` is treated as a Unix domain socket endpoint.
    /// The RPC service simply listens for incoming connections, reads an int32 on
    /// each connection, treats it as the file descriptor to protect, writes back 0
    /// on success.
    pub static ref SOCKET_PROTECT_PATH: String = {
        get_env_var_or("SOCKET_PROTECT_PATH", "".to_string())
    };

    pub static ref SOCKET_PROTECT_SERVER: Option<SocketAddr> = {
        get_env_var_or("SOCKET_PROTECT_SERVER", "".to_string()).parse().ok()
    };

    pub static ref GATEWAY_MODE: bool = {
        get_env_var_or("GATEWAY_MODE", false)
    };

    /// UDP session timeout. A UDP session shall be terminated if there are no
    /// activities in this period. The timeouts are observed only when a check
    /// is happened.
    pub static ref UDP_SESSION_TIMEOUT: u64 = {
        get_env_var_or("UDP_SESSION_TIMEOUT", 30)
    };

    /// UDP session timeout check interval. The interval to check for UDP session
    /// timeouts.
    pub static ref UDP_SESSION_TIMEOUT_CHECK_INTERVAL: u64 = {
        get_env_var_or("UDP_SESSION_TIMEOUT_CHECK_INTERVAL", 10)
    };

    /// Maximum retries for a specific DNS query for the built-in DNS client.
    pub static ref MAX_DNS_RETRIES: usize = {
        get_env_var_or("MAX_DNS_RETRIES", 4)
    };

    /// Timeout for a DNS query for the built-in DNS client.
    pub static ref DNS_TIMEOUT: u64 = {
        get_env_var_or("DNS_TIMEOUT", 4)
    };

    pub static ref DNS_SERVER_RESELECT_INTERVAL_SECS: u64 = {
        get_env_var_or("DNS_SERVER_RESELECT_INTERVAL_SECS", 30)
    };

    pub static ref DNS_SERVER_SLOW_RESPONSE_MS: u64 = {
        get_env_var_or("DNS_SERVER_SLOW_RESPONSE_MS", 800)
    };

    pub static ref DNS_SERVER_SWITCH_THRESHOLD: usize = {
        get_env_var_or("DNS_SERVER_SWITCH_THRESHOLD", 3)
    };

    pub static ref DNS_SERVER_FALLBACK_CONCURRENCY: usize = {
        get_env_var_or("DNS_SERVER_FALLBACK_CONCURRENCY", 1)
    };

    pub static ref DNS_DUALSTACK_DELAY_MS: u64 = {
        get_env_var_or("DNS_DUALSTACK_DELAY_MS", 250)
    };

    pub static ref DEFAULT_TUN_NAME: String = {
        get_env_var_or("DEFAULT_TUN_NAME", "utun233".to_string())
    };

    pub static ref DEFAULT_TUN_IPV4_ADDR: String = {
        #[cfg(windows)]
        {
            get_env_var_or("DEFAULT_TUN_IPV4_ADDR", "10.7.7.2".to_string())
        }
        #[cfg(not(windows))]
        {
            get_env_var_or("DEFAULT_TUN_IPV4_ADDR", "192.168.233.2".to_string())
        }
    };

    pub static ref DEFAULT_TUN_IPV4_GW: String = {
        #[cfg(windows)]
        {
            get_env_var_or("DEFAULT_TUN_IPV4_GW", "10.7.7.1".to_string())
        }
        #[cfg(not(windows))]
        {
            get_env_var_or("DEFAULT_TUN_IPV4_GW", "192.168.233.1".to_string())
        }
    };

    pub static ref DEFAULT_TUN_IPV4_MASK: String = {
        get_env_var_or("DEFAULT_TUN_IPV4_MASK", "255.255.255.0".to_string())
    };

    pub static ref DEFAULT_TUN_IPV6_ADDR: String = {
        get_env_var_or("DEFAULT_TUN_IPV6_ADDR", "2001:2::2".to_string())
    };

    pub static ref DEFAULT_TUN_IPV6_GW: String = {
        get_env_var_or("DEFAULT_TUN_IPV6_GW", "2001:2::1".to_string())
    };

    pub static ref DEFAULT_TUN_IPV6_PREFIXLEN: i32 = {
        get_env_var_or("DEFAULT_TUN_IPV6_PREFIXLEN", 64)
    };
}

// QUIC tuning, in a block of its own: one lazy_static! invocation per
// option list keeps the macro under the default recursion limit.
lazy_static! {
    /// Bytes of unacknowledged data a QUIC server keeps per connection. quinn's
    /// default (10 MB) is sized for one fast peer; a proxy server holds it for
    /// every slow client at once.
    pub static ref QUIC_SERVER_SEND_WINDOW: u64 = {
        get_env_var_or("QUIC_SERVER_SEND_WINDOW", 2 * 1024 * 1024)
    };

    /// Per-connection receive window of a QUIC server (quinn: unbounded).
    pub static ref QUIC_SERVER_RECEIVE_WINDOW: u64 = {
        get_env_var_or("QUIC_SERVER_RECEIVE_WINDOW", 8 * 1024 * 1024)
    };

    /// Per-stream receive window of a QUIC server (quinn: 1.25 MB).
    pub static ref QUIC_SERVER_STREAM_RECEIVE_WINDOW: u64 = {
        get_env_var_or("QUIC_SERVER_STREAM_RECEIVE_WINDOW", 1024 * 1024)
    };

    /// Handshakes a QUIC server runs at once; more are refused rather than
    /// queued, so a burst of reconnecting clients cannot slow every handshake
    /// past the clients' dial timeout. Handshakes from distant, lossy clients
    /// take seconds while costing little CPU, so this counts waiting more than
    /// work: 256 refused healthy clients on a server with a few thousand.
    pub static ref QUIC_SERVER_MAX_HANDSHAKES: usize = {
        get_env_var_or("QUIC_SERVER_MAX_HANDSHAKES", 2048)
    };

    /// In-flight handshakes above which a QUIC server asks unvalidated peers to
    /// retry from a validated address first. Off (0) by default: under a
    /// reconnect storm from real clients it cost more CPU per packet than it
    /// saved; it is meant for address-spoofing floods.
    pub static ref QUIC_SERVER_RETRY_THRESHOLD: usize = {
        get_env_var_or("QUIC_SERVER_RETRY_THRESHOLD", 0)
    };

    /// Connections a QUIC server keeps open at once.
    pub static ref QUIC_SERVER_MAX_CONNECTIONS: usize = {
        get_env_var_or("QUIC_SERVER_MAX_CONNECTIONS", 8192)
    };

    /// TLS sessions a QUIC server remembers for resumption. Resumed handshakes
    /// skip the certificate signature, the expensive part of a handshake.
    pub static ref QUIC_SERVER_SESSION_CACHE_SIZE: usize = {
        get_env_var_or("QUIC_SERVER_SESSION_CACHE_SIZE", 8192)
    };

    /// Per-connection receive window of a QUIC client (quinn: unbounded).
    pub static ref QUIC_CLIENT_RECEIVE_WINDOW: u64 = {
        get_env_var_or("QUIC_CLIENT_RECEIVE_WINDOW", 16 * 1024 * 1024)
    };

    /// Bytes of unacknowledged data a QUIC client keeps per connection.
    pub static ref QUIC_CLIENT_SEND_WINDOW: u64 = {
        get_env_var_or("QUIC_CLIENT_SEND_WINDOW", 4 * 1024 * 1024)
    };

    /// Socket buffers for QUIC sockets. The kernel default (often 200 KB) drops
    /// bursts long before quinn sees them; the kernel caps these at
    /// net.core.rmem_max / wmem_max.
    pub static ref QUIC_UDP_RECV_BUFFER_SIZE: usize = {
        get_env_var_or("QUIC_UDP_RECV_BUFFER_SIZE", 8 * 1024 * 1024)
    };

    pub static ref QUIC_UDP_SEND_BUFFER_SIZE: usize = {
        get_env_var_or("QUIC_UDP_SEND_BUFFER_SIZE", 4 * 1024 * 1024)
    };
}
