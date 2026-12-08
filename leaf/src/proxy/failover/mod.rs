use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{sync::Arc, time::Duration};

use bytes::BytesMut;
use hickory_proto::{
    op::{header::MessageType, op_code::OpCode, query::Query, Message},
    rr::{record_type::RecordType, Name},
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, Notify};
use tokio::time::{timeout, Instant};
use tracing::{debug, trace, warn};

use crate::{app::SyncDnsClient, proxy::*, session::*};

pub mod datagram;
pub mod stream;

pub use datagram::Handler as DatagramHandler;
pub use stream::Handler as StreamHandler;

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Measure {
    idx: usize,
    rtt: u128,
    tag: String,
}

impl Measure {
    fn new(idx: usize, rtt: u128, tag: String) -> Self {
        Self { idx, rtt, tag }
    }
}

/// Where health checks go. Every check reaches its destination through the
/// actor it measures, `direct` ones included, on a timer: a pattern an
/// observer can see, and one the deployer should get to choose.
#[derive(Clone, Debug, PartialEq)]
pub struct HealthCheckTarget {
    /// Spoken to over TLS, with an HTTP request.
    pub tcp: SocksAddr,
    /// A DNS server, asked for the TCP destination's name.
    pub udp: SocketAddr,
}

impl Default for HealthCheckTarget {
    fn default() -> Self {
        Self {
            tcp: SocksAddr::Domain("www.google.com".to_string(), 443),
            udp: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        }
    }
}

impl HealthCheckTarget {
    /// Builds a target from the two settings, `host:port` and `ip:port`;
    /// either may be empty for its default.
    pub fn parse(tcp: &str, udp: &str) -> Result<Self, String> {
        let mut target = Self::default();
        if !tcp.is_empty() {
            let (host, port) = tcp
                .rsplit_once(':')
                .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
                .ok_or_else(|| format!("health check destination {} is not host:port", tcp))?;
            // An IPv6 address goes in brackets; without them the split above
            // took its last group for the port.
            let host = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
                Some(inner) => inner,
                None if host.contains(':') => {
                    return Err(format!(
                        "health check destination {} needs brackets around an IPv6 address",
                        tcp
                    ))
                }
                None => host,
            };
            target.tcp = match host.parse::<IpAddr>() {
                Ok(ip) => SocksAddr::Ip(SocketAddr::new(ip, port)),
                Err(_) if !host.is_empty() => SocksAddr::Domain(host.to_string(), port),
                Err(_) => return Err(format!("health check destination {} has no host", tcp)),
            };
        }
        if !udp.is_empty() {
            target.udp = udp
                .parse()
                .map_err(|_| format!("health check DNS server {} is not ip:port", udp))?;
        }
        Ok(target)
    }

    /// The name the UDP check asks about: the TCP destination's, so that a
    /// check names nothing the deployer did not, or the root zone when that
    /// destination is an address.
    fn query_name(&self) -> String {
        match &self.tcp {
            SocksAddr::Domain(name, _) => format!("{}.", name.trim_end_matches('.')),
            SocksAddr::Ip(_) => ".".to_string(),
        }
    }

    /// The HTTP Host header: the host, and the port when it is not 443.
    fn host(&self) -> String {
        let (host, port) = match &self.tcp {
            SocksAddr::Domain(name, port) => (name.clone(), *port),
            SocksAddr::Ip(addr) if addr.is_ipv6() => (format!("[{}]", addr.ip()), addr.port()),
            SocksAddr::Ip(addr) => (addr.ip().to_string(), addr.port()),
        };
        if port == 443 {
            host
        } else {
            format!("{}:{}", host, port)
        }
    }
}

async fn single_health_check(
    network: Network,
    idx: usize,
    tag: String,
    h: AnyOutboundHandler,
    dns_client: SyncDnsClient,
    delay: u32,
    target: &HealthCheckTarget,
) -> Measure {
    tokio::time::sleep(Duration::from_millis(
        StdRng::from_entropy().gen_range(0..=delay) as u64,
    ))
    .await;

    let dest = match network {
        Network::Tcp => target.tcp.clone(),
        Network::Udp => SocksAddr::Ip(target.udp),
    };

    let sess = Session {
        destination: dest,
        new_conn_once: true,
        ..Default::default()
    };

    let start = Instant::now();

    match network {
        Network::Tcp => {
            let stream =
                match crate::proxy::connect_stream_outbound(&sess, dns_client.clone(), &h).await {
                    Ok(s) => s,
                    Err(_) => return Measure::new(idx, u128::MAX, tag),
                };
            let m: Measure;

            let Ok(h) = h.stream() else {
                return Measure::new(idx, u128::MAX, tag);
            };

            // TODO Mock an LHS stream with the given payload.
            match h.handle(&sess, None, stream).await {
                Ok(stream) => {
                    let Ok(tls_handler) = crate::proxy::tls::outbound::StreamHandler::new(
                        String::from(""),
                        vec![],
                        None,
                        None,
                        false,
                        false,
                        false,
                        None,
                        dns_client.clone(),
                    ) else {
                        return Measure::new(idx, u128::MAX, tag);
                    };

                    let Ok(mut stream) = tls_handler.handle(&sess, None, Some(stream)).await else {
                        return Measure::new(idx, u128::MAX - 1, tag);
                    };

                    // A request any server would take for an ordinary one.
                    let request = format!(
                        "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                        target.host()
                    );
                    if stream.write_all(request.as_bytes()).await.is_err() {
                        return Measure::new(idx, u128::MAX - 2, tag);
                    }
                    let mut buf = BytesMut::with_capacity(2 * 1024);
                    match stream.read_buf(&mut buf).await {
                        Ok(n) => {
                            let elapsed = Instant::now().duration_since(start);
                            debug!(
                                "received {} bytes tcp health check response from {} in {} ms: {}",
                                n,
                                &tag,
                                elapsed.as_millis(),
                                String::from_utf8_lossy(&buf[..n.min(12)]),
                            );
                            m = Measure::new(idx, elapsed.as_millis(), tag);
                        }
                        Err(_) => {
                            m = Measure::new(idx, u128::MAX - 3, tag);
                        }
                    }
                    let _ = stream.shutdown().await;
                }
                Err(_) => {
                    m = Measure::new(idx, u128::MAX, tag);
                }
            }
            m
        }
        Network::Udp => {
            let transport =
                match crate::proxy::connect_datagram_outbound(&sess, dns_client, &h).await {
                    Ok(t) => t,
                    Err(_) => return Measure::new(idx, u128::MAX, tag),
                };
            let h = if let Ok(h) = h.datagram() {
                h
            } else {
                return Measure::new(idx, u128::MAX, tag);
            };
            match h.handle(&sess, transport).await {
                Ok(socket) => {
                    let addr = SocksAddr::Ip(target.udp);
                    let mut msg = Message::new();
                    let name = match Name::from_str(&target.query_name()) {
                        Ok(n) => n,
                        Err(e) => {
                            warn!("invalid domain name: {}", e);
                            return Measure::new(idx, u128::MAX, tag);
                        }
                    };
                    let query = Query::query(name, RecordType::A);
                    msg.add_query(query);
                    let mut rng = StdRng::from_entropy();
                    let id: u16 = rng.gen();
                    msg.set_id(id);
                    msg.set_op_code(OpCode::Query);
                    msg.set_message_type(MessageType::Query);
                    msg.set_recursion_desired(true);
                    let msg_buf = match msg.to_vec() {
                        Ok(b) => b,
                        Err(e) => {
                            warn!("encode message to buffer failed: {}", e);
                            return Measure::new(idx, u128::MAX, tag);
                        }
                    };

                    let (mut recv, mut send) = socket.split();

                    if send.send_to(&msg_buf, &addr).await.is_err() {
                        return Measure::new(idx, u128::MAX - 2, tag);
                    }
                    let mut buf = vec![0u8; 1500];
                    match recv.recv_from(&mut buf).await {
                        Ok((n, _)) => {
                            let elapsed = tokio::time::Instant::now().duration_since(start);
                            debug!(
                                "received {} bytes udp health check response from {} in {} ms",
                                n,
                                &tag,
                                elapsed.as_millis()
                            );
                            Measure::new(idx, elapsed.as_millis(), tag)
                        }
                        Err(_) => Measure::new(idx, u128::MAX - 3, tag),
                    }
                }
                Err(_) => Measure::new(idx, u128::MAX, tag),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn health_check(
    network: Network,
    idx: usize,
    tag: String,
    h: AnyOutboundHandler,
    dns_client: SyncDnsClient,
    delay: u32,
    health_check_timeout: u64,
    health_check_attempts: u32,
    health_check_success_percentage: u32,
    target: &HealthCheckTarget,
) -> Measure {
    debug!("health checking [{}] ({}) index ({})", &tag, &network, idx);
    let health_check_timeout = Duration::from_secs(health_check_timeout);
    let health_check_timeout_ms = health_check_timeout.as_millis();
    let mut attempts = Vec::new();
    for _ in 0..health_check_attempts {
        attempts.push(timeout(
            health_check_timeout,
            single_health_check(
                network,
                idx,
                tag.clone(),
                h.clone(),
                dns_client.clone(),
                delay,
                target,
            ),
        ));
    }
    let measures = futures::future::join_all(attempts).await;
    let measures = measures
        .into_iter()
        .map(|x| x.unwrap_or(Measure::new(idx, u128::MAX - 1, tag.clone())))
        .collect::<Vec<_>>();

    let n_success = measures
        .iter()
        .filter(|x| x.rtt < health_check_timeout_ms)
        .count();

    debug!(
        "{} out of {} successful checks for {} [{}]",
        n_success, health_check_attempts, &network, &tag
    );

    use std::ops::Div;
    let success_percentage = ((n_success as f32).div(health_check_attempts as f32) * 100.) as u32;
    if success_percentage < health_check_success_percentage {
        return Measure::new(idx, u128::MAX, tag);
    }

    let mean_rtt = measures
        .iter()
        .filter(|x| x.rtt < health_check_timeout_ms)
        .map(|x| x.rtt)
        .sum::<u128>()
        .div_euclid(n_success as u128);

    Measure::new(idx, mean_rtt, tag)
}

#[allow(clippy::too_many_arguments)]
async fn health_check_task(
    network: Network,
    schedule: Arc<Mutex<Vec<usize>>>,
    actors: Vec<AnyOutboundHandler>,
    dns_client: SyncDnsClient,
    check_interval: u32,
    failover: bool,
    last_resort: Option<AnyOutboundHandler>,
    health_check_timeout: u32,
    health_check_delay: u32,
    health_check_active: u32,
    health_check_prefers: Vec<String>,
    last_active: Arc<Mutex<Instant>>,
    is_first_health_check_done: Arc<AtomicBool>,
    wait_for_health_check: Option<Arc<Notify>>,
    health_check_attempts: u32,
    health_check_success_percentage: u32,
    target: HealthCheckTarget,
) {
    #[cfg(feature = "plugin")]
    let mut plugin_ready = crate::app::outbound::plugin::plugin_outbound_ready();
    loop {
        // What the checks below see covers every plugin ready so far.
        #[cfg(feature = "plugin")]
        plugin_ready.borrow_and_update();
        let last_active = Instant::now()
            .duration_since(*last_active.lock().await)
            .as_secs();

        if last_active < health_check_active as u64 {
            let mut checks = Vec::new();
            for (i, a) in actors.iter().enumerate() {
                let dns_client_cloned = dns_client.clone();
                checks.push(Box::pin(health_check(
                    network,
                    i,
                    a.tag().to_owned(),
                    a.clone(),
                    dns_client_cloned,
                    health_check_delay,
                    health_check_timeout as u64,
                    health_check_attempts,
                    health_check_success_percentage,
                    &target,
                )));
            }
            let mut measures = futures::future::join_all(checks).await;

            measures.sort_by(|a, b| a.rtt.cmp(&b.rtt));

            debug!("[{}] sorted health check results: {:?}", network, measures);

            if !health_check_prefers.is_empty() {
                // Find the minimal RTT among the preferred outbounds.
                let mut min_prefer_actor_rtt =
                    Duration::from_secs(health_check_timeout as u64).as_millis();
                for t in health_check_prefers.iter() {
                    if let Some(m) = measures.iter().find(|x| &x.tag == t) {
                        if m.rtt < min_prefer_actor_rtt {
                            min_prefer_actor_rtt = m.rtt;
                        }
                    }
                }

                fn is_preferred_actor(tag: &String, prefers: &[String]) -> bool {
                    prefers.iter().any(|x| x == tag)
                }

                // If an outbound is preferred, we subtract its RTT with the minimal
                // RTT, the result is the optimal preferred outbound has zero RTT.
                // The min RTT must not larger than the timeout value to avoid
                // preferring unavailable outbounds.
                for m in measures.iter_mut() {
                    if is_preferred_actor(&m.tag, &health_check_prefers) {
                        m.rtt -= min_prefer_actor_rtt;
                    }
                }

                measures.sort_by(|a, b| a.rtt.cmp(&b.rtt));

                debug!(
                    "[{}] sorted health check results after applying preferred actors: {:?}",
                    network, measures
                );
            }

            let priorities: Vec<String> = measures
                .iter()
                .map(|m| {
                    let mut repr = actors[m.idx].tag().to_owned();
                    repr.push('(');
                    repr.push_str(m.rtt.to_string().as_str());
                    repr.push(')');
                    repr
                })
                .collect();

            debug!(
                "[{}] priority after health check: {}",
                network,
                priorities.join(" > ")
            );

            let mut schedule = schedule.lock().await;
            schedule.clear();

            let all_failed = |measures: &Vec<Measure>| -> bool {
                let threshold = Duration::from_secs(health_check_timeout.into()).as_millis();
                for m in measures.iter() {
                    if m.rtt < threshold {
                        return false;
                    }
                }
                true
            };

            if !(last_resort.is_some() && all_failed(&measures)) {
                if !failover {
                    // if failover is disabled, put only 1 actor in schedule
                    schedule.push(measures[0].idx);
                    trace!("put {} in schedule", measures[0].idx);
                } else {
                    for m in measures {
                        schedule.push(m.idx);
                        trace!("put {} in schedule", m.idx);
                    }
                }
            }

            drop(schedule); // release
        } else {
            debug!("skip health check as no activities in {}s", last_active);
        }

        if !is_first_health_check_done.swap(true, Ordering::Relaxed) {
            debug!("initial health check done");
            if let Some(w) = wait_for_health_check.as_ref() {
                debug!("notify holding connections");
                w.notify_waiters();
            }
        }

        let interval = tokio::time::sleep(Duration::from_secs(check_interval as u64));
        #[cfg(feature = "plugin")]
        tokio::select! {
            _ = interval => {}
            Ok(()) = plugin_ready.changed() => {
                debug!("[{}] a plugin outbound became ready; checking again", network);
            }
        }
        #[cfg(not(feature = "plugin"))]
        interval.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_takes_its_defaults_and_its_settings() {
        assert_eq!(
            HealthCheckTarget::parse("", "").unwrap(),
            HealthCheckTarget::default()
        );
        let target = HealthCheckTarget::parse("example.com:8443", "192.0.2.53:5353").unwrap();
        assert_eq!(
            target.tcp,
            SocksAddr::Domain("example.com".to_string(), 8443)
        );
        assert_eq!(target.udp, "192.0.2.53:5353".parse().unwrap());
        assert_eq!(target.query_name(), "example.com.");
        assert_eq!(target.host(), "example.com:8443");
        let target = HealthCheckTarget::parse("[2001:db8::1]:443", "").unwrap();
        assert_eq!(
            target.tcp,
            SocksAddr::Ip("[2001:db8::1]:443".parse().unwrap())
        );
        assert_eq!(target.host(), "[2001:db8::1]");
        assert_eq!(target.query_name(), ".");
        for bad in ["example.com", ":443", "example.com:http", "2001:db8::1:443"] {
            assert!(HealthCheckTarget::parse(bad, "").is_err(), "{}", bad);
        }
        assert!(HealthCheckTarget::parse("", "resolver.example:53").is_err());
    }

    #[cfg(feature = "outbound-direct")]
    #[tokio::test]
    async fn checks_go_where_they_are_told() {
        use crate::proxy::outbound::HandlerBuilder;

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = HealthCheckTarget::parse(
            &format!("localhost:{}", tcp.local_addr().unwrap().port()),
            &udp.local_addr().unwrap().to_string(),
        )
        .unwrap();
        // The name is the check's own business; resolving it goes to the
        // system, which knows localhost without the network.
        let mut dns = crate::config::Dns::new();
        dns.servers.push("system".to_string());
        let dns = protobuf::MessageField::some(dns);
        let dns_client = Arc::new(tokio::sync::RwLock::new(
            crate::app::dns::DnsClient::new(&dns).unwrap(),
        ));
        let direct: AnyOutboundHandler = HandlerBuilder::default()
            .tag("direct".to_string())
            .stream_handler(Arc::new(crate::proxy::direct::StreamHandler))
            .datagram_handler(Arc::new(crate::proxy::direct::DatagramHandler))
            .is_direct(true)
            .build();

        let check = tokio::spawn({
            let (direct, dns_client, target) = (direct.clone(), dns_client.clone(), target.clone());
            async move {
                single_health_check(Network::Tcp, 0, "d".into(), direct, dns_client, 0, &target)
                    .await
            }
        });
        let accepted = timeout(Duration::from_secs(5), tcp.accept()).await;
        assert!(
            accepted.is_ok(),
            "the tcp check did not reach its destination"
        );
        drop(accepted);
        check.abort();

        let check = tokio::spawn({
            let target = target.clone();
            async move {
                single_health_check(Network::Udp, 0, "d".into(), direct, dns_client, 0, &target)
                    .await
            }
        });
        let mut buf = [0u8; 512];
        let (n, _) = timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
            .await
            .expect("the udp check did not reach its server")
            .unwrap();
        let query = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(query.queries()[0].name().to_string(), "localhost.");
        check.abort();
    }
}
