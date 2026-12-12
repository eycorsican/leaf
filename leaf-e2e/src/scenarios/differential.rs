//! Plugins measured against the implementation they stand in for.
//!
//! Each case runs one behaviour twice: once over a topology built entirely from
//! leaf's own protocols, once with a plugin substituted for one stage of it,
//! and requires the two to agree. Everything else stays fixed, so a
//! disagreement can only come from the substitution.
//!
//! The server is always stock leaf. That is what makes these interoperability
//! tests and not round-trips: the bytes a plugin puts on the wire have to be
//! the protocol, not merely something the same plugin can read back.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde_json::{json, Value};

use crate::behaviours;
use crate::client::Socks5;
use crate::differential::{
    compare, compare_cost, Behaviour, Deployment, DeploymentFuture, Meter, Net, Topology,
};
use crate::fixtures::Fixture;
use crate::link;
use crate::meters;
use crate::net;
use crate::node::{cfg, Node, ENV_LOG_LEVEL};
use crate::process::CliNode;
use crate::real;
use crate::scenario::{boxed, Scenario, Tag};
use crate::servers::{Origin, TlsSite};
use crate::tls;
use crate::upstream::{AnytlsServer, ShadowTlsServer, ShadowTlsSetup, UpstreamServer};

const SS_METHOD: &str = "aes-128-gcm";
const SS_PASSWORD: &str = "e2e-password";
const TROJAN_PASSWORD: &str = "e2e-password";
const SOCKS_USERNAME: &str = "leaf";
const SOCKS_PASSWORD: &str = "e2e-password";
pub(crate) const WS_PATH: &str = "/leaf";
/// What the sink origin reads before closing; the `peer-closes-first`
/// behaviour writes exactly this much.
const SINK_BYTES: usize = 32;

/// Which implementation fills one stage of a topology.
#[derive(Clone, Copy)]
pub(crate) enum Stage {
    Native,
    Plugin(Fixture),
}

impl Stage {
    fn fixture(self) -> Option<Fixture> {
        match self {
            Stage::Native => None,
            Stage::Plugin(fixture) => Some(fixture),
        }
    }
}

/// One column of the matrix: a set of substitutions with a name.
///
/// Shared with the stress registry, which runs its loads over the same
/// topologies: a plugin that is correct on one connection and wrong on sixty is
/// the same substitution seen under a different light.
pub(crate) struct Candidate {
    /// Appears in the case id.
    pub(crate) name: &'static str,
    pub(crate) group: Group,
    pub(crate) suite: Suite,
}

/// Which behaviours a candidate is run through.
#[derive(Clone, Copy)]
pub(crate) enum Suite {
    /// Every stream behaviour, and the datagram one.
    Full,
    /// Every stream behaviour. For a plugin with no datagram engine, which is a
    /// shape the ABI allows and the host registers for TCP only.
    StreamOnly,
    /// One exchange. Enough for a variation that differs only in how the
    /// handshake is authenticated, where the rest of the suite would re-test
    /// the same data path.
    Handshake,
    /// None of the behaviours: only the cost meters and the loads. For a
    /// candidate measured against another project's client, where agreeing
    /// with it is the interop suite's question and not this one's -- and
    /// where that client has quirks of its own a comparison would report.
    MeasureOnly { datagrams: bool },
}

impl Suite {
    /// Whether this candidate's plugin registers a datagram engine at all.
    pub(crate) fn carries_datagrams(self) -> bool {
        matches!(self, Suite::Full | Suite::MeasureOnly { datagrams: true })
    }

    fn behaviours(self) -> Vec<(Behaviour, Vec<Tag>)> {
        match self {
            Suite::Full => behaviours::stream_suite()
                .into_iter()
                .chain([(behaviours::UDP, vec![])])
                .collect(),
            Suite::StreamOnly => behaviours::stream_suite(),
            Suite::Handshake => vec![(behaviours::ECHO, vec![])],
            Suite::MeasureOnly { .. } => vec![],
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Group {
    /// Client routes straight through a shadowsocks outbound.
    Shadowsocks { outbound: Stage },
    /// Client routes through `chain[tls, ws, trojan]`.
    TlsChain { tls: Stage, trojan: Stage },
    /// Client routes straight through a SOCKS5 outbound to a leaf socks
    /// inbound, with or without credentials.
    Socks5 { outbound: Stage, auth: bool },
    /// Client routes through a shadowsocks outbound with a passthrough plugin
    /// under it, `chain[null, shadowsocks]`, against the shadowsocks outbound
    /// alone. The plugin has no protocol, so the difference is what the
    /// boundary costs.
    Null { null: Stage },
    /// AnyTLS to anytls-go's own server. There is no native AnyTLS in leaf, so
    /// `Native` is sing-box as the client: the same Go implementation run on
    /// its own rather than as a plugin.
    Anytls { client: Stage },
    /// ShadowTLS v3 over shadowsocks to sing-box's server, against sing-box as
    /// the client, for the same reason. The shadowsocks under it is configured
    /// alike on both sides.
    Shadowtls { client: Stage },
    /// Trojan over TLS to sing-box's server, with the Go plugins for both
    /// layers, against sing-box as the client. `TlsChain` sets the same
    /// plugins against leaf's native outbounds, to see that they behave alike;
    /// what Go costs next to Rust is no measure of a Go plugin, and this is.
    TrojanTls { client: GoChain },
    /// Not a plugin: leaf's native shadowsocks client against sing-box's, to
    /// the same sing-box server. What leaf itself costs next to sing-box --
    /// its socks inbound, its dispatcher, a protocol it implements natively --
    /// so that a gap in the two groups above can be split into what the
    /// plugin adds and what leaf would cost without it. `leaf: false` is the
    /// sing-box side.
    Calibration { leaf: bool },
}

/// Who is the client of [`Group::TrojanTls`].
#[derive(Clone, Copy)]
pub(crate) enum GoChain {
    /// leaf, with `tls-cabi-go` and `trojan-cabi-go`.
    Plugins,
    SingBox,
}

impl Group {
    pub(crate) fn native(self) -> Group {
        match self {
            Group::Shadowsocks { .. } => Group::Shadowsocks {
                outbound: Stage::Native,
            },
            Group::TlsChain { .. } => Group::TlsChain {
                tls: Stage::Native,
                trojan: Stage::Native,
            },
            Group::Socks5 { auth, .. } => Group::Socks5 {
                outbound: Stage::Native,
                auth,
            },
            Group::Null { .. } => Group::Null {
                null: Stage::Native,
            },
            Group::Anytls { .. } => Group::Anytls {
                client: Stage::Native,
            },
            Group::Shadowtls { .. } => Group::Shadowtls {
                client: Stage::Native,
            },
            Group::TrojanTls { .. } => Group::TrojanTls {
                client: GoChain::SingBox,
            },
            Group::Calibration { .. } => Group::Calibration { leaf: false },
        }
    }

    /// Whether the side this group measures a plugin against is another
    /// project's optimised build rather than leaf built alongside the plugin.
    ///
    /// Its costs only mean something from a release build: from a debug one
    /// they compare the optimiser, not the plugin boundary.
    pub(crate) fn baseline_is_external(self) -> bool {
        matches!(
            self,
            Group::Anytls { .. }
                | Group::Shadowtls { .. }
                | Group::TrojanTls { .. }
                | Group::Calibration { .. }
        )
    }

    pub(crate) fn fixtures(self) -> Vec<Fixture> {
        match self {
            Group::Shadowsocks { outbound } | Group::Socks5 { outbound, .. } => {
                outbound.fixture().into_iter().collect()
            }
            Group::TlsChain { tls, trojan } => [tls.fixture(), trojan.fixture()]
                .into_iter()
                .flatten()
                .collect(),
            Group::Null { null } => null.fixture().into_iter().collect(),
            // Both sides run in every case, so the case needs the servers and
            // the client it is measured against whichever side this is.
            Group::Anytls { client } => client
                .fixture()
                .into_iter()
                .chain([Fixture::UpstreamAnytlsGo, Fixture::UpstreamSingBox])
                .collect(),
            Group::Shadowtls { client } => client
                .fixture()
                .into_iter()
                .chain([Fixture::UpstreamSingBox])
                .collect(),
            Group::TrojanTls { .. } => vec![
                Fixture::TlsCabiGo,
                Fixture::TrojanCabiGo,
                Fixture::UpstreamSingBox,
            ],
            Group::Calibration { .. } => vec![Fixture::UpstreamSingBox],
        }
    }

    pub(crate) fn deploy(self) -> DeploymentFuture {
        match self {
            Group::Shadowsocks { outbound } => Box::pin(deploy_shadowsocks(outbound)),
            Group::TlsChain { tls, trojan } => Box::pin(deploy_tls_chain(tls, trojan)),
            Group::Socks5 { outbound, auth } => Box::pin(deploy_socks5(outbound, auth)),
            Group::Null { null } => Box::pin(deploy_null(null)),
            Group::Anytls { client } => Box::pin(deploy_anytls(client)),
            Group::Shadowtls { client } => Box::pin(deploy_shadowtls(client)),
            Group::TrojanTls { client } => Box::pin(deploy_trojan_tls(client)),
            Group::Calibration { leaf } => Box::pin(deploy_calibration(leaf)),
        }
    }
}

/// The tags that say which toolchains a set of fixtures needs, so a lane
/// without one skips the cases rather than failing them. A case that needs
/// another project's server or client is `interop` too: building those from
/// source is that lane's business.
pub(crate) fn toolchain_tags(fixtures: &[Fixture]) -> Vec<Tag> {
    [
        (Tag::Go, Fixture::needs_go as fn(Fixture) -> bool),
        (Tag::Cc, Fixture::needs_cc as fn(Fixture) -> bool),
        (Tag::Zig, Fixture::needs_zig as fn(Fixture) -> bool),
        (Tag::Interop, Fixture::is_upstream as fn(Fixture) -> bool),
    ]
    .into_iter()
    .filter(|(_, needed)| fixtures.iter().copied().any(needed))
    .map(|(tag, _)| tag)
    .collect()
}

/// The matrix both this registry and the stress one are generated from.
pub(crate) fn candidates() -> Vec<Candidate> {
    vec![
        Candidate {
            name: "shadowsocks",
            group: Group::Shadowsocks {
                outbound: Stage::Plugin(Fixture::ShadowsocksCabiRs),
            },
            suite: Suite::Full,
        },
        Candidate {
            name: "tls-chain/tls-cabi-rs",
            group: Group::TlsChain {
                tls: Stage::Plugin(Fixture::TlsCabiRs),
                trojan: Stage::Native,
            },
            suite: Suite::Full,
        },
        Candidate {
            name: "tls-chain/tls-cabi-go",
            group: Group::TlsChain {
                tls: Stage::Plugin(Fixture::TlsCabiGo),
                trojan: Stage::Native,
            },
            suite: Suite::Full,
        },
        Candidate {
            name: "tls-chain/all-go",
            group: Group::TlsChain {
                tls: Stage::Plugin(Fixture::TlsCabiGo),
                trojan: Stage::Plugin(Fixture::TrojanCabiGo),
            },
            suite: Suite::Full,
        },
        // The same protocol in two languages with no runtime of their own,
        // measured against leaf's own SOCKS5 outbound. Neither exports a
        // datagram engine, so neither carries the UDP behaviour: an outbound
        // registered for TCP only is a shape the ABI allows.
        Candidate {
            name: "socks5/c",
            group: Group::Socks5 {
                outbound: Stage::Plugin(Fixture::Socks5CabiC),
                auth: false,
            },
            suite: Suite::StreamOnly,
        },
        Candidate {
            name: "socks5/zig",
            group: Group::Socks5 {
                outbound: Stage::Plugin(Fixture::Socks5CabiZig),
                auth: false,
            },
            suite: Suite::StreamOnly,
        },
        // The username and password exchange is a second handshake before the
        // request, and the only part of the protocol these add.
        Candidate {
            name: "socks5/c-auth",
            group: Group::Socks5 {
                outbound: Stage::Plugin(Fixture::Socks5CabiC),
                auth: true,
            },
            suite: Suite::Handshake,
        },
        Candidate {
            name: "socks5/zig-auth",
            group: Group::Socks5 {
                outbound: Stage::Plugin(Fixture::Socks5CabiZig),
                auth: true,
            },
            suite: Suite::Handshake,
        },
        // A plugin with no protocol in front of native shadowsocks: what the
        // boundary costs on its own, and on Go what the bridge into the Go
        // runtime adds. Stream only, like the engines they stand in for.
        Candidate {
            name: "null/rs",
            group: Group::Null {
                null: Stage::Plugin(Fixture::NullCabiRs),
            },
            suite: Suite::StreamOnly,
        },
        Candidate {
            name: "null/go",
            group: Group::Null {
                null: Stage::Plugin(Fixture::NullCabiGo),
            },
            suite: Suite::StreamOnly,
        },
        // The two reference plugins with no native counterpart, against the
        // client their own implementation ships in.
        Candidate {
            name: "anytls",
            group: Group::Anytls {
                client: Stage::Plugin(Fixture::AnytlsCabiGo),
            },
            suite: Suite::MeasureOnly { datagrams: false },
        },
        Candidate {
            name: "shadowtls",
            group: Group::Shadowtls {
                client: Stage::Plugin(Fixture::ShadowtlsCabiGo),
            },
            suite: Suite::MeasureOnly { datagrams: false },
        },
        Candidate {
            name: TROJAN_TLS,
            group: Group::TrojanTls {
                client: GoChain::Plugins,
            },
            suite: Suite::MeasureOnly { datagrams: true },
        },
        // leaf itself against sing-box, no plugin anywhere: the yardstick for
        // the three above. Measured, never loaded.
        Candidate {
            name: CALIBRATION,
            group: Group::Calibration { leaf: true },
            suite: Suite::MeasureOnly { datagrams: false },
        },
    ]
}

pub fn scenarios() -> Vec<Scenario> {
    let mut scenarios = Vec::new();
    for candidate in candidates() {
        let fixtures = candidate.group.fixtures();
        let toolchains = toolchain_tags(&fixtures);

        for (behaviour, extra_tags) in candidate.suite.behaviours() {
            let group = candidate.group;
            let mut tags = vec![Tag::Plugin, Tag::Differential];
            tags.extend(toolchains.iter().copied());
            tags.extend(extra_tags.iter().copied());
            let slow = extra_tags.contains(&Tag::Slow);

            let mut scenario = Scenario::new(
                format!("differential/{}/{}", candidate.name, behaviour.name),
                "differential",
                move || boxed(run(group, behaviour)),
            )
            .tags(tags)
            .needs(fixtures.clone())
            // Two full deployments per case, and the bulk one moves megabytes
            // through both.
            .timeout(if slow {
                Duration::from_secs(120)
            } else {
                Duration::from_secs(60)
            });
            // `debug` rather than `trace`: trace on a case that moves
            // megabytes is mostly the transfer logging itself. It is not
            // `info`, which is what this was, because the line that says how
            // the relay ended -- `transfer end` or `transfer err=...` -- is a
            // `debug` one, and a bulk case that fails without it in the
            // artifact cannot be diagnosed from CI at all. The difference is
            // about a tenth of the log; the stress lane below, where it is
            // eight times, keeps `info`.
            if slow {
                scenario = scenario.env(ENV_LOG_LEVEL, "debug");
            }
            // The suite turns the wait for the first payload off; this group
            // keeps leaf's default, so that holding the request header back --
            // and giving up on it for a server that speaks first -- is still
            // exercised end to end, on the native trojan outbound and the Go
            // plugin both.
            if candidate.name == FIRST_PAYLOAD_WAIT_CANDIDATE {
                scenario = scenario.env("TCP_FIRST_PAYLOAD_WAIT", "true");
            }
            scenarios.push(scenario);
        }

        // What the boundary costs, measured against the same native topology.
        // Only the primary candidates carry these: a third opinion on the same
        // question is not worth the wall clock.
        if !is_primary(candidate.name) && ![CALIBRATION, TROJAN_TLS].contains(&candidate.name) {
            continue;
        }
        for entry in meters::all() {
            // A candidate whose plugin registers no datagram engine has no UDP
            // path to measure; the host registers it for TCP only.
            if entry.datagram && !candidate.suite.carries_datagrams() {
                continue;
            }
            let group = candidate.group;
            let meter = entry.meter;
            let kind = if candidate.name == CALIBRATION {
                Tag::Native
            } else {
                Tag::Plugin
            };
            let mut tags = vec![kind, Tag::Perf, Tag::Slow];
            tags.extend(toolchains.iter().copied());
            tags.extend(entry.extra_tags.iter().copied());
            let mut scenario = Scenario::new(
                format!("perf/{}/{}", candidate.name, meter.name),
                "perf",
                move || boxed(measure(group, meter)),
            )
            .tags(tags)
            .needs(fixtures.clone())
            // Both topologies, measured three times each. `info` here is
            // not the bulk cases' oversight above: this case exists to
            // produce numbers, and logging is work the numbers would
            // include.
            .env(ENV_LOG_LEVEL, "info")
            .timeout(Duration::from_secs(180));
            if group.baseline_is_external() && cfg!(debug_assertions) {
                scenario = scenario.skip(
                    "measured against another project's release build, so only a \
                     release build of this suite says anything: cargo test --release",
                );
            }
            scenarios.push(scenario);
        }
    }
    scenarios.extend(realistic_scenarios());
    scenarios
}

/// The candidates measured against the implementation they come from, and
/// leaf without a plugin against the same: the ones the realistic meters run
/// on.
const REALISTIC: &[&str] = &[CALIBRATION, TROJAN_TLS, "anytls", "shadowtls"];

/// `real/<link>/<candidate>/<meter>`: the topologies of [`REALISTIC`] behind
/// each simulated link, with the meters of [`crate::real`]; those about many
/// connections behind the first link only.
///
/// They run in real time -- seconds a measurement -- and against another
/// project's release build, so they are soak cases, and skipped in a debug
/// build like the perf cases that compare with sing-box.
fn realistic_scenarios() -> Vec<Scenario> {
    let mut scenarios = Vec::new();
    for candidate in candidates() {
        if !REALISTIC.contains(&candidate.name) {
            continue;
        }
        // The leaf side runs as the leaf binary.
        let mut fixtures = candidate.group.fixtures();
        fixtures.push(Fixture::LeafCli);
        let toolchains = toolchain_tags(&fixtures);
        for (index, &profile) in link::PROFILES.iter().enumerate() {
            let mut meters = real::all();
            if index == 0 {
                meters.extend(real::many());
            }
            for meter in meters {
                let group = candidate.group;
                let kind = if candidate.name == CALIBRATION {
                    Tag::Native
                } else {
                    Tag::Plugin
                };
                let mut tags = vec![kind, Tag::Slow, Tag::Soak];
                tags.extend(toolchains.iter().copied());
                let mut scenario = Scenario::new(
                    format!("real/{}/{}/{}", profile.name, candidate.name, meter.name),
                    "real",
                    move || boxed(measure_behind(group, meter, profile)),
                )
                .tags(tags)
                .needs(fixtures.clone())
                .env(ENV_LOG_LEVEL, "info")
                .timeout(Duration::from_secs(300));
                if cfg!(debug_assertions) {
                    scenario = scenario.skip(
                        "measured against another project's release build, so only a \
                         release build of this suite says anything: cargo test --release",
                    );
                }
                scenarios.push(scenario);
            }
        }
    }
    scenarios
}

async fn measure_behind(group: Group, meter: Meter, profile: link::Profile) -> Result<()> {
    link::set_current(Some(profile));
    // Before anything starts, so that the proxy clients inherit it: the memory
    // meters hold a thousand connections, four descriptors each in this
    // process and two in a client.
    crate::load::file_limit();
    measure(group, meter).await
}

/// The candidate whose differential cases run with leaf's default wait for
/// the first payload, which the rest of the suite turns off.
const FIRST_PAYLOAD_WAIT_CANDIDATE: &str = "tls-chain/all-go";

/// The candidate that measures leaf against sing-box with no plugin involved.
/// It carries the meters, not the loads: leaf's native path is under load in
/// every other stress case already.
pub(crate) const CALIBRATION: &str = "calibration/shadowsocks";

/// The Go trojan and TLS plugins against sing-box's. Meters only, too: the same
/// two plugins are under load in `tls-chain/all-go`.
const TROJAN_TLS: &str = "trojan-tls";

/// Which candidates carry the expensive lanes: the cost meters and the loads.
///
/// A third opinion on the same question is not worth the wall clock, so this is
/// one protocol plugin, one transport plugin, one plugin in a language with no
/// runtime of its own, and the chain that is Go end to end -- the shape of
/// every Go plugin that ships, with a runtime of its own under the boundary.
/// Then the two passthroughs, which split what a plugin costs into the
/// boundary and the protocol, and the two reference plugins that have no
/// native counterpart and are measured against sing-box instead.
pub(crate) fn is_primary(candidate: &str) -> bool {
    matches!(
        candidate,
        "shadowsocks"
            | "tls-chain/tls-cabi-rs"
            | "tls-chain/all-go"
            | "socks5/c"
            | "null/rs"
            | "null/go"
            | "anytls"
            | "shadowtls"
    )
}

async fn measure(group: Group, meter: Meter) -> Result<()> {
    let native = group.native();
    let oracle: Topology = Arc::new(move || native.deploy());
    let candidate: Topology = Arc::new(move || group.deploy());
    compare_cost(&oracle, &candidate, meter).await
}

async fn run(group: Group, behaviour: Behaviour) -> Result<()> {
    let native = group.native();
    let oracle: Topology = Arc::new(move || native.deploy());
    let candidate: Topology = Arc::new(move || group.deploy());
    compare(&oracle, &candidate, behaviour).await
}

/// `socks -> shadowsocks -> leaf shadowsocks server -> direct -> origin`
async fn deploy_shadowsocks(outbound: Stage) -> Result<Deployment> {
    let tcp_origin = Origin::tcp_echo().await?;
    let udp_origin = Origin::udp_echo().await?;
    let tcp_sink = Origin::tcp_sink(SINK_BYTES).await?;
    let tcp_source = Origin::tcp_source().await?;
    let tcp_discard = Origin::tcp_discard(meters::STREAM_BYTES).await?;

    let server_port = net::reserve_dual_port()?;
    let server = Node::new("server")
        .dns_host(behaviours::TEST_DOMAIN, &["127.0.0.1"])
        .inbound(cfg::shadowsocks_inbound(
            "ss-in",
            server_port,
            SS_METHOD,
            SS_PASSWORD,
        ))
        .outbound(cfg::direct("direct"))
        .start()
        .await?;

    let server_addr = net::loopback(server_port);
    let client = Node::new("client")
        .socks_inbound()?
        .outbound(match outbound {
            Stage::Native => cfg::shadowsocks("ss-out", server_addr, SS_METHOD, SS_PASSWORD),
            Stage::Plugin(fixture) => cfg::plugin(
                "ss-out",
                &fixture.path()?,
                Some(server_addr),
                &format!("{};{}", SS_METHOD, SS_PASSWORD),
            ),
        })
        .start()
        .await?;

    let net = Net {
        socks: Socks5::new(client.socks_addr()?),
        tcp_origin: tcp_origin.addr(),
        tcp_sink: tcp_sink.addr(),
        tcp_source: tcp_source.addr(),
        tcp_discard: tcp_discard.addr(),
        udp_origin: udp_origin.addr(),
        tcp_serve: None,
    };
    // Client first: it has to stop before the server it talks to.
    Ok(Deployment::new(
        net,
        vec![client, server],
        vec![tcp_origin, udp_origin, tcp_sink, tcp_source, tcp_discard],
    ))
}

/// `socks -> socks5 -> leaf socks inbound -> direct -> origin`
///
/// The server is a stock leaf socks inbound, so what the plugin puts on the
/// wire has to be SOCKS5 rather than merely something it can read back.
async fn deploy_socks5(outbound: Stage, auth: bool) -> Result<Deployment> {
    let tcp_origin = Origin::tcp_echo().await?;
    let udp_origin = Origin::udp_echo().await?;
    let tcp_sink = Origin::tcp_sink(SINK_BYTES).await?;
    let tcp_source = Origin::tcp_source().await?;
    let tcp_discard = Origin::tcp_discard(meters::STREAM_BYTES).await?;

    let server_port = net::reserve_dual_port()?;
    let server_inbound = if auth {
        cfg::socks_inbound_with_auth("socks-in", server_port, SOCKS_USERNAME, SOCKS_PASSWORD)
    } else {
        cfg::socks_inbound("socks-in", server_port)
    };
    let server = Node::new("server")
        .dns_host(behaviours::TEST_DOMAIN, &["127.0.0.1"])
        .inbound(server_inbound)
        .outbound(cfg::direct("direct"))
        .start()
        .await?;

    let server_addr = net::loopback(server_port);
    let (username, password) = if auth {
        (SOCKS_USERNAME, SOCKS_PASSWORD)
    } else {
        ("", "")
    };
    let client = Node::new("client")
        .socks_inbound()?
        .outbound(match outbound {
            Stage::Native => cfg::socks("socks-out", server_addr, username, password),
            // The plugin reads the same credentials as `username:password`,
            // and an empty string as no authentication.
            Stage::Plugin(fixture) => cfg::plugin(
                "socks-out",
                &fixture.path()?,
                Some(server_addr),
                &if auth {
                    format!("{}:{}", username, password)
                } else {
                    String::new()
                },
            ),
        })
        .start()
        .await?;

    let net = Net {
        socks: Socks5::new(client.socks_addr()?),
        tcp_origin: tcp_origin.addr(),
        tcp_sink: tcp_sink.addr(),
        tcp_source: tcp_source.addr(),
        tcp_discard: tcp_discard.addr(),
        udp_origin: udp_origin.addr(),
        tcp_serve: None,
    };
    Ok(Deployment::new(
        net,
        vec![client, server],
        vec![tcp_origin, udp_origin, tcp_sink, tcp_source, tcp_discard],
    ))
}

/// `socks -> chain[tls, ws, trojan] -> leaf chain[tls, ws, trojan] -> direct -> origin`
async fn deploy_tls_chain(tls_stage: Stage, trojan_stage: Stage) -> Result<Deployment> {
    let tcp_origin = Origin::tcp_echo().await?;
    let udp_origin = Origin::udp_echo().await?;
    let tcp_sink = Origin::tcp_sink(SINK_BYTES).await?;
    let tcp_source = Origin::tcp_source().await?;
    let tcp_discard = Origin::tcp_discard(meters::STREAM_BYTES).await?;
    let certificate = tls::self_signed()?;

    let server_port = net::reserve_dual_port()?;
    let server = Node::new("server")
        .dns_host(behaviours::TEST_DOMAIN, &["127.0.0.1"])
        .inbound(cfg::chain_inbound(
            "chain-in",
            server_port,
            &["tls-in", "ws-in", "trojan-in"],
        ))
        .inbound(cfg::tls_inbound(
            "tls-in",
            &certificate.certificate_pem,
            &certificate.private_key_pem,
        ))
        .inbound(cfg::ws_inbound("ws-in", WS_PATH))
        .inbound(cfg::trojan_inbound("trojan-in", TROJAN_PASSWORD))
        .outbound(cfg::direct("direct"))
        .start()
        .await?;

    let server_addr = net::loopback(server_port);
    let client = Node::new("client")
        .socks_inbound()?
        .outbound(cfg::chain(
            "chain-out",
            &["tls-out", "ws-out", "trojan-out"],
        ))
        .outbound(tls_actor(tls_stage)?)
        .outbound(cfg::ws("ws-out", WS_PATH))
        .outbound(trojan_actor(trojan_stage, server_addr)?)
        .start()
        .await?;

    let net = Net {
        socks: Socks5::new(client.socks_addr()?),
        tcp_origin: tcp_origin.addr(),
        tcp_sink: tcp_sink.addr(),
        tcp_source: tcp_source.addr(),
        tcp_discard: tcp_discard.addr(),
        udp_origin: udp_origin.addr(),
        tcp_serve: None,
    };
    Ok(Deployment::new(
        net,
        vec![client, server],
        vec![tcp_origin, udp_origin, tcp_sink, tcp_source, tcp_discard],
    ))
}

/// Every origin a behaviour or a meter may reach, and the entry points into
/// them through `socks`.
async fn origins() -> Result<(Vec<Origin>, impl FnOnce(SocketAddr) -> Net)> {
    let tcp = Origin::tcp_echo().await?;
    let udp = Origin::udp_echo().await?;
    let sink = Origin::tcp_sink(SINK_BYTES).await?;
    let source = Origin::tcp_source().await?;
    let discard = Origin::tcp_discard(meters::STREAM_BYTES).await?;
    let serve = Origin::tcp_serve().await?;
    let net = {
        let (tcp, udp, sink, source, discard, serve) = (
            tcp.addr(),
            udp.addr(),
            sink.addr(),
            source.addr(),
            discard.addr(),
            serve.addr(),
        );
        move |socks| Net {
            socks: Socks5::new(socks),
            tcp_origin: tcp,
            tcp_sink: sink,
            tcp_source: source,
            tcp_discard: discard,
            udp_origin: udp,
            tcp_serve: Some(serve),
        }
    };
    Ok((vec![tcp, udp, sink, source, discard, serve], net))
}

/// `socks -> [null ->] shadowsocks -> leaf shadowsocks server -> direct -> origin`
///
/// The passthrough is the first actor of the chain: it layers over the
/// connection to the server, the way a TLS transport would, and shadowsocks
/// runs over it unchanged.
async fn deploy_null(null: Stage) -> Result<Deployment> {
    let (origins, net) = origins().await?;
    let server_port = net::reserve_dual_port()?;
    let server = Node::new("server")
        .dns_host(behaviours::TEST_DOMAIN, &["127.0.0.1"])
        .inbound(cfg::shadowsocks_inbound(
            "ss-in",
            server_port,
            SS_METHOD,
            SS_PASSWORD,
        ))
        .outbound(cfg::direct("direct"))
        .start()
        .await?;

    let server_addr = net::loopback(server_port);
    let shadowsocks = cfg::shadowsocks("ss-out", server_addr, SS_METHOD, SS_PASSWORD);
    let client = match null {
        Stage::Native => Node::new("client").socks_inbound()?.outbound(shadowsocks),
        Stage::Plugin(fixture) => Node::new("client")
            .socks_inbound()?
            .outbound(cfg::chain("null-chain", &["null-out", "ss-out"]))
            .outbound(cfg::plugin("null-out", &fixture.path()?, None, ""))
            .outbound(shadowsocks),
    }
    .start()
    .await?;

    let net = net(client.socks_addr()?);
    Ok(Deployment::new(net, vec![client, server], origins))
}

/// The password both sides of the AnyTLS and ShadowTLS groups use.
const UPSTREAM_PASSWORD: &str = "e2e-bench-password";

/// `socks -> AnyTLS client -> anytls-go server -> origin`, where the client is
/// leaf with the plugin or sing-box.
///
/// anytls-go makes up a certificate of its own at every start, so both clients
/// skip verification.
async fn deploy_anytls(client: Stage) -> Result<Deployment> {
    let (origins, net) = origins().await?;
    let server = AnytlsServer::AnytlsGo
        .start(UPSTREAM_PASSWORD, None)
        .await?;
    // Where the internet would be, when the case simulates a link.
    let (server_addr, link) = link::dial(server.addr()).await?;
    let deployment = match client {
        Stage::Native => {
            let socks = net::loopback(net::reserve_dual_port()?);
            let sing_box = UpstreamServer::sing_box_client(
                "anytls-sing-box-client",
                socks,
                vec![json!({
                    "type": "anytls",
                    "tag": "anytls-out",
                    "server": server_addr.ip().to_string(),
                    "server_port": server_addr.port(),
                    "password": UPSTREAM_PASSWORD,
                    "tls": { "enabled": true, "insecure": true },
                })],
            )
            .await?;
            // The client first: it stops before the server it talks to.
            Deployment::new(net(socks), vec![], origins)
                .keep(sing_box, true)?
                .keep(server, false)?
        }
        Stage::Plugin(fixture) => {
            let node = Node::new("client").socks_inbound()?.outbound(cfg::plugin(
                "anytls-out",
                &fixture.path()?,
                Some(server_addr),
                &json!({ "password": UPSTREAM_PASSWORD, "insecure": true }).to_string(),
            ));
            client_deployment(node, origins, net)
                .await?
                .keep(server, false)?
        }
    };
    Ok(deployment.hold(link))
}

/// `socks -> ShadowTLS v3 + shadowsocks client -> sing-box server -> origin`,
/// with a TLS site on the side whose handshake the server borrows. The client
/// is leaf with the plugin under a native shadowsocks outbound, or sing-box
/// with both.
async fn deploy_shadowtls(client: Stage) -> Result<Deployment> {
    let (origins, net) = origins().await?;
    let site = TlsSite::start(false).await?;
    let server = ShadowTlsServer::SingBox
        .start(&ShadowTlsSetup {
            password: UPSTREAM_PASSWORD,
            handshake: site.addr(),
            strict: true,
            ss_method: SS_METHOD,
            ss_password: SS_PASSWORD,
            // sing-box carries shadowsocks itself and ignores this.
            ss_backend: net::loopback(net::reserve_dual_port()?),
        })
        .await?;
    let (server_addr, link) = link::dial(server.addr()).await?;
    let certificate = tls::self_signed()?.certificate_pem.clone();

    let deployment = match client {
        Stage::Native => {
            let socks = net::loopback(net::reserve_dual_port()?);
            let sing_box = UpstreamServer::sing_box_client(
                "shadowtls-sing-box-client",
                socks,
                vec![
                    json!({
                        "type": "shadowsocks",
                        "tag": "ss-out",
                        "server": server_addr.ip().to_string(),
                        "server_port": server_addr.port(),
                        "method": SS_METHOD,
                        "password": SS_PASSWORD,
                        "detour": "shadowtls-out",
                    }),
                    json!({
                        "type": "shadowtls",
                        "tag": "shadowtls-out",
                        "server": server_addr.ip().to_string(),
                        "server_port": server_addr.port(),
                        "version": 3,
                        "password": UPSTREAM_PASSWORD,
                        "tls": {
                            "enabled": true,
                            "server_name": tls::SERVER_NAME,
                            "certificate": certificate.lines().collect::<Vec<_>>(),
                        },
                    }),
                ],
            )
            .await?;
            Deployment::new(net(socks), vec![], origins)
                .keep(sing_box, true)?
                .keep(server, false)?
        }
        Stage::Plugin(fixture) => {
            let node = Node::new("client")
                .socks_inbound()?
                .outbound(cfg::chain("shadowtls-chain", &["shadowtls-out", "ss-out"]))
                .outbound(cfg::plugin(
                    "shadowtls-out",
                    &fixture.path()?,
                    None,
                    &json!({
                        "password": UPSTREAM_PASSWORD,
                        "server_name": tls::SERVER_NAME,
                        "certificate": certificate,
                    })
                    .to_string(),
                ))
                .outbound(cfg::shadowsocks(
                    "ss-out",
                    server_addr,
                    SS_METHOD,
                    SS_PASSWORD,
                ));
            client_deployment(node, origins, net)
                .await?
                .keep(server, false)?
        }
    };
    Ok(deployment.hold(site).hold(link))
}

/// `socks -> trojan over TLS -> sing-box server -> origin`, where the client is
/// leaf with a Go plugin for each layer, or sing-box.
async fn deploy_trojan_tls(client: GoChain) -> Result<Deployment> {
    let (origins, net) = origins().await?;
    let server = UpstreamServer::sing_box_trojan_server(
        "trojan-sing-box-server",
        net::loopback(net::reserve_dual_port()?),
        TROJAN_PASSWORD,
    )
    .await?;
    // Where the internet would be, when the case simulates a link.
    let (server_addr, link) = link::dial(server.addr()).await?;
    let deployment = match client {
        GoChain::SingBox => {
            let socks = net::loopback(net::reserve_dual_port()?);
            let sing_box = UpstreamServer::sing_box_client(
                "trojan-sing-box-client",
                socks,
                vec![json!({
                    "type": "trojan",
                    "tag": "trojan-out",
                    "server": server_addr.ip().to_string(),
                    "server_port": server_addr.port(),
                    "password": TROJAN_PASSWORD,
                    "tls": {
                        "enabled": true,
                        "server_name": tls::SERVER_NAME,
                        "insecure": true,
                    },
                })],
            )
            .await?;
            Deployment::new(net(socks), vec![], origins)
                .keep(sing_box, true)?
                .keep(server, false)?
        }
        GoChain::Plugins => {
            let node = Node::new("client")
                .socks_inbound()?
                .outbound(cfg::chain("trojan-chain", &["tls-out", "trojan-out"]))
                .outbound(tls_actor(Stage::Plugin(Fixture::TlsCabiGo))?)
                .outbound(trojan_actor(
                    Stage::Plugin(Fixture::TrojanCabiGo),
                    server_addr,
                )?);
            client_deployment(node, origins, net)
                .await?
                .keep(server, false)?
        }
    };
    Ok(deployment.hold(link))
}

/// `socks -> shadowsocks client -> sing-box shadowsocks server -> origin`,
/// where the client is leaf's own outbound or sing-box. The server is outside
/// both, so neither side's processor time includes it.
async fn deploy_calibration(leaf: bool) -> Result<Deployment> {
    let (origins, net) = origins().await?;
    let ss_port = net::reserve_dual_port()?;
    let server = UpstreamServer::sing_box_shadowsocks_server(
        "calibration-sing-box-server",
        net::loopback(ss_port),
        SS_METHOD,
        SS_PASSWORD,
    )
    .await?;
    // Where the internet would be, when the case simulates a link.
    let (server_addr, link) = link::dial(server.addr()).await?;
    let deployment = if leaf {
        let node = Node::new("client")
            .socks_inbound()?
            .outbound(cfg::shadowsocks(
                "ss-out",
                server_addr,
                SS_METHOD,
                SS_PASSWORD,
            ));
        client_deployment(node, origins, net)
            .await?
            .keep(server, false)?
    } else {
        let socks = net::loopback(net::reserve_dual_port()?);
        let sing_box = UpstreamServer::sing_box_client(
            "calibration-sing-box-client",
            socks,
            vec![json!({
                "type": "shadowsocks",
                "tag": "ss-out",
                "server": server_addr.ip().to_string(),
                "server_port": server_addr.port(),
                "method": SS_METHOD,
                "password": SS_PASSWORD,
            })],
        )
        .await?;
        Deployment::new(net(socks), vec![], origins)
            .keep(sing_box, true)?
            .keep(server, false)?
    };
    Ok(deployment.hold(link))
}

/// Starts a topology's leaf client: in this process, or, in a realistic case,
/// as the leaf binary, so that its processor time can be counted alone as
/// sing-box's is.
async fn client_deployment(
    node: Node,
    origins: Vec<Origin>,
    net: impl FnOnce(SocketAddr) -> Net,
) -> Result<Deployment> {
    if link::current().is_some() {
        let apart = CliNode::start("client", &node).await?;
        Ok(Deployment::new(net(apart.socks_addr()), vec![], origins).keep_apart(apart))
    } else {
        let node = node.start().await?;
        Ok(Deployment::new(
            net(node.socks_addr()?),
            vec![node],
            origins,
        ))
    }
}

/// The TLS stage layers over the next actor, so it names no endpoint whichever
/// implementation fills it.
pub(crate) fn tls_actor(stage: Stage) -> Result<Value> {
    Ok(match stage {
        Stage::Native => cfg::tls("tls-out", tls::SERVER_NAME, true),
        Stage::Plugin(fixture) => cfg::plugin(
            "tls-out",
            &fixture.path()?,
            None,
            &serde_json::json!({ "server_name": tls::SERVER_NAME, "insecure": true }).to_string(),
        ),
    })
}

/// The trojan stage is the one that names the server, so it carries the
/// endpoint in both forms.
pub(crate) fn trojan_actor(stage: Stage, server: SocketAddr) -> Result<Value> {
    Ok(match stage {
        Stage::Native => cfg::trojan("trojan-out", server, TROJAN_PASSWORD),
        Stage::Plugin(fixture) => cfg::plugin(
            "trojan-out",
            &fixture.path()?,
            Some(server),
            TROJAN_PASSWORD,
        ),
    })
}
