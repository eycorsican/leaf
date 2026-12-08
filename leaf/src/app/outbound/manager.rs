use std::{
    collections::{hash_map, HashMap},
    convert::From,
    sync::Arc,
};

#[cfg(feature = "outbound-select")]
use tokio::sync::RwLock;

use anyhow::{anyhow, Result};
use futures::future::AbortHandle;
use protobuf::Message;
use tracing::{debug, trace, warn};

#[cfg(feature = "outbound-chain")]
use crate::proxy::chain;
#[cfg(feature = "outbound-failover")]
use crate::proxy::failover;
#[cfg(feature = "outbound-mptp")]
use crate::proxy::mptp;
#[cfg(feature = "outbound-static")]
use crate::proxy::r#static;
#[cfg(feature = "outbound-select")]
use crate::proxy::select;
#[cfg(feature = "outbound-standby")]
use crate::proxy::standby;
#[cfg(feature = "outbound-tryall")]
use crate::proxy::tryall;

#[cfg(feature = "outbound-amux")]
use crate::proxy::amux;
#[cfg(feature = "outbound-direct")]
use crate::proxy::direct;
#[cfg(feature = "outbound-drop")]
use crate::proxy::drop;
#[cfg(feature = "outbound-obfs")]
use crate::proxy::obfs;
#[cfg(feature = "outbound-quic")]
use crate::proxy::quic;
#[cfg(feature = "outbound-reality")]
use crate::proxy::reality;
#[cfg(feature = "outbound-redirect")]
use crate::proxy::redirect;
#[cfg(feature = "outbound-shadowsocks")]
use crate::proxy::shadowsocks;
#[cfg(feature = "outbound-socks")]
use crate::proxy::socks;
#[cfg(feature = "outbound-tls")]
use crate::proxy::tls;
#[cfg(feature = "outbound-trojan")]
use crate::proxy::trojan;
#[cfg(feature = "outbound-vless")]
use crate::proxy::vless;
#[cfg(feature = "outbound-vmess")]
use crate::proxy::vmess;
#[cfg(feature = "outbound-ws")]
use crate::proxy::ws;

use crate::{
    app::SyncDnsClient,
    config::{self, Outbound},
    proxy::{outbound::HandlerBuilder, *},
};

#[cfg(feature = "outbound-select")]
use super::selector::OutboundSelector;

/// The health state of every `standby` group of a runtime, for
/// `network_changed`; the same list across reloads, its groups replaced.
#[cfg(feature = "outbound-standby")]
pub type StandbyGroups = Arc<std::sync::Mutex<Vec<Arc<standby::Group>>>>;

pub struct OutboundManager {
    handlers: HashMap<String, AnyOutboundHandler>,
    #[cfg(feature = "outbound-standby")]
    standby_groups: StandbyGroups,
    #[cfg(feature = "plugin")]
    external_handlers: super::plugin::ExternalHandlers,
    /// Every plugin outbound, and where it stands.
    #[cfg(feature = "plugin")]
    plugin_slots: Vec<Arc<super::plugin::PluginOutboundSlot>>,
    #[cfg(feature = "outbound-select")]
    selectors: Arc<super::Selectors>,
    default_handler: Option<String>,
    abort_handles: Vec<AbortHandle>,
}

struct HandlerCacheEntry<'a> {
    tag: &'a str,
    handler: AnyOutboundHandler,
    protocol: &'a str,
    settings: &'a Vec<u8>,
}

impl OutboundManager {
    #[allow(clippy::type_complexity)]
    fn load_handlers(
        outbounds: &[Outbound],
        dns_client: SyncDnsClient,
        handlers: &mut HashMap<String, AnyOutboundHandler>,
        #[cfg(feature = "plugin")] external_handlers: &mut super::plugin::ExternalHandlers,
        #[cfg(feature = "plugin")] plugins: &mut super::plugin::PluginOutbounds,
        default_handler: &mut Option<String>,
        abort_handles: &mut Vec<AbortHandle>,
        #[cfg(feature = "outbound-standby")] standby_groups: &mut Vec<Arc<standby::Group>>,
    ) -> Result<()> {
        // If there are multiple outbounds with the same setting, we would want
        // a shared one to reduce memory usage. This vector is used as a cache for
        // unseen outbounds so we can reuse them later.
        let mut cached_handlers: Vec<HandlerCacheEntry> = Vec::new();

        'loop1: for outbound in outbounds.iter() {
            let tag = String::from(&outbound.tag);
            if handlers.contains_key(&tag) {
                continue;
            }
            if default_handler.is_none() {
                default_handler.replace(String::from(&outbound.tag));
                debug!("default handler [{}]", &outbound.tag);
            }

            // Check whether an identical one already exist.
            for e in cached_handlers.iter() {
                if e.protocol == outbound.protocol && e.settings == &outbound.settings {
                    trace!("add handler [{}] cloned from [{}]", &tag, &e.tag);
                    handlers.insert(tag.clone(), e.handler.clone());
                    continue 'loop1;
                }
            }

            let h: AnyOutboundHandler = match outbound.protocol.as_str() {
                #[cfg(feature = "outbound-direct")]
                "direct" => HandlerBuilder::default()
                    .tag(tag.clone())
                    .stream_handler(Arc::new(direct::StreamHandler))
                    .datagram_handler(Arc::new(direct::DatagramHandler))
                    .is_direct(true)
                    .build(),
                #[cfg(feature = "outbound-drop")]
                "drop" => HandlerBuilder::default()
                    .tag(tag.clone())
                    .stream_handler(Arc::new(drop::StreamHandler))
                    .datagram_handler(Arc::new(drop::DatagramHandler))
                    .build(),
                #[cfg(feature = "outbound-redirect")]
                "redirect" => {
                    let settings =
                        config::RedirectOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let stream = Arc::new(redirect::StreamHandler {
                        address: settings.address.clone(),
                        port: settings.port as u16,
                    });
                    let datagram = Arc::new(redirect::DatagramHandler {
                        address: settings.address,
                        port: settings.port as u16,
                    });
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .datagram_handler(datagram)
                        .build()
                }
                #[cfg(feature = "outbound-socks")]
                "socks" => {
                    let settings =
                        config::SocksOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    // Authentication is keyed on the username, as on the
                    // inbound, so a password alone would quietly turn it off.
                    if settings.username.is_empty() && !settings.password.is_empty() {
                        return Err(anyhow!(
                            "invalid [{}] outbound settings: password is set without a username",
                            &tag
                        ));
                    }
                    let stream = Arc::new(socks::outbound::StreamHandler {
                        address: settings.address.clone(),
                        port: settings.port as u16,
                        username: settings.username.clone(),
                        password: settings.password.clone(),
                    });
                    let datagram = Arc::new(socks::outbound::DatagramHandler {
                        address: settings.address.clone(),
                        port: settings.port as u16,
                        username: settings.username.clone(),
                        password: settings.password.clone(),
                        dns_client: dns_client.clone(),
                    });
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .datagram_handler(datagram)
                        .build()
                }
                #[cfg(feature = "outbound-shadowsocks")]
                "shadowsocks" => {
                    let settings =
                        config::ShadowsocksOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let stream = Arc::new(shadowsocks::outbound::StreamHandler::new(
                        settings.address.clone(),
                        settings.port as u16,
                        settings.method.clone(),
                        settings.password.clone(),
                        settings.prefix.as_ref().cloned(),
                    )?);
                    let datagram = Arc::new(shadowsocks::outbound::DatagramHandler {
                        address: settings.address,
                        port: settings.port as u16,
                        cipher: settings.method,
                        password: settings.password,
                    });
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .datagram_handler(datagram)
                        .build()
                }
                #[cfg(feature = "outbound-obfs")]
                "obfs" => {
                    let settings =
                        config::ObfsOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let stream = match &*settings.method {
                        "http" => Arc::new(obfs::HttpObfsStreamHandler::new(
                            settings.path.as_bytes(),
                            settings.host.as_bytes(),
                        )) as _,
                        "tls" => {
                            Arc::new(obfs::TlsObfsStreamHandler::new(settings.host.as_bytes())) as _
                        }
                        method => {
                            return Err(anyhow!(
                                "invalid [{}] outbound settings: unknown obfs method {}",
                                &tag,
                                method
                            ))
                        }
                    };
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .build()
                }
                #[cfg(feature = "outbound-trojan")]
                "trojan" => {
                    let settings =
                        config::TrojanOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let stream = Arc::new(trojan::outbound::StreamHandler {
                        address: settings.address.clone(),
                        port: settings.port as u16,
                        password: settings.password.clone(),
                    });
                    let datagram = Arc::new(trojan::outbound::DatagramHandler {
                        address: settings.address,
                        port: settings.port as u16,
                        password: settings.password,
                    });
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .datagram_handler(datagram)
                        .build()
                }
                #[cfg(feature = "outbound-vmess")]
                "vmess" => {
                    let settings =
                        config::VMessOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let stream = Arc::new(vmess::outbound::StreamHandler {
                        address: settings.address.clone(),
                        port: settings.port as u16,
                        uuid: settings.uuid.clone(),
                        security: settings.security.clone(),
                    });
                    let datagram = Arc::new(vmess::outbound::DatagramHandler {
                        address: settings.address.clone(),
                        port: settings.port as u16,
                        uuid: settings.uuid.clone(),
                        security: settings.security.clone(),
                    });
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .datagram_handler(datagram)
                        .build()
                }
                #[cfg(feature = "outbound-vless")]
                "vless" => {
                    let settings =
                        config::VlessOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let stream = Arc::new(vless::outbound::StreamHandler {
                        address: settings.address.clone(),
                        port: settings.port as u16,
                        uuid: settings.uuid.clone(),
                    });
                    let datagram = Arc::new(vless::outbound::DatagramHandler {
                        address: settings.address.clone(),
                        port: settings.port as u16,
                        uuid: settings.uuid.clone(),
                    });
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .datagram_handler(datagram)
                        .build()
                }
                #[cfg(feature = "outbound-reality")]
                "reality" => {
                    let settings =
                        config::RealityOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let stream = Arc::new(reality::outbound::StreamHandler {
                        server_name: settings.server_name.clone(),
                        public_key: settings.public_key.clone(),
                        short_id: settings.short_id.clone(),
                    });
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .build()
                }
                #[cfg(feature = "outbound-tls")]
                "tls" => {
                    let settings =
                        config::TlsOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let certificate = if settings.certificate.is_empty() {
                        None
                    } else {
                        Some(settings.certificate.clone())
                    };
                    let certificate_key = if settings.certificate_key.is_empty() {
                        None
                    } else {
                        Some(settings.certificate_key.clone())
                    };
                    let ech_config_list = if settings.ech_config_list.is_empty() {
                        None
                    } else {
                        Some(settings.ech_config_list.clone())
                    };
                    let stream = Arc::new(tls::outbound::StreamHandler::new(
                        settings.server_name.clone(),
                        settings.alpn.clone(),
                        certificate,
                        certificate_key,
                        settings.insecure,
                        settings.ech,
                        settings.ech_disable_dns_lookup,
                        ech_config_list,
                        dns_client.clone(),
                    )?);
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .build()
                }
                #[cfg(feature = "outbound-ws")]
                "ws" => {
                    let settings =
                        config::WebSocketOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let stream = Arc::new(ws::outbound::StreamHandler {
                        path: settings.path.clone(),
                        headers: settings.headers.clone(),
                    });
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .build()
                }
                #[cfg(feature = "outbound-quic")]
                "quic" => {
                    let settings =
                        config::QuicOutboundSettings::parse_from_bytes(&outbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                    let server_name = if settings.server_name.is_empty() {
                        None
                    } else {
                        Some(settings.server_name.clone())
                    };
                    let certificate = if settings.certificate.is_empty() {
                        None
                    } else {
                        Some(settings.certificate.clone())
                    };
                    let certificate_key = if settings.certificate_key.is_empty() {
                        None
                    } else {
                        Some(settings.certificate_key.clone())
                    };
                    let stream = Arc::new(quic::outbound::StreamHandler::new(
                        settings.address.clone(),
                        settings.port as u16,
                        server_name,
                        settings.alpn.clone(),
                        certificate,
                        certificate_key,
                        dns_client.clone(),
                    ));
                    HandlerBuilder::default()
                        .tag(tag.clone())
                        .stream_handler(stream)
                        .build()
                }
                _ => continue,
            };
            cached_handlers.push(HandlerCacheEntry {
                tag: &outbound.tag,
                handler: h.clone(),
                protocol: &outbound.protocol,
                settings: &outbound.settings,
            });
            trace!("add handler [{}]", &tag);
            handlers.insert(tag, h);
        }

        drop(cached_handlers);

        // FIXME a better way to find outbound deps?
        for _i in 0..8 {
            'outbounds: for outbound in outbounds.iter() {
                let tag = String::from(&outbound.tag);
                if handlers.contains_key(&tag) {
                    continue;
                }
                match outbound.protocol.as_str() {
                    #[cfg(feature = "outbound-tryall")]
                    "tryall" => {
                        let settings =
                            config::TryAllOutboundSettings::parse_from_bytes(&outbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] outbound settings: {}", &tag, e)
                                })?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            } else {
                                continue 'outbounds;
                            }
                        }
                        if actors.is_empty() {
                            continue;
                        }
                        let stream = Arc::new(tryall::StreamHandler {
                            actors: actors.clone(),
                            delay_base: settings.delay_base,
                            dns_client: dns_client.clone(),
                        });
                        let datagram = Arc::new(tryall::DatagramHandler {
                            actors,
                            delay_base: settings.delay_base,
                            dns_client: dns_client.clone(),
                        });
                        let handler = HandlerBuilder::default()
                            .tag(tag.clone())
                            .stream_handler(stream)
                            .datagram_handler(datagram)
                            .build();
                        handlers.insert(tag.clone(), handler);
                        trace!(
                            "added handler [{}] with actors: {}",
                            &tag,
                            settings.actors.join(",")
                        );
                    }
                    #[cfg(feature = "outbound-static")]
                    "static" => {
                        let settings =
                            config::StaticOutboundSettings::parse_from_bytes(&outbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] outbound settings: {}", &tag, e)
                                })?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            } else {
                                continue 'outbounds;
                            }
                        }
                        if actors.is_empty() {
                            continue;
                        }
                        let stream = Arc::new(r#static::StreamHandler::new(
                            actors.clone(),
                            &settings.method,
                        )?);
                        let datagram =
                            Arc::new(r#static::DatagramHandler::new(actors, &settings.method)?);
                        let handler = HandlerBuilder::default()
                            .tag(tag.clone())
                            .stream_handler(stream)
                            .datagram_handler(datagram)
                            .build();
                        handlers.insert(tag.clone(), handler);
                        trace!(
                            "added handler [{}] with actors: {}",
                            &tag,
                            settings.actors.join(",")
                        );
                    }
                    #[cfg(feature = "outbound-failover")]
                    "failover" => {
                        let settings =
                            config::FailOverOutboundSettings::parse_from_bytes(&outbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] outbound settings: {}", &tag, e)
                                })?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            } else {
                                continue 'outbounds;
                            }
                        }
                        if actors.is_empty() {
                            continue;
                        }
                        // Waits for its last resort like for its actors: a
                        // tag not loaded yet would otherwise be taken for
                        // none at all, and a group meant to fall back would
                        // quietly not.
                        // A tag that names no outbound at all is a mistake, not
                        // one to wait for: waiting would end with the group
                        // never loaded.
                        let last_resort = match settings.last_resort.as_ref() {
                            Some(last_resort_tag) => match handlers.get(last_resort_tag) {
                                Some(a) => Some(a.clone()),
                                None if outbounds.iter().any(|o| &o.tag == last_resort_tag) => {
                                    continue 'outbounds
                                }
                                None => {
                                    return Err(anyhow!(
                                        "invalid [{}] outbound settings: last resort [{}] is not an outbound",
                                        &tag,
                                        last_resort_tag
                                    ))
                                }
                            },
                            None => None,
                        };
                        let health_check_target = failover::HealthCheckTarget::parse(
                            &settings.health_check_tcp_destination,
                            &settings.health_check_udp_destination,
                        )
                        .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                        let (stream, mut stream_abort_handles) = failover::StreamHandler::new(
                            actors.clone(),
                            settings.fail_timeout,
                            settings.health_check,
                            settings.check_interval,
                            settings.failover,
                            settings.fallback_cache,
                            settings.cache_size as usize,
                            settings.cache_timeout as u64,
                            last_resort.clone(),
                            settings.health_check_timeout,
                            settings.health_check_delay,
                            settings.health_check_active,
                            settings.health_check_prefers.clone(),
                            settings.health_check_on_start,
                            settings.health_check_wait,
                            settings.health_check_attempts,
                            settings.health_check_success_percentage,
                            health_check_target.clone(),
                            dns_client.clone(),
                        );
                        let (datagram, mut datagram_abort_handles) = failover::DatagramHandler::new(
                            actors,
                            settings.fail_timeout,
                            settings.health_check,
                            settings.check_interval,
                            settings.failover,
                            last_resort,
                            settings.health_check_timeout,
                            settings.health_check_delay,
                            settings.health_check_active,
                            settings.health_check_prefers,
                            settings.health_check_on_start,
                            settings.health_check_wait,
                            settings.health_check_attempts,
                            settings.health_check_success_percentage,
                            health_check_target,
                            dns_client.clone(),
                        );
                        let handler = HandlerBuilder::default()
                            .tag(tag.clone())
                            .stream_handler(Arc::new(stream))
                            .datagram_handler(Arc::new(datagram))
                            .build();
                        handlers.insert(tag.clone(), handler);
                        abort_handles.append(&mut stream_abort_handles);
                        abort_handles.append(&mut datagram_abort_handles);
                        trace!(
                            "added handler [{}] with actors: {}",
                            &tag,
                            settings.actors.join(",")
                        );
                    }
                    #[cfg(feature = "outbound-standby")]
                    "standby" => {
                        let settings = config::StandbyOutboundSettings::parse_from_bytes(
                            &outbound.settings,
                        )
                        .map_err(|e| anyhow!("invalid [{}] outbound settings: {}", &tag, e))?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            } else {
                                continue 'outbounds;
                            }
                        }
                        if actors.is_empty() {
                            continue;
                        }
                        let ms = |v: u32| std::time::Duration::from_millis(v as u64);
                        let secs = |v: u32| std::time::Duration::from_secs(v as u64);
                        let params = standby::Params {
                            stagger: ms(settings.stagger_ms),
                            timeout: ms(settings.timeout_ms),
                            down_after: settings.down_after.max(1),
                            retry_min: secs(settings.retry_min.max(1)),
                            retry_max: secs(settings.retry_max.max(settings.retry_min.max(1))),
                            response_timeout: ms(settings.response_timeout_ms),
                            early_death: ms(settings.early_death_ms),
                            half_life: ms(settings.half_life_ms),
                            stable: ms(settings.stable_ms),
                            discover_stagger: ms(settings.discover_stagger_ms),
                            max_parallel: settings.max_parallel.max(1) as usize,
                            shuffle: settings.shuffle,
                            state_dir: settings.state_dir.clone(),
                            retry_grace: ms(settings.retry_grace_ms),
                            probation_share: settings.probation_share.max(1),
                            ..Default::default()
                        };
                        let file = standby::state_file(&tag, &settings.state_dir);
                        let group = Arc::new(standby::Group::new(
                            tag.clone(),
                            settings.actors.clone(),
                            params,
                            Some(file),
                        ));
                        standby_groups.push(group.clone());
                        let handler = HandlerBuilder::default()
                            .tag(tag.clone())
                            .stream_handler(Arc::new(standby::StreamHandler::new(
                                actors.clone(),
                                group.clone(),
                                dns_client.clone(),
                            )))
                            .datagram_handler(Arc::new(standby::DatagramHandler::new(
                                actors,
                                group,
                                dns_client.clone(),
                            )))
                            .build();
                        handlers.insert(tag.clone(), handler);
                        trace!(
                            "added handler [{}] with actors: {}",
                            &tag,
                            settings.actors.join(",")
                        );
                    }
                    #[cfg(feature = "outbound-amux")]
                    "amux" => {
                        let settings =
                            config::AMuxOutboundSettings::parse_from_bytes(&outbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] outbound settings: {}", &tag, e)
                                })?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            } else {
                                continue 'outbounds;
                            }
                        }
                        let (stream, mut stream_abort_handles) = amux::outbound::StreamHandler::new(
                            settings.address.clone(),
                            settings.port as u16,
                            actors.clone(),
                            settings.max_accepts as usize,
                            settings.concurrency as usize,
                            settings.max_recv_bytes as usize,
                            settings.max_lifetime,
                            dns_client.clone(),
                        );
                        let handler = HandlerBuilder::default()
                            .tag(tag.clone())
                            .stream_handler(Arc::new(stream))
                            .build();
                        handlers.insert(tag.clone(), handler);
                        abort_handles.append(&mut stream_abort_handles);
                        trace!(
                            "added handler [{}] with actors: {}",
                            &tag,
                            settings.actors.join(",")
                        );
                    }
                    #[cfg(feature = "outbound-chain")]
                    "chain" => {
                        let settings =
                            config::ChainOutboundSettings::parse_from_bytes(&outbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] outbound settings: {}", &tag, e)
                                })?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            } else {
                                continue 'outbounds;
                            }
                        }
                        if actors.is_empty() {
                            continue;
                        }
                        let stream = Arc::new(chain::outbound::StreamHandler {
                            actors: actors.clone(),
                        });
                        let datagram = Arc::new(chain::outbound::DatagramHandler {
                            actors: actors.clone(),
                        });
                        let handler = HandlerBuilder::default()
                            .tag(tag.clone())
                            .stream_handler(stream)
                            .datagram_handler(datagram)
                            .build();
                        handlers.insert(tag.clone(), handler);
                        trace!(
                            "added handler [{}] with actors: {}",
                            &tag,
                            settings.actors.join(",")
                        );
                    }
                    #[cfg(feature = "outbound-mptp")]
                    "mptp" => {
                        let settings =
                            config::MptpOutboundSettings::parse_from_bytes(&outbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] outbound settings: {}", &tag, e)
                                })?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            } else {
                                continue 'outbounds;
                            }
                        }
                        if actors.is_empty() {
                            continue;
                        }
                        let stream = Arc::new(mptp::outbound::stream::Handler {
                            actors: actors.clone(),
                            address: settings.address.clone(),
                            port: settings.port as u16,
                            dns_client: dns_client.clone(),
                        });
                        let handler = HandlerBuilder::default()
                            .tag(tag.clone())
                            .stream_handler(stream.clone())
                            .datagram_handler(stream)
                            .build();
                        handlers.insert(tag.clone(), handler);
                        trace!(
                            "added handler [{}] with actors: {}",
                            &tag,
                            settings.actors.join(",")
                        );
                    }
                    #[cfg(feature = "plugin")]
                    "plugin" => {
                        let settings =
                            config::PluginOutboundSettings::parse_from_bytes(&outbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] outbound settings: {}", &tag, e)
                                })?;
                        let plugin_config = super::plugin::PluginOutboundConfig {
                            host: if settings.host.is_empty() {
                                None
                            } else {
                                Some(settings.host.clone())
                            },
                            port: if settings.port == 0 {
                                None
                            } else {
                                Some(settings.port as u16)
                            },
                            args: settings.args.clone(),
                            sha256: if settings.sha256.is_empty() {
                                None
                            } else {
                                Some(settings.sha256.clone())
                            },
                        };
                        let strict = super::plugin::strict();
                        // A builtin the client has wins; `path` and `url` are
                        // for the client that does not have it. That is what
                        // lets one config serve a desktop client that loads
                        // files and a mobile one that cannot.
                        let loaded: Result<()> = if !settings.builtin.is_empty()
                            && super::plugin::is_builtin_plugin(&settings.builtin)
                        {
                            unsafe {
                                external_handlers.new_builtin_handler(
                                    &settings.builtin,
                                    &tag,
                                    plugin_config.clone(),
                                )
                            }
                            .map_err(Into::into)
                        } else if !settings.path.is_empty() {
                            unsafe {
                                external_handlers.new_handler(
                                    settings.path.clone(),
                                    &tag,
                                    plugin_config.clone(),
                                )
                            }
                            .map_err(Into::into)
                        } else if !settings.url.is_empty() {
                            // With plugin-fetch, the start points every plugin
                            // the cache holds at its file, so one still named
                            // by url alone is one to download. That happens
                            // in the background, and the outbound waits for
                            // it.
                            #[cfg(feature = "plugin-fetch")]
                            if !strict {
                                let slot = super::plugin::PluginOutboundSlot::loading(&tag);
                                plugins.pending.push(super::plugin::PendingPlugin {
                                    slot: slot.clone(),
                                    name: if settings.name.is_empty() {
                                        tag.clone()
                                    } else {
                                        settings.name.clone()
                                    },
                                    url: settings.url.clone(),
                                    sha256: settings.sha256.trim().to_ascii_lowercase(),
                                    size: (settings.size != 0).then_some(settings.size),
                                    config: plugin_config.clone(),
                                });
                                handlers.insert(tag.clone(), pending_plugin_handler(&tag, &slot));
                                plugins.slots.push(slot);
                                debug!("plugin outbound [{}] will load once downloaded", &tag);
                                continue;
                            }
                            Err(anyhow!(
                                "it names its plugin by url, and this build cannot download \
                                 plugins; rebuild with `--features leaf/plugin-fetch`, or give \
                                 the plugin a path",
                            ))
                        } else if !settings.builtin.is_empty() {
                            let built_in = super::plugin::builtin_plugin_names();
                            Err(anyhow!(
                                "it uses builtin plugin [{}], which this client was not built \
                                 with (it has: {}); give the plugin a path or a url to fall \
                                 back on",
                                settings.builtin,
                                if built_in.is_empty() {
                                    "none".to_string()
                                } else {
                                    built_in.join(", ")
                                }
                            ))
                        } else {
                            return Err(anyhow!(
                                "invalid [{}] outbound settings: plugin path is empty",
                                &tag
                            ));
                        };
                        if let Err(e) = loaded {
                            let e = anyhow!("failed to load plugin outbound [{}]: {:#}", &tag, e);
                            if strict {
                                return Err(e);
                            }
                            // Not the start's problem: the outbound is there,
                            // fails every request, and a group that has
                            // somewhere else to send them does.
                            warn!("{}; requests to it fail until a reload or restart", e);
                            let slot =
                                super::plugin::PluginOutboundSlot::failed(&tag, format!("{:#}", e));
                            handlers.insert(tag.clone(), pending_plugin_handler(&tag, &slot));
                            plugins.slots.push(slot);
                            continue;
                        }
                        // A plugin exports a stream engine, a datagram engine
                        // or both, and the handler carries whichever it has:
                        // the UDP path never asks for a stream, so a UDP-only
                        // protocol needs no stream engine to stand in an
                        // outbound. `new_handler` has already refused a
                        // descriptor that exports neither.
                        let mut builder = HandlerBuilder::default().tag(tag.clone());
                        if let Some(stream_handler) = external_handlers.get_stream_handler(&tag) {
                            builder = builder.stream_handler(Arc::new(
                                super::plugin::ExternalOutboundStreamHandlerProxy(stream_handler),
                            ));
                        }
                        if let Some(datagram_handler) = external_handlers.get_datagram_handler(&tag)
                        {
                            builder = builder.datagram_handler(Arc::new(
                                super::plugin::ExternalOutboundDatagramHandlerProxy(
                                    datagram_handler,
                                ),
                            ));
                        }
                        let handler = builder.build();
                        handlers.insert(tag.clone(), handler);
                        plugins
                            .slots
                            .push(super::plugin::PluginOutboundSlot::ready(&tag));
                        trace!("added handler [{}]", &tag,);
                    }
                    // Said out loud rather than skipped. Every other protocol
                    // this build lacks is one the config could route around;
                    // a plugin outbound that quietly disappears takes its
                    // layer of a chain with it, and the operator asked for
                    // that layer.
                    #[cfg(not(feature = "plugin"))]
                    "plugin" => {
                        return Err(anyhow!(
                            "outbound [{}] is a plugin outbound, but this build has no plugin \
                             support compiled in",
                            &tag
                        ));
                    }
                    _ => continue,
                }
            }
        }

        Ok(())
    }

    #[allow(unused_variables)]
    fn load_selectors(
        outbounds: &[Outbound],
        handlers: &mut HashMap<String, AnyOutboundHandler>,
        #[cfg(feature = "plugin")] external_handlers: &mut super::plugin::ExternalHandlers,

        #[cfg(feature = "outbound-select")] selectors: &mut super::Selectors,
    ) -> Result<()> {
        // FIXME a better way to find outbound deps?
        for _i in 0..8 {
            #[allow(unused_labels)]
            'outbounds: for outbound in outbounds.iter() {
                let tag = String::from(&outbound.tag);
                if handlers.contains_key(&tag) {
                    continue;
                }
                #[cfg(feature = "outbound-select")]
                {
                    if selectors.contains_key(&tag) {
                        continue;
                    }
                }
                #[allow(clippy::single_match)]
                match outbound.protocol.as_str() {
                    #[cfg(feature = "outbound-select")]
                    "select" => {
                        let settings =
                            config::SelectOutboundSettings::parse_from_bytes(&outbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] outbound settings: {}", &tag, e)
                                })?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            } else {
                                continue 'outbounds;
                            }
                        }
                        if actors.is_empty() {
                            continue;
                        }

                        let actors_tags: Vec<String> =
                            actors.iter().map(|x| x.tag().to_owned()).collect();

                        use std::sync::atomic::AtomicUsize;
                        let selected = Arc::new(AtomicUsize::new(0));

                        let mut selector =
                            OutboundSelector::new(tag.clone(), actors_tags, selected.clone());
                        if let Ok(Some(selected)) = super::selector::get_selected_from_cache(&tag) {
                            // FIXME handle error
                            let _ = selector.set_selected(&selected);
                        } else {
                            let _ = selector.set_selected(&settings.actors[0]);
                        }
                        let selector = Arc::new(RwLock::new(selector));

                        let stream = Arc::new(select::StreamHandler {
                            actors: actors.clone(),
                            selected: selected.clone(),
                        });
                        let datagram = Arc::new(select::DatagramHandler { actors, selected });

                        #[cfg(feature = "outbound-select")]
                        {
                            selectors.insert(tag.clone(), selector);
                        }

                        let handler = HandlerBuilder::default()
                            .tag(tag.clone())
                            .stream_handler(stream)
                            .datagram_handler(datagram)
                            .build();
                        handlers.insert(tag.clone(), handler);
                        trace!(
                            "added handler [{}] with actors: {}",
                            &tag,
                            settings.actors.join(",")
                        );
                    }
                    _ => continue,
                }
            }
        }

        Ok(())
    }

    // TODO make this non-async?
    pub async fn reload(
        &mut self,
        outbounds: &[Outbound],
        dns_client: SyncDnsClient,
    ) -> Result<()> {
        // Save outound select states.
        #[cfg(feature = "outbound-select")]
        let selected_outbounds: HashMap<String, String> = {
            let mut m = HashMap::new();
            for (k, v) in self.selectors.iter() {
                m.insert(k.to_owned(), v.read().await.get_selected_tag());
            }
            m
        };

        // Load new outbounds.
        let mut handlers: HashMap<String, AnyOutboundHandler> = HashMap::new();

        #[cfg(feature = "plugin")]
        let mut external_handlers = super::plugin::ExternalHandlers::new();
        #[cfg(feature = "plugin")]
        let mut plugins = super::plugin::PluginOutbounds::default();
        let mut default_handler: Option<String> = None;
        let mut abort_handles: Vec<AbortHandle> = Vec::new();
        #[cfg(feature = "outbound-standby")]
        let mut standby_groups = Vec::new();

        #[cfg(feature = "outbound-select")]
        let mut selectors: super::Selectors = HashMap::new();

        for _i in 0..4 {
            Self::load_handlers(
                outbounds,
                dns_client.clone(),
                &mut handlers,
                #[cfg(feature = "plugin")]
                &mut external_handlers,
                #[cfg(feature = "plugin")]
                &mut plugins,
                &mut default_handler,
                &mut abort_handles,
                #[cfg(feature = "outbound-standby")]
                &mut standby_groups,
            )?;
            Self::load_selectors(
                outbounds,
                &mut handlers,
                #[cfg(feature = "plugin")]
                &mut external_handlers,
                #[cfg(feature = "outbound-select")]
                &mut selectors,
            )?;
        }

        // Restore outbound select states.
        #[cfg(feature = "outbound-select")]
        {
            for (k, v) in selected_outbounds.iter() {
                for (k2, v2) in selectors.iter_mut() {
                    if k == k2 {
                        let _ = v2.write().await.set_selected(v);
                    }
                }
            }
        }

        #[cfg(feature = "plugin")]
        let plugin_slots = plugins.start(dns_client.clone(), &mut abort_handles);

        // Abort spawned tasks inside handlers.
        for abort_handle in self.abort_handles.iter() {
            abort_handle.abort();
        }

        self.handlers = handlers;

        #[cfg(feature = "plugin")]
        {
            self.external_handlers = external_handlers;
            self.plugin_slots = plugin_slots;
        }
        #[cfg(feature = "outbound-select")]
        {
            self.selectors = Arc::new(selectors);
        }

        self.default_handler = default_handler;
        self.abort_handles = abort_handles;
        #[cfg(feature = "outbound-standby")]
        {
            *self.standby_groups.lock().unwrap() = standby_groups;
        }
        Ok(())
    }

    pub fn new(outbounds: &[Outbound], dns_client: SyncDnsClient) -> Result<Self> {
        let mut handlers: HashMap<String, AnyOutboundHandler> = HashMap::new();
        #[cfg(feature = "plugin")]
        let mut external_handlers = super::plugin::ExternalHandlers::new();
        #[cfg(feature = "plugin")]
        let mut plugins = super::plugin::PluginOutbounds::default();
        let mut default_handler: Option<String> = None;
        let mut abort_handles: Vec<AbortHandle> = Vec::new();
        #[cfg(feature = "outbound-standby")]
        let mut standby_groups = Vec::new();
        #[cfg(feature = "outbound-select")]
        let mut selectors: super::Selectors = HashMap::new();
        for _i in 0..4 {
            Self::load_handlers(
                outbounds,
                dns_client.clone(),
                &mut handlers,
                #[cfg(feature = "plugin")]
                &mut external_handlers,
                #[cfg(feature = "plugin")]
                &mut plugins,
                &mut default_handler,
                &mut abort_handles,
                #[cfg(feature = "outbound-standby")]
                &mut standby_groups,
            )?;
            Self::load_selectors(
                outbounds,
                &mut handlers,
                #[cfg(feature = "plugin")]
                &mut external_handlers,
                #[cfg(feature = "outbound-select")]
                &mut selectors,
            )?;
        }

        // An outbound still missing here waited for a tag that never loaded,
        // or is a protocol this build leaves out. Rules that name it find
        // nothing, so say which.
        for outbound in outbounds.iter() {
            if !handlers.contains_key(&outbound.tag) {
                warn!(
                    "outbound [{}] ({}) was not loaded: one of the outbounds it uses is missing, or this build does not include the protocol",
                    &outbound.tag, &outbound.protocol
                );
            }
        }

        #[cfg(feature = "plugin")]
        let plugin_slots = plugins.start(dns_client, &mut abort_handles);

        Ok(OutboundManager {
            handlers,
            #[cfg(feature = "outbound-standby")]
            standby_groups: Arc::new(std::sync::Mutex::new(standby_groups)),
            #[cfg(feature = "plugin")]
            external_handlers,
            #[cfg(feature = "plugin")]
            plugin_slots,

            #[cfg(feature = "outbound-select")]
            selectors: Arc::new(selectors),
            default_handler,
            abort_handles,
        })
    }

    pub fn add(&mut self, tag: String, handler: AnyOutboundHandler) {
        self.handlers.insert(tag, handler);
    }

    /// Every plugin outbound, by tag, and where it stands.
    #[cfg(feature = "plugin")]
    pub fn plugin_outbound_states(&self) -> Vec<(String, super::plugin::PluginOutboundState)> {
        self.plugin_slots
            .iter()
            .map(|slot| (slot.tag().to_string(), slot.state()))
            .collect()
    }

    pub fn get(&self, tag: &str) -> Option<AnyOutboundHandler> {
        self.handlers.get(tag).map(Clone::clone)
    }

    pub fn default_handler(&self) -> Option<String> {
        self.default_handler.clone()
    }

    pub fn handlers(&self) -> Handlers<'_> {
        Handlers {
            inner: self.handlers.values(),
        }
    }

    /// The runtime's `standby` groups (the same list across reloads).
    #[cfg(feature = "outbound-standby")]
    pub fn standby_groups(&self) -> StandbyGroups {
        self.standby_groups.clone()
    }

    #[cfg(feature = "outbound-select")]
    pub fn get_selector(&self, tag: &str) -> Option<Arc<RwLock<OutboundSelector>>> {
        self.selectors.get(tag).map(Clone::clone)
    }
}

pub struct Handlers<'a> {
    inner: hash_map::Values<'a, String, AnyOutboundHandler>,
}

impl<'a> Iterator for Handlers<'a> {
    type Item = &'a AnyOutboundHandler;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}

/// The outbound a plugin outbound gets while its plugin is not loaded: both
/// halves over `slot`, failing until it is filled.
#[cfg(feature = "plugin")]
fn pending_plugin_handler(
    tag: &str,
    slot: &Arc<super::plugin::PluginOutboundSlot>,
) -> AnyOutboundHandler {
    HandlerBuilder::default()
        .tag(tag.to_string())
        .stream_handler(Arc::new(super::plugin::PendingStreamHandler(slot.clone())))
        .datagram_handler(Arc::new(super::plugin::PendingDatagramHandler(
            slot.clone(),
        )))
        .build()
}
