use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use protobuf::Message;

use crate::app::dispatcher::Dispatcher;
use crate::app::nat_manager::NatManager;
use crate::config;
use crate::proxy;
use crate::proxy::AnyInboundHandler;
use crate::Runner;

#[cfg(feature = "inbound-amux")]
use crate::proxy::amux;
#[cfg(feature = "inbound-hc")]
use crate::proxy::hc;
#[cfg(feature = "inbound-http")]
use crate::proxy::http;
#[cfg(feature = "inbound-mptp")]
use crate::proxy::mptp;
#[cfg(all(feature = "inbound-nf", windows))]
use crate::proxy::nf;
#[cfg(feature = "inbound-quic")]
use crate::proxy::quic;
#[cfg(feature = "inbound-shadowsocks")]
use crate::proxy::shadowsocks;
#[cfg(feature = "inbound-socks")]
use crate::proxy::socks;
#[cfg(feature = "inbound-tls")]
use crate::proxy::tls;
#[cfg(feature = "inbound-trojan")]
use crate::proxy::trojan;
#[cfg(feature = "inbound-ws")]
use crate::proxy::ws;

#[cfg(feature = "inbound-chain")]
use crate::proxy::chain;

use super::network_listener::NetworkInboundListener;

#[cfg(feature = "inbound-cat")]
use super::cat_listener::CatInboundListener;

#[cfg(feature = "inbound-tun")]
use super::tun_listener::TunInboundListener;

pub struct InboundManager {
    network_listeners: HashMap<String, NetworkInboundListener>,
    #[cfg(feature = "inbound-tun")]
    tun_listener: Option<TunInboundListener>,
    #[cfg(feature = "inbound-cat")]
    cat_listener: Option<CatInboundListener>,
    tun_auto: bool,
}

impl InboundManager {
    pub fn new(
        inbounds: &[config::Inbound],
        dispatcher: Arc<Dispatcher>,
        nat_manager: Arc<NatManager>,
    ) -> Result<Self> {
        let mut handlers: HashMap<String, AnyInboundHandler> = HashMap::new();

        for inbound in inbounds.iter() {
            let tag = String::from(&inbound.tag);
            match inbound.protocol.as_str() {
                #[cfg(feature = "inbound-socks")]
                "socks" => {
                    let mut username = None;
                    let mut password = None;
                    if !inbound.settings.is_empty() {
                        let settings =
                            config::SocksInboundSettings::parse_from_bytes(&inbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] inbound settings: {}", &tag, e)
                                })?;
                        username = if settings.username.is_empty() {
                            None
                        } else {
                            Some(settings.username)
                        };
                        password = if settings.password.is_empty() {
                            None
                        } else {
                            Some(settings.password)
                        };
                        // Authentication is keyed on the username, so a
                        // password alone would quietly turn it off.
                        if username.is_none() && password.is_some() {
                            return Err(anyhow!(
                                "invalid [{}] inbound settings: password is set without a username",
                                &tag
                            ));
                        }
                    }
                    // Only an inbound that authenticates has anyone to tell
                    // apart; without a password it relays for whoever asks,
                    // over TCP and UDP alike.
                    let associations = username
                        .is_some()
                        .then(|| Arc::new(socks::inbound::Associations::default()));
                    let stream = Arc::new(socks::inbound::StreamHandler {
                        username,
                        password,
                        associations: associations.clone(),
                    });
                    let datagram = Arc::new(socks::inbound::DatagramHandler { associations });
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        Some(datagram),
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(feature = "inbound-http")]
                "http" => {
                    let stream = Arc::new(http::inbound::StreamHandler);
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        None,
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(feature = "inbound-mptp")]
                "mptp" => {
                    let stream = Arc::new(mptp::inbound::stream::Handler::new());
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        None,
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(feature = "inbound-hc")]
                "hc" => {
                    let settings =
                        config::HcInboundSettings::parse_from_bytes(&inbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] inbound settings: {}", &tag, e))?;
                    let stream = Arc::new(hc::inbound::Handler::new(
                        settings.path,
                        settings.request,
                        settings.response,
                    ));
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        None,
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(all(feature = "inbound-nf", windows))]
                "nf" => {
                    let settings: crate::config::NfInboundSettings =
                        protobuf::Message::parse_from_bytes(&inbound.settings)?;
                    use crate::app::fake_dns::{FakeDns, FakeDnsMode};
                    let fake_dns_exclude = settings.fake_dns_exclude.clone();
                    let fake_dns_include = settings.fake_dns_include.clone();
                    let (mode, filters) = if !fake_dns_include.is_empty() {
                        (FakeDnsMode::Include, fake_dns_include)
                    } else {
                        (FakeDnsMode::Exclude, fake_dns_exclude)
                    };
                    let fake_dns = Arc::new(FakeDns::new(mode, filters));
                    let manager = Arc::new(nf::inbound::NfManager::new(
                        settings.driver_name.clone(),
                        settings.nfapi.clone(),
                        fake_dns,
                    )?);
                    let stream = Arc::new(nf::inbound::StreamHandler {
                        manager: manager.clone(),
                    });
                    let datagram = Arc::new(nf::inbound::DatagramHandler { manager });
                    let handler = Arc::new(crate::proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        Some(datagram),
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(feature = "inbound-shadowsocks")]
                "shadowsocks" => {
                    let settings =
                        config::ShadowsocksInboundSettings::parse_from_bytes(&inbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] inbound settings: {}", &tag, e))?;
                    let stream = Arc::new(shadowsocks::inbound::StreamHandler {
                        cipher: settings.method.clone(),
                        password: settings.password.clone(),
                    });
                    let datagram = Arc::new(shadowsocks::inbound::DatagramHandler {
                        cipher: settings.method.clone(),
                        password: settings.password.clone(),
                    });
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        Some(datagram),
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(feature = "inbound-trojan")]
                "trojan" => {
                    let settings =
                        config::TrojanInboundSettings::parse_from_bytes(&inbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] inbound settings: {}", &tag, e))?;
                    let stream = Arc::new(trojan::inbound::StreamHandler::new(
                        settings.passwords.to_vec(),
                    ));
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        None,
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(feature = "inbound-ws")]
                "ws" => {
                    let settings =
                        config::WebSocketInboundSettings::parse_from_bytes(&inbound.settings)
                            .map_err(|e| anyhow!("invalid [{}] inbound settings: {}", &tag, e))?;
                    let stream = Arc::new(ws::inbound::StreamHandler::new(settings.path.clone()));
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        None,
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(feature = "inbound-quic")]
                "quic" => {
                    let settings = config::QuicInboundSettings::parse_from_bytes(&inbound.settings)
                        .map_err(|e| anyhow!("invalid [{}] inbound settings: {}", &tag, e))?;
                    let datagram = Arc::new(quic::inbound::DatagramHandler::new(
                        settings.certificate.clone(),
                        settings.certificate_key.clone(),
                        settings.alpn.clone(),
                    )?);
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        None,
                        Some(datagram),
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                #[cfg(feature = "inbound-tls")]
                "tls" => {
                    let settings = config::TlsInboundSettings::parse_from_bytes(&inbound.settings)
                        .map_err(|e| anyhow!("invalid [{}] inbound settings: {}", &tag, e))?;
                    let ech_config = if settings.ech_config.is_empty() {
                        None
                    } else {
                        Some(settings.ech_config.clone())
                    };
                    let ech_key = if settings.ech_key.is_empty() {
                        None
                    } else {
                        Some(settings.ech_key.clone())
                    };
                    let stream = Arc::new(
                        tls::inbound::StreamHandler::new(
                            settings.certificate.clone(),
                            settings.certificate_key.clone(),
                            ech_config,
                            ech_key,
                        )
                        .map_err(|e| anyhow!("invalid [{}] inbound tls capability: {}", &tag, e))?,
                    );
                    let handler = Arc::new(proxy::inbound::Handler::new(
                        tag.clone(),
                        Some(stream),
                        None,
                    ));
                    handlers.insert(tag.clone(), handler);
                }
                _ => (),
            }
        }

        for _i in 0..4 {
            for inbound in inbounds.iter() {
                let tag = String::from(&inbound.tag);
                #[allow(clippy::single_match)]
                match inbound.protocol.as_str() {
                    #[cfg(feature = "inbound-amux")]
                    "amux" => {
                        let mut actors = Vec::new();
                        let settings =
                            config::AMuxInboundSettings::parse_from_bytes(&inbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] inbound settings: {}", &tag, e)
                                })?;
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            }
                        }
                        let stream = Arc::new(amux::inbound::StreamHandler {
                            actors: actors.clone(),
                        });
                        let handler = Arc::new(proxy::inbound::Handler::new(
                            tag.clone(),
                            Some(stream),
                            None,
                        ));
                        handlers.insert(tag.clone(), handler);
                    }
                    #[cfg(feature = "inbound-chain")]
                    "chain" => {
                        let settings =
                            config::ChainInboundSettings::parse_from_bytes(&inbound.settings)
                                .map_err(|e| {
                                    anyhow!("invalid [{}] inbound settings: {}", &tag, e)
                                })?;
                        let mut actors = Vec::new();
                        for actor in settings.actors.iter() {
                            if let Some(a) = handlers.get(actor) {
                                actors.push(a.clone());
                            }
                        }
                        if actors.is_empty() {
                            continue;
                        }
                        let stream = if actors[0].stream().is_ok() {
                            let h = Arc::new(chain::inbound::StreamHandler {
                                actors: actors.clone(),
                            });
                            Some(h as crate::proxy::AnyInboundStreamHandler)
                        } else {
                            None
                        };
                        let datagram = if actors[0].datagram().is_ok() {
                            let h = Arc::new(chain::inbound::DatagramHandler { actors });
                            Some(h as crate::proxy::AnyInboundDatagramHandler)
                        } else {
                            None
                        };
                        let handler =
                            Arc::new(proxy::inbound::Handler::new(tag.clone(), stream, datagram));
                        handlers.insert(tag.clone(), handler);
                    }
                    _ => (),
                }
            }
        }

        let mut network_listeners: HashMap<String, NetworkInboundListener> = HashMap::new();

        #[cfg(feature = "inbound-tun")]
        let mut tun_listener: Option<TunInboundListener> = None;

        #[cfg(feature = "inbound-cat")]
        let mut cat_listener: Option<CatInboundListener> = None;

        let mut tun_auto = false;

        for inbound in inbounds.iter() {
            let tag = String::from(&inbound.tag);
            match inbound.protocol.as_str() {
                #[cfg(feature = "inbound-tun")]
                "tun" => {
                    let listener = TunInboundListener {
                        inbound: inbound.clone(),
                        dispatcher: dispatcher.clone(),
                        nat_manager: nat_manager.clone(),
                    };
                    tun_listener.replace(listener);
                    let settings =
                        crate::config::TunInboundSettings::parse_from_bytes(&inbound.settings)?;
                    tun_auto = settings.auto;
                }
                #[cfg(feature = "inbound-cat")]
                "cat" => {
                    let listener = CatInboundListener {
                        inbound: inbound.clone(),
                        dispatcher: dispatcher.clone(),
                        nat_manager: nat_manager.clone(),
                    };
                    cat_listener.replace(listener);
                }
                _ => {
                    if let Some(h) = handlers.get(&tag) {
                        let listener = NetworkInboundListener {
                            address: inbound.address.clone(),
                            port: inbound.port as u16,
                            handler: h.clone(),
                            dispatcher: dispatcher.clone(),
                            nat_manager: nat_manager.clone(),
                        };
                        network_listeners.insert(tag.clone(), listener);
                    }
                }
            }
        }

        Ok(InboundManager {
            network_listeners,
            #[cfg(feature = "inbound-tun")]
            tun_listener,
            #[cfg(feature = "inbound-cat")]
            cat_listener,
            tun_auto,
        })
    }

    pub fn get_network_runners(&self) -> Result<Vec<Runner>> {
        let mut runners: Vec<Runner> = Vec::new();
        for (_, listener) in self.network_listeners.iter() {
            runners.append(&mut listener.listen()?);
        }
        Ok(runners)
    }

    #[cfg(feature = "inbound-tun")]
    pub fn get_tun_runner(&self) -> Option<Result<Runner>> {
        self.tun_listener.as_ref().map(TunInboundListener::listen)
    }

    #[cfg(feature = "inbound-cat")]
    pub fn get_cat_runner(&self) -> Option<Result<Runner>> {
        self.cat_listener.as_ref().map(CatInboundListener::listen)
    }

    #[cfg(feature = "inbound-tun")]
    pub fn has_tun_listener(&self) -> bool {
        self.tun_listener.is_some()
    }

    pub fn tun_auto(&self) -> bool {
        self.tun_auto
    }
}
