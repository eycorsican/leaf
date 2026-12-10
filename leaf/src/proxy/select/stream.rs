use std::sync::atomic::{AtomicUsize, Ordering};
use std::{io, sync::Arc};

use async_trait::async_trait;

use crate::{proxy::*, session::Session};

pub struct Handler {
    pub actors: Vec<AnyOutboundHandler>,
    pub selected: Arc<AtomicUsize>,
}

#[async_trait]
impl OutboundStreamHandler for Handler {
    fn connect_addr(&self) -> OutboundConnect {
        let a = &self.actors[self.selected.load(Ordering::Relaxed)];
        match a.stream() {
            Ok(h) => return h.connect_addr(),
            _ => match a.datagram() {
                Ok(h) => return h.connect_addr(),
                _ => (),
            },
        }
        OutboundConnect::Unknown
    }

    fn bounds_own_handshake(&self) -> bool {
        let a = &self.actors[self.selected.load(Ordering::Relaxed)];
        a.stream().map(|h| h.bounds_own_handshake()).unwrap_or(false)
    }

    fn reuses_connections(&self) -> bool {
        let a = &self.actors[self.selected.load(Ordering::Relaxed)];
        a.stream().map(|h| h.reuses_connections()).unwrap_or(false)
    }

    async fn reuse<'a>(
        &'a self,
        sess: &'a Session,
        lhs: Option<&mut AnyStream>,
    ) -> io::Result<Option<AnyStream>> {
        let a = &self.actors[self.selected.load(Ordering::Relaxed)];
        a.stream()?.reuse(sess, lhs).await
    }

    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        lhs: Option<&mut AnyStream>,
        stream: Option<AnyStream>,
    ) -> io::Result<AnyStream> {
        tracing::trace!("handling outbound stream");
        let a = &self.actors[self.selected.load(Ordering::Relaxed)];
        tracing::debug!("select handles to [{}]", a.tag());
        a.stream()?.handle(sess, lhs, stream).await
    }
}
