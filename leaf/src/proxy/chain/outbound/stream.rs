use std::io;

use async_trait::async_trait;
use tracing::Instrument;

use crate::{proxy::*, session::Session};

use super::plan::Plan;

pub struct Handler {
    pub actors: Vec<AnyOutboundHandler>,
}

impl Handler {
    /// Runs the actors from `first` on, each over what the one before it
    /// produced.
    async fn run(
        &self,
        plan: &Plan,
        first: usize,
        sess: &Session,
        mut lhs: Option<&mut AnyStream>,
        mut stream: Option<AnyStream>,
    ) -> io::Result<AnyStream> {
        let last = plan.last();
        for stage in &plan.stages[first..] {
            // Only the actor that talks to the destination is shown the
            // client's side of the connection: it is the one that can read the
            // first payload and put it in its own handshake.
            let lhs = if stage.index == last {
                lhs.take()
            } else {
                None
            };
            let actor = &self.actors[stage.index];
            let handled = actor
                .stream()
                .map_err(|err| stage.error(err))?
                .handle(&stage.session(sess), lhs, stream.take())
                .instrument(sess.span())
                .await
                .map_err(|err| stage.error(err))?;
            stream.replace(handled);
        }

        stream.ok_or_else(|| io::Error::other("a chain with no actors carries nothing"))
    }
}

#[async_trait]
impl OutboundStreamHandler for Handler {
    fn connect_addr(&self) -> OutboundConnect {
        Plan::for_stream(&self.actors).dial
    }

    /// Whether the first actor does: it is the one whose connection the chain
    /// starts from.
    fn reuses_connections(&self) -> bool {
        self.actors
            .first()
            .and_then(|actor| actor.stream().ok())
            .is_some_and(|handler| handler.reuses_connections())
    }

    async fn reuse<'a>(
        &'a self,
        sess: &'a Session,
        mut lhs: Option<&mut AnyStream>,
    ) -> io::Result<Option<AnyStream>> {
        let plan = Plan::for_stream(&self.actors);
        let Some(stage) = plan.stages.first() else {
            return Ok(None);
        };
        let first_lhs = if stage.index == plan.last() {
            lhs.take()
        } else {
            None
        };
        let reused = self.actors[stage.index]
            .stream()
            .map_err(|err| stage.error(err))?
            .reuse(&stage.session(sess), first_lhs)
            .instrument(sess.span())
            .await
            .map_err(|err| stage.error(err))?;
        match reused {
            Some(stream) => self.run(&plan, 1, sess, lhs, Some(stream)).await.map(Some),
            None => Ok(None),
        }
    }

    /// Runs each actor over what the one before it produced.
    ///
    /// The plan has already decided what each actor is told to reach; all that
    /// is left here is the I/O, in order, with each actor's failure named
    /// after it.
    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        lhs: Option<&mut AnyStream>,
        stream: Option<AnyStream>,
    ) -> io::Result<AnyStream> {
        tracing::trace!("handling outbound stream");
        let plan = Plan::for_stream(&self.actors);
        self.run(&plan, 0, sess, lhs, stream).await
    }
}
