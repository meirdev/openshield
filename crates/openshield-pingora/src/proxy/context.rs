use std::sync::Arc;

use openshield_core::{Intervention, Transaction};
use pingora::protocols::l4::socket::SocketAddr;

use super::metrics::ACTIVE_CONNECTIONS;
use crate::client::Client;
use crate::upstream::Upstream;

pub struct RequestCtx {
    pub tx: Transaction,
    pub client: Client,
    /// The server the request goes to, and the addresses tried so far.
    pub upstream: Option<Arc<Upstream>>,
    pub tried: Vec<SocketAddr>,
    /// Block decision from a phase that can only stop the request by failing
    /// it, rendered in `fail_to_proxy`.
    pub pending_block: Option<Intervention>,
}

impl RequestCtx {
    /// Stop proxying and answer with `intervention` instead.
    pub fn block<T>(&mut self, intervention: Intervention) -> pingora::Result<T> {
        let code = intervention.status_code;
        self.pending_block = Some(intervention);
        Err(pingora::Error::new(pingora::ErrorType::HTTPStatus(code)))
    }
}

impl Drop for RequestCtx {
    fn drop(&mut self) {
        ACTIVE_CONNECTIONS.dec();
    }
}
