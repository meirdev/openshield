pub mod context;
pub mod headers;
pub mod metrics;

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use context::RequestCtx;
use ip_network::IpNetwork;
use metrics::{ACTIVE_CONNECTIONS, BYTES_RECEIVED, BYTES_SENT, TOTAL_REQUESTS};
use openshield_core::{BodyVerdict, Connection, Intervention, Verdict, Waf};
use pingora::ErrorType;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};

use crate::access_log::AccessLog;
use crate::client::Client;
use crate::upstream::{self, Balancer, UpstreamTimeouts};

pub struct ReverseProxyHandler {
    pub waf: Arc<Waf>,
    pub access_log: AccessLog,
    pub trusted_proxies: Vec<IpNetwork>,
    pub upstreams: Arc<Balancer>,
    pub upstream_timeouts: UpstreamTimeouts,
}

async fn send_block_response(session: &mut Session, intervention: &Intervention) {
    let code =
        http::StatusCode::from_u16(intervention.status_code).unwrap_or(http::StatusCode::FORBIDDEN);
    let body = intervention.content.as_deref().unwrap_or("").as_bytes();
    let ct = intervention.content_type.as_deref().unwrap_or("text/plain");

    let mut resp_header = ResponseHeader::build(code, Some(3)).unwrap();
    let _ = resp_header.insert_header("Content-Type", ct);
    let _ = resp_header.insert_header("Content-Length", body.len().to_string());
    let _ = session
        .write_response_header(Box::new(resp_header), false)
        .await;
    let _ = session
        .write_response_body(Some(Bytes::copy_from_slice(body)), true)
        .await;
}

/// The status to answer an error with, or 0 when the client is gone. As
/// pingora's default, but telling timeouts apart.
fn error_status(e: &pingora::Error) -> u16 {
    use ErrorType::*;
    match (e.etype(), e.esource()) {
        (HTTPStatus(code), _) => *code,
        (ConnectTimedout | TLSHandshakeTimedout | ReadTimedout | WriteTimedout, source)
            if *source == ErrorSource::Upstream =>
        {
            504
        }
        (_, ErrorSource::Upstream) => 502,
        (WriteError | ReadError | ConnectionClosed, ErrorSource::Downstream) => 0,
        (_, ErrorSource::Downstream) => 400,
        (_, ErrorSource::Internal | ErrorSource::Unset) => 500,
    }
}

#[async_trait]
impl ProxyHttp for ReverseProxyHandler {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        TOTAL_REQUESTS.inc();
        ACTIVE_CONNECTIONS.inc();
        RequestCtx {
            tx: self.waf.transaction(),
            client: Client::default(),
            upstream: None,
            tried: Vec::new(),
            pending_block: None,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        ctx.client = Client::of(session, &self.trusted_proxies);
        let connection = Connection {
            client_ip: ctx.client.ip,
            tls: ctx.client.tls,
            geo: None,
        };
        match ctx.tx.request_headers(session.req_header(), connection) {
            Verdict::Pass => Ok(false),
            Verdict::Block(intervention) => {
                send_block_response(session, &intervention).await;
                Ok(true)
            }
        }
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let chunk = body.take();
        let had_chunk = chunk.is_some();
        let chunk = chunk.unwrap_or_default();
        BYTES_RECEIVED.inc_by(chunk.len() as u64);

        match ctx.tx.request_body(chunk, end_of_stream) {
            BodyVerdict::Forward(data) => {
                *body = (had_chunk || !data.is_empty()).then_some(data);
            }
            // An empty chunk (not None) avoids signalling end-of-body to the
            // upstream (`upstream_end_of_body = end || data.is_none()`).
            BodyVerdict::Hold => *body = Some(Bytes::new()),
            BodyVerdict::Block(intervention) => return ctx.block(intervention),
        }
        Ok(())
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &pingora::Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        // A rule asked to block once proxying had begun: render the
        // configured block response. The connection is not reused after a
        // failure, so say so (`Connection: close`) before the header is
        // written, as pingora's own `respond_error` does; otherwise the
        // client may pool it and send its next request into a closed socket.
        let error_code = if let Some(intervention) = ctx.pending_block.take() {
            session.set_keepalive(None);
            send_block_response(session, &intervention).await;
            intervention.status_code
        } else {
            let code = error_status(e);
            if code > 0 {
                let _ = session.respond_error(code).await;
            }
            code
        };
        FailToProxy {
            error_code,
            can_reuse_downstream: false,
        }
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let Some((address, upstream)) = upstream::select(&self.upstreams, &ctx.tried) else {
            return Err(
                Error::explain(ErrorType::ConnectNoRoute, "no upstream available").into_up(),
            );
        };
        let peer = upstream::peer(address.clone(), &upstream, self.upstream_timeouts);
        ctx.tried.push(address);
        ctx.upstream = Some(upstream);
        Ok(Box::new(peer))
    }

    /// Nothing was sent yet, so another server can take the request.
    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if ctx.tried.len() < self.upstreams.backends().get_backend().len() {
            e.set_retry(true);
        }
        e
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(upstream) = &ctx.upstream {
            headers::set_upstream_headers(
                session.req_header(),
                upstream_request,
                &ctx.client,
                upstream,
            );
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // `100 Continue` and the like precede the actual response.
        let status = upstream_response.status;
        if status.is_informational() && status != http::StatusCode::SWITCHING_PROTOCOLS {
            return Ok(());
        }
        // Nothing was sent to the client yet, so failing the request still
        // lets `fail_to_proxy` answer it.
        if let Verdict::Block(intervention) = ctx.tx.response_headers(upstream_response) {
            return ctx.block(intervention);
        }
        // If a ResponseBody rule might rewrite/suppress the body, drop
        // Content-Length so the (possibly altered) body can be re-framed as
        // chunked.
        if self.waf.rewrites_response_body() {
            upstream_response.remove_header(http::header::CONTENT_LENGTH.as_str());
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>> {
        let chunk = body.take();
        let had_chunk = chunk.is_some();
        let data = match ctx
            .tx
            .response_body(chunk.unwrap_or_default(), end_of_stream)
        {
            BodyVerdict::Forward(data) => {
                if !had_chunk && data.is_empty() {
                    return Ok(None);
                }
                data
            }
            BodyVerdict::Hold => Bytes::new(),
            // Status and headers were already sent downstream; only the
            // body can change here.
            BodyVerdict::Block(intervention) => intervention.content.unwrap_or_default().into(),
        };
        BYTES_SENT.inc_by(data.len() as u64);
        *body = Some(data);
        Ok(None)
    }

    async fn logging(
        &self,
        session: &mut Session,
        error: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) {
        let summary = ctx.tx.finish(
            session.response_written().map(|r| &**r),
            error.map(|e| e.to_string()),
        );
        metrics::record(&summary);
        self.access_log.write(&summary);
    }
}
