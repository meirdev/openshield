use pingora::http::RequestHeader;

use crate::client::Client;
use crate::upstream::Upstream;

/// Set upstream proxy headers (Host, X-Forwarded-*, X-Real-IP).
pub fn set_upstream_headers(
    downstream: &RequestHeader,
    upstream_request: &mut RequestHeader,
    client: &Client,
    upstream: &Upstream,
) {
    let _ = upstream_request.insert_header("Host", upstream.host_header());

    if let Some(peer) = client.peer {
        let mut forwarded = Vec::new();
        for value in downstream.headers.get_all("X-Forwarded-For") {
            forwarded.extend_from_slice(value.as_bytes());
            forwarded.extend_from_slice(b", ");
        }
        forwarded.extend_from_slice(peer.to_string().as_bytes());
        let _ = upstream_request.insert_header("X-Forwarded-For", forwarded);
    }
    if let Some(ip) = client.ip {
        let _ = upstream_request.insert_header("X-Real-IP", ip.to_string());
    }

    let proto = if client.tls { "https" } else { "http" };
    let _ = upstream_request.insert_header("X-Forwarded-Proto", proto);

    if let Some(host) = downstream.headers.get("Host") {
        let _ = upstream_request.insert_header("X-Forwarded-Host", host.clone());
    }
}
