---
title: As a library
description: "Embed the WAF engine, openshield-core, in another Rust server."
sidebar:
  order: 3
---

The proxy is one host of the engine, the `openshield-core` crate; your own program can be another. A host builds a `Waf` from the configuration, starts a `Transaction` per request, passes it the request and response as they arrive, and acts on the verdicts.

Requests and responses are the `Parts` of the [`http`](https://docs.rs/http) crate, which hyper, axum, and Pingora already use, so there is usually nothing to convert. Bodies are passed as `Bytes`.

```rust
use openshield_core::logging::FileSink;
use openshield_core::{BodySettings, BodyVerdict, Connection, Verdict, Waf, config::WafConfig};

let config = WafConfig::load("waf.yaml".as_ref())?;
let waf = Waf::builder(&config)
    // Optional: how much of each body to hold (default 1 MiB each way, responses not inspected).
    .body_settings(BodySettings { max_request_body_buffer: 256 * 1024, ..Default::default() })
    // Audit records go nowhere until you add a sink.
    .audit_sink(FileSink::from_config(&audit_log_config)?)
    .build()?;

// Per request:
let mut tx = waf.transaction();
let connection = Connection { client_ip: Some(peer.ip()), tls: true, geo: None };
match tx.request_headers(&request_parts, connection) {
    Verdict::Pass => { /* continue with the body */ }
    Verdict::Block(response) => { /* send response.status_code, content_type, content */ }
}
// For each chunk of the body:
match tx.request_body(chunk, end) {
    BodyVerdict::Forward(bytes) => { /* send these on */ }
    BodyVerdict::Hold => { /* send nothing yet; the transaction has the bytes */ }
    BodyVerdict::Block(response) => { /* send the response instead */ }
}
// `response_headers(&response_parts)` and `response_body(chunk, end)` work the same way.

// When the exchange is over, with what was sent to the client:
let summary = tx.finish(Some(&sent_parts), None);
// `summary` feeds the host's access log; any audit record already went to the sinks.
```

Call `request_body` with `end: true` for the last chunk, even when the request has no body: that is when the `request_body` phase runs. `Forward` returns either the chunk itself or everything held so far, so always send what it contains rather than the original chunk. Act on a block at once, then call `finish` once when the transaction ends, including when it ends early.

The core handles policy evaluation, while the host translates its verdicts into network behavior:

| The core                                                  | The host                                                                                             |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Parsing and validating the configuration, compiling rules | Listening, TLS, connecting to the upstream                                                           |
| Deriving fields from the request and response             | Deciding which address is the client's                                                               |
| Evaluating phases, scores, rate limits, verdicts          | Sending block responses, holding or releasing bodies as told, choosing body limits                   |
| Validating JWTs, looking up GeoIP                         | Opening the GeoIP databases (`WafBuilder::geoip`)                                                    |
| Building the audit record                                 | Choosing where audit records go (`WafBuilder::audit_sink`), writing the access log from the summary  |
| Counting rate limits in memory                            | A shared store, by implementing `RateLimitStore`, where workers are processes                        |

When `waf.rewrites_response_body()` is true, do not pass the upstream's `Content-Length` on to the client: the body may be replaced.

The core has no dependency on an async runtime or on networking, so it can be embedded in any host.
