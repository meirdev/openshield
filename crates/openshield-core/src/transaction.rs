//! Per-request processing, driven phase by phase by the host server.
//!
//! The host passes the request and the response as they arrive to the
//! matching phase method and acts on the returned verdict. All WAF state for
//! the request (field values, score, matched rules, held bodies) lives here.

use std::sync::Arc;
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use serde::Serialize;
use wirefilter_engine::ExecutionContext;

use crate::firewall::Waf;
use crate::logging::{AuditLogEntry, AuditRequest, AuditResponse, AuditWaf, Headers, MatchedRule};
use crate::request::{Connection, Request};
use crate::waf::engine::{Phase, RuleAction};
use crate::waf::fields::FieldWriter;
use crate::waf::{populate, scheme};

/// The response a rule asked the host to send in place of the proxied one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intervention {
    pub status_code: u16,
    pub content_type: Option<String>,
    pub content: Option<String>,
}

/// Outcome of a header phase.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Verdict {
    /// Continue. Later phases still run.
    Pass,
    /// Stop and send this response to the client.
    Block(Intervention),
}

/// What the host should do with the body chunk it just handed over.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum BodyVerdict {
    /// Send these bytes on: the chunk itself, or everything held up to and
    /// including it.
    Forward(Bytes),
    /// Send nothing yet, but keep the stream open and keep feeding data. The
    /// transaction has the bytes.
    Hold,
    /// Stop the transfer. For a request, send this response instead of
    /// proxying. For a response, the status and headers are already on the
    /// wire, so only `content` applies: send it as the rest of the body and
    /// discard what the upstream still sends.
    Block(Intervention),
}

/// What a finished transaction amounted to, for the host's access log and
/// metrics. The audit entry, when rules matched, has already been written by
/// the core.
#[derive(Debug, Clone, Serialize)]
pub struct TransactionSummary {
    pub request_id: String,
    pub timestamp: String,
    pub client_ip: String,
    pub method: String,
    pub protocol: String,
    pub host: String,
    pub path: String,
    pub query: String,
    /// Status sent to the client, or 0 if no response was.
    pub status: u16,
    pub duration_ms: f64,
    /// Request body bytes received from the client.
    pub bytes_received: u64,
    /// Response body bytes sent to the client.
    pub bytes_sent: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// `pass`, `block` or `allow`.
    pub waf_action: String,
    /// IDs of the rules that matched with logging enabled.
    pub waf_matched_rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Request,
    Response,
}

/// What happens to the data of one body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// Still collecting data to inspect.
    Collecting,
    /// Inspected; the rest streams through.
    Released,
    /// Blocked; the rest is discarded.
    Blocked,
}

/// One body passing through.
struct BodyStream {
    /// The most bytes to inspect.
    limit: usize,
    /// The first chunk, while it is the only one: a body that arrives in one
    /// piece is never copied.
    first: Bytes,
    /// All chunks, once there are several.
    rest: BytesMut,
    /// The bytes to inspect, once collecting is over.
    collected: Bytes,
    received: u64,
    flow: Flow,
}

impl BodyStream {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            first: Bytes::new(),
            rest: BytesMut::new(),
            collected: Bytes::new(),
            received: 0,
            flow: Flow::Collecting,
        }
    }

    fn held(&self) -> usize {
        self.first.len() + self.rest.len()
    }

    fn hold(&mut self, chunk: Bytes) {
        if self.held() == 0 {
            self.first = chunk;
        } else {
            self.rest
                .extend_from_slice(&std::mem::take(&mut self.first));
            self.rest.extend_from_slice(&chunk);
        }
    }

    /// Copy what still fits in the limit, for a body that is not held.
    fn copy(&mut self, chunk: &[u8]) {
        let room = self.limit.saturating_sub(self.rest.len());
        self.rest.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }

    /// Stop collecting. Returns everything held; the part to inspect stays
    /// in `collected`, sharing the same memory.
    fn release(&mut self) -> Bytes {
        let all = if self.rest.is_empty() {
            std::mem::take(&mut self.first)
        } else {
            self.rest.split().freeze()
        };
        self.collected = all.slice(..all.len().min(self.limit));
        self.flow = Flow::Released;
        all
    }

    /// Whether data arrived that is not in `collected`. Only meaningful
    /// right after collecting is over.
    fn truncated(&self) -> bool {
        self.received > self.collected.len() as u64
    }
}

/// One request passing through the WAF.
pub struct Transaction {
    waf: Arc<Waf>,
    id: String,
    start: Instant,
    ctx: ExecutionContext<'static>,
    request: Option<Request>,
    request_body: BodyStream,
    response_body: BodyStream,
    bytes_sent: u64,
    score: i64,
    matched_rules: Vec<MatchedRule>,
    action: &'static str,
}

impl Transaction {
    pub(crate) fn new(waf: Arc<Waf>) -> Self {
        let mut ctx = scheme::new_context(&waf.scheme);
        waf.lists.install(&mut ctx, &waf.scheme);
        let request_body = BodyStream::new(waf.body.max_request_body_buffer);
        let response_body = BodyStream::new(waf.body.max_response_body_buffer);
        Self {
            waf,
            id: uuid::Uuid::new_v4().to_string(),
            start: Instant::now(),
            ctx,
            request: None,
            request_body,
            response_body,
            bytes_sent: 0,
            score: 0,
            matched_rules: Vec::new(),
            action: "pass",
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// The terminal action taken so far: `pass`, `allow` or `block`.
    pub fn action(&self) -> &str {
        self.action
    }

    /// Request-headers phase. Resolves GeoIP when the host did not and a
    /// rule needs it, validates JWTs, then evaluates the phase's rules.
    pub fn request_headers(
        &mut self,
        request: &http::request::Parts,
        mut connection: Connection,
    ) -> Verdict {
        if connection.geo.is_none()
            && let (Some(ip), Some(geoip)) = (connection.client_ip, &self.waf.geoip)
            && self.waf.uses_geo()
        {
            connection.geo = Some(geoip.lookup(ip));
        }

        let request = self.request.insert(Request::new(request, connection));
        let mut fields = FieldWriter {
            ctx: &mut self.ctx,
            scheme: &self.waf.scheme,
            used: &self.waf.used_fields,
        };
        populate::request_fields(&mut fields, request);
        if !self.waf.jwt.is_empty() {
            let outcomes = self.waf.jwt.evaluate(fields.ctx);
            populate::jwt_fields(&mut fields, &outcomes);
        }

        self.header_verdict(Phase::RequestHeaders)
    }

    /// Feed a chunk of the request body. Set `end` on the last one, which
    /// may be empty; a request without a body still needs that one call.
    pub fn request_body(&mut self, chunk: Bytes, end: bool) -> BodyVerdict {
        self.body(Direction::Request, chunk, end)
    }

    /// Response-headers phase. A blocked response can still be replaced
    /// entirely, since nothing was sent to the client yet.
    pub fn response_headers(&mut self, response: &http::response::Parts) -> Verdict {
        let mut fields = FieldWriter {
            ctx: &mut self.ctx,
            scheme: &self.waf.scheme,
            used: &self.waf.used_fields,
        };
        populate::response_fields(&mut fields, response);
        self.header_verdict(Phase::ResponseHeaders)
    }

    /// Feed a chunk of the response body. Set `end` on the last one, which
    /// may be empty.
    pub fn response_body(&mut self, chunk: Bytes, end: bool) -> BodyVerdict {
        let verdict = self.body(Direction::Response, chunk, end);
        match &verdict {
            BodyVerdict::Forward(data) => self.bytes_sent += data.len() as u64,
            BodyVerdict::Block(intervention) => self.sent_instead(intervention),
            BodyVerdict::Hold => {}
        }
        verdict
    }

    fn body(&mut self, direction: Direction, chunk: Bytes, end: bool) -> BodyVerdict {
        let (phase, stream, collect, hold) = match direction {
            Direction::Request => (
                Phase::RequestBody,
                &mut self.request_body,
                true,
                self.waf.has_request_body_rules,
            ),
            Direction::Response => (
                Phase::ResponseBody,
                &mut self.response_body,
                self.waf.body.inspect_response_body,
                self.waf.rewrites_response_body(),
            ),
        };

        stream.received += chunk.len() as u64;
        match stream.flow {
            Flow::Collecting => {}
            Flow::Released => return BodyVerdict::Forward(chunk),
            Flow::Blocked => return BodyVerdict::Hold,
        }

        // Nothing can act on the body: stream it through, keeping a copy for
        // rules in later phases and the audit log.
        if !hold {
            if collect {
                stream.copy(&chunk);
                if end {
                    stream.release();
                    self.body_fields(direction);
                }
            }
            return BodyVerdict::Forward(chunk);
        }

        stream.hold(chunk);
        // Past the limit the rules decide on what was collected, and the
        // rest streams through uninspected.
        if !end && stream.held() <= stream.limit {
            return BodyVerdict::Hold;
        }
        let held = stream.release();
        self.body_fields(direction);
        match self.evaluate(&phase) {
            None => BodyVerdict::Forward(held),
            Some(intervention) => {
                match direction {
                    Direction::Request => {
                        self.request_body.flow = Flow::Blocked;
                        self.sent_instead(&intervention);
                    }
                    Direction::Response => self.response_body.flow = Flow::Blocked,
                }
                BodyVerdict::Block(intervention)
            }
        }
    }

    /// Populate the fields of a body that was just collected.
    fn body_fields(&mut self, direction: Direction) {
        let mut fields = FieldWriter {
            ctx: &mut self.ctx,
            scheme: &self.waf.scheme,
            used: &self.waf.used_fields,
        };
        match direction {
            Direction::Request if fields.used.any_under("http.request.body.") => {
                let headers = self.request.as_ref().map(|r| &r.headers);
                let body = &self.request_body;
                populate::body_fields(
                    &mut fields,
                    headers.unwrap_or(&HeaderMap::new()),
                    &body.collected,
                    body.received,
                    body.truncated(),
                );
            }
            Direction::Response if fields.used.any_under("http.response.body.") => {
                let body = &self.response_body;
                populate::response_body_fields(
                    &mut fields,
                    &body.collected,
                    body.received,
                    body.truncated(),
                );
            }
            _ => {}
        }
    }

    /// Logging phase, once the exchange is over, however it ended. Runs the
    /// `logging` rules, writes the audit entry if any rule matched, and
    /// summarizes the transaction for the host.
    ///
    /// `response` is what was sent to the client, if anything was.
    pub fn finish(
        &mut self,
        response: Option<&http::response::Parts>,
        error: Option<String>,
    ) -> TransactionSummary {
        // Blocking is no longer possible; only the record matters.
        let _ = self.evaluate(&Phase::Logging);

        let lossy = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let or_dash = |s: String| if s.is_empty() { "-".into() } else { s };
        let request = self.request.as_ref();
        let client_ip = request.and_then(|r| r.conn.client_ip);
        let summary = TransactionSummary {
            request_id: self.id.clone(),
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            client_ip: or_dash(client_ip.map(|ip| ip.to_string()).unwrap_or_default()),
            method: request.map(|r| r.method.to_string()).unwrap_or_default(),
            protocol: request.map(|r| r.protocol().into()).unwrap_or_default(),
            host: or_dash(request.map(|r| lossy(r.host())).unwrap_or_default()),
            path: request.map(|r| r.path().into()).unwrap_or_default(),
            query: request.map(|r| r.query().into()).unwrap_or_default(),
            status: response.map_or(0, |r| r.status.as_u16()),
            duration_ms: self.start.elapsed().as_secs_f64() * 1000.0,
            bytes_received: self.request_body.received,
            bytes_sent: self.bytes_sent,
            error,
            waf_action: self.action.into(),
            waf_matched_rules: self.matched_rules.iter().map(|r| r.id.clone()).collect(),
        };

        if !self.matched_rules.is_empty() && !self.waf.audit_log.is_empty() {
            let entry = self.audit_entry(&summary, response);
            self.waf.audit_log.write(&entry);
        }
        summary
    }

    fn audit_entry(
        &mut self,
        summary: &TransactionSummary,
        response: Option<&http::response::Parts>,
    ) -> AuditLogEntry {
        // The exchange may have ended before the whole body arrived.
        for body in [&mut self.request_body, &mut self.response_body] {
            if body.flow == Flow::Collecting {
                body.release();
            }
        }
        let text = |body: &BodyStream| {
            let data = &body.collected;
            (!data.is_empty()).then(|| String::from_utf8_lossy(data).into_owned())
        };
        let headers = self.request.as_ref().map(|r| &r.headers);
        AuditLogEntry {
            request_id: summary.request_id.clone(),
            timestamp: summary.timestamp.clone(),
            waf: AuditWaf {
                action: self.action.into(),
                detection_only: self.waf.detection_only,
                score: self.score,
                rules: std::mem::take(&mut self.matched_rules),
            },
            request: AuditRequest {
                client_ip: summary.client_ip.clone(),
                method: summary.method.clone(),
                protocol: summary.protocol.clone(),
                host: summary.host.clone(),
                path: summary.path.clone(),
                query: summary.query.clone(),
                headers: headers.map(Headers::from).unwrap_or_default(),
                body: text(&self.request_body),
                body_size: self.request_body.received,
            },
            response: response.map(|response| AuditResponse {
                status: summary.status,
                headers: Headers::from(&response.headers),
                body: text(&self.response_body),
                body_size: self.response_body.received,
            }),
        }
    }

    fn header_verdict(&mut self, phase: Phase) -> Verdict {
        match self.evaluate(&phase) {
            None => Verdict::Pass,
            Some(intervention) => {
                self.sent_instead(&intervention);
                Verdict::Block(intervention)
            }
        }
    }

    /// Run one phase's rules, recording the outcome, and return the response
    /// to block with. In detection-only mode there is never one.
    fn evaluate(&mut self, phase: &Phase) -> Option<Intervention> {
        let action = self.waf.engine.evaluate(
            phase,
            &mut self.ctx,
            &mut self.score,
            &mut self.matched_rules,
        );
        match action {
            RuleAction::NoMatch => None,
            RuleAction::Allow { .. } => {
                self.action = "allow";
                None
            }
            RuleAction::Block {
                status_code,
                content_type,
                content,
                ..
            } => {
                self.action = "block";
                (!self.waf.detection_only).then_some(Intervention {
                    status_code,
                    content_type,
                    content,
                })
            }
        }
    }

    /// Count the content of a block response.
    fn sent_instead(&mut self, intervention: &Intervention) {
        self.bytes_sent += intervention.content.as_ref().map_or(0, |c| c.len() as u64);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::config::WafConfig;
    use crate::firewall::BodySettings;
    use crate::logging::{AuditLogEntry, AuditSink};
    use crate::request::test_support::parts;

    /// Audit entries written by a test WAF, instead of going to a file.
    struct Capture(Arc<Mutex<Vec<AuditLogEntry>>>);

    impl AuditSink for Capture {
        fn write(&self, entry: &AuditLogEntry) {
            self.0.lock().unwrap().push(entry.clone());
        }
    }

    fn waf(settings: &str, rules: &str) -> Arc<Waf> {
        waf_with(BodySettings::default(), settings, rules).0
    }

    fn waf_with_body(body: BodySettings, rules: &str) -> Arc<Waf> {
        waf_with(body, "", rules).0
    }

    fn waf_with_audit(settings: &str, rules: &str) -> (Arc<Waf>, Arc<Mutex<Vec<AuditLogEntry>>>) {
        waf_with(BodySettings::default(), settings, rules)
    }

    /// A firewall from top-level `settings` YAML plus root-ruleset `rules`
    /// (a YAML list, unindented).
    fn waf_with(
        body: BodySettings,
        settings: &str,
        rules: &str,
    ) -> (Arc<Waf>, Arc<Mutex<Vec<AuditLogEntry>>>) {
        let rules: String = rules
            .trim_matches('\n')
            .lines()
            .map(|l| format!("      {l}\n"))
            .collect();
        let yaml =
            format!("{settings}\nrulesets:\n  - name: main\n    kind: root\n    rules:\n{rules}");
        let config = WafConfig::from_yaml(&yaml).expect("config should parse");
        let audits = Arc::new(Mutex::new(Vec::new()));
        let waf = Waf::builder(&config)
            .body_settings(body)
            .audit_sink(Capture(Arc::clone(&audits)))
            .build()
            .expect("waf should build");
        (waf, audits)
    }

    /// Start a transaction with the headers phase of `POST path`.
    fn start(waf: &Arc<Waf>, path: &str, headers: &[(&str, &str)]) -> (Transaction, Verdict) {
        let mut headers: Vec<(&str, &[u8])> =
            headers.iter().map(|(k, v)| (*k, v.as_bytes())).collect();
        headers.push(("host", b"example.com"));
        let mut tx = waf.transaction();
        let verdict = tx.request_headers(
            &parts("POST", path, &headers),
            Connection {
                client_ip: Some("10.0.0.1".parse().unwrap()),
                ..Default::default()
            },
        );
        (tx, verdict)
    }

    /// Past the headers phase of a request nothing objects to.
    fn started(waf: &Arc<Waf>) -> Transaction {
        let (tx, verdict) = start(waf, "/", &[]);
        assert_eq!(verdict, Verdict::Pass);
        tx
    }

    fn response(status: u16, headers: &[(&str, &str)]) -> http::response::Parts {
        let mut builder = http::Response::builder().status(status);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    fn forward(data: &'static [u8]) -> BodyVerdict {
        BodyVerdict::Forward(Bytes::from_static(data))
    }

    fn request_limit(max_request_body_buffer: usize) -> BodySettings {
        BodySettings {
            max_request_body_buffer,
            ..Default::default()
        }
    }

    fn inspect_responses() -> BodySettings {
        BodySettings {
            inspect_response_body: true,
            ..Default::default()
        }
    }

    fn block(status: u16, content: Option<&str>) -> Intervention {
        Intervention {
            status_code: status,
            content_type: None,
            content: content.map(String::from),
        }
    }

    const BLOCK_ADMIN: &str = r#"
- id: admin
  action: block
  expression: 'http.request.uri.path == "/admin"'
  action_parameters:
    response:
      status_code: 418
      content: nope
"#;

    const BLOCK_EVIL_BODY: &str = r#"
- id: evil
  phase: request_body
  action: block
  expression: 'http.request.body.raw contains "evil"'
"#;

    const BLOCK_SECRET_RESPONSE: &str = r#"
- id: secret
  phase: response_body
  action: block
  expression: 'http.response.body.raw contains "secret"'
  action_parameters:
    response:
      content: redacted
"#;

    #[test]
    fn request_headers_block_returns_the_rule_response() {
        let (tx, verdict) = start(&waf("", BLOCK_ADMIN), "/admin", &[]);
        assert_eq!(verdict, Verdict::Block(block(418, Some("nope"))));
        assert_eq!(tx.action(), "block");
    }

    #[test]
    fn request_headers_pass_when_nothing_matches() {
        let mut tx = started(&waf("", BLOCK_ADMIN));
        assert_eq!(tx.action(), "pass");
        let record = tx.finish(Some(&response(200, &[])), None);
        assert!(record.waf_matched_rules.is_empty());
        assert_eq!(record.waf_action, "pass");
        assert_eq!(record.method, "POST");
        assert_eq!(record.host, "example.com");
        assert_eq!(record.client_ip, "10.0.0.1");
        assert_eq!(record.status, 200);
    }

    #[test]
    fn allow_ends_the_phase_but_not_the_transaction() {
        let rules = format!(
            r#"
- id: trusted
  action: allow
  expression: 'http.request.uri.path == "/admin"'
{BLOCK_ADMIN}{BLOCK_EVIL_BODY}"#
        );
        let (mut tx, verdict) = start(&waf("", &rules), "/admin", &[]);
        assert_eq!(verdict, Verdict::Pass);
        assert_eq!(tx.action(), "allow");
        assert_eq!(
            tx.request_body(Bytes::from_static(b"evil"), true),
            BodyVerdict::Block(block(403, None))
        );
    }

    #[test]
    fn detection_only_passes_but_records_the_block() {
        let (waf, audits) = waf_with_audit("detection_only: true", BLOCK_ADMIN);
        let (mut tx, verdict) = start(&waf, "/admin", &[]);
        assert_eq!(verdict, Verdict::Pass);
        assert_eq!(tx.action(), "block");
        let summary = tx.finish(Some(&response(200, &[])), None);
        assert_eq!(summary.waf_action, "block");
        assert_eq!(summary.waf_matched_rules, ["admin"]);
        let audits = audits.lock().unwrap();
        let audit = audits
            .first()
            .expect("matched rule should produce an audit entry");
        assert!(audit.waf.detection_only);
        assert_eq!(audit.waf.action, "block");
        assert_eq!(audit.waf.rules[0].id, "admin");
    }

    #[test]
    fn request_body_streams_through_without_body_rules() {
        let mut tx = started(&waf("", BLOCK_ADMIN));
        for (chunk, end) in [(&b"abc"[..], false), (b"def", true)] {
            assert_eq!(
                tx.request_body(Bytes::from_static(chunk), end),
                forward(chunk)
            );
        }
        let record = tx.finish(Some(&response(200, &[])), None);
        assert_eq!(record.bytes_received, 6);
    }

    #[test]
    fn request_body_is_held_then_released() {
        let waf = waf("", BLOCK_EVIL_BODY);
        let mut tx = started(&waf);
        let mut feed = |chunk, end| tx.request_body(Bytes::from_static(chunk), end);
        assert_eq!(feed(b"he", false), BodyVerdict::Hold);
        assert_eq!(feed(b"ll", false), BodyVerdict::Hold);
        assert_eq!(feed(b"o", true), forward(b"hello"));

        // A body in one piece is handed back as it came, not copied.
        let body = Bytes::from(b"hello".to_vec());
        match started(&waf).request_body(body.clone(), true) {
            BodyVerdict::Forward(out) => assert_eq!(out.as_ptr(), body.as_ptr()),
            other => panic!("expected Forward, got {other:?}"),
        }
    }

    #[test]
    fn request_body_block_at_end_of_stream() {
        let mut tx = started(&waf("", BLOCK_EVIL_BODY));
        let mut feed = |chunk, end| tx.request_body(Bytes::from_static(chunk), end);
        assert_eq!(feed(b"so ev", false), BodyVerdict::Hold);
        assert_eq!(feed(b"il", true), BodyVerdict::Block(block(403, None)));
        assert_eq!(tx.action(), "block");
    }

    #[test]
    fn request_body_over_limit_can_be_blocked_by_a_truncated_rule() {
        let rules = r#"
- id: too-large
  phase: request_body
  action: block
  expression: http.request.body.truncated
  action_parameters:
    response: { status_code: 413, content: "request body too large" }
"#;
        let waf = waf_with_body(request_limit(4), rules);
        assert_eq!(
            started(&waf).request_body(Bytes::from_static(b"abcdef"), false),
            BodyVerdict::Block(block(413, Some("request body too large")))
        );
        // A body within the limit is not truncated.
        assert_eq!(
            started(&waf).request_body(Bytes::from_static(b"abcd"), true),
            forward(b"abcd")
        );
    }

    #[test]
    fn request_body_size_is_the_declared_size() {
        let rules = r#"
- id: too-large
  action: block
  expression: http.request.body.size > 10
  action_parameters:
    response: { status_code: 413 }
- id: size
  phase: request_body
  action: block
  expression: http.request.body.size == 10 and http.request.body.truncated
"#;
        let waf = waf_with_body(request_limit(4), rules);
        // Declared too large: refused in the headers phase, body unread.
        let (_, verdict) = start(&waf, "/", &[("content-length", "11")]);
        assert_eq!(verdict, Verdict::Block(block(413, None)));

        // The body phase reports the declared size, not the bytes received
        // before inspection stopped.
        let (mut tx, _) = start(&waf, "/", &[("content-length", "10")]);
        assert_eq!(
            tx.request_body(Bytes::from_static(b"abcdef"), false),
            BodyVerdict::Block(block(403, None))
        );

        // Without Content-Length, the received bytes.
        let (mut tx, _) = start(&waf, "/", &[("transfer-encoding", "chunked")]);
        assert_eq!(
            tx.request_body(Bytes::from_static(b"abcdef"), false),
            forward(b"abcdef")
        );
    }

    #[test]
    fn request_body_over_limit_releases_then_streams() {
        let mut tx = started(&waf_with_body(request_limit(4), BLOCK_EVIL_BODY));
        let mut feed = |chunk, end| tx.request_body(Bytes::from_static(chunk), end);
        assert_eq!(feed(b"abc", false), BodyVerdict::Hold);
        assert_eq!(feed(b"def", false), forward(b"abcdef"));
        assert_eq!(feed(b"evil", false), forward(b"evil"));
        assert_eq!(feed(b"", true), forward(b""));
        assert_eq!(tx.action(), "pass");
        assert_eq!(tx.finish(None, None).bytes_received, 10);
    }

    #[test]
    fn request_body_over_limit_blocks_on_inspected_prefix() {
        let waf = waf_with_body(request_limit(4), BLOCK_EVIL_BODY);
        assert_eq!(
            started(&waf).request_body(Bytes::from_static(b"evilxx"), false),
            BodyVerdict::Block(block(403, None))
        );
        // Only the prefix is inspected.
        assert_eq!(
            started(&waf).request_body(Bytes::from_static(b"xevil"), true),
            forward(b"xevil")
        );
    }

    #[test]
    fn multipart_parts_are_available_to_body_rules() {
        let rules = r#"
- id: part
  phase: request_body
  action: block
  expression: 'any(http.request.body.multipart.values[*] == "bad")'
"#;
        let (mut tx, _) = start(
            &waf("", rules),
            "/",
            &[("content-type", "multipart/form-data; boundary=XX")],
        );
        let body = b"--XX\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nbad\r\n--XX--\r\n";
        assert_eq!(
            tx.request_body(Bytes::from_static(body), true),
            BodyVerdict::Block(block(403, None))
        );
    }

    #[test]
    fn response_headers_can_be_blocked() {
        let rules = r#"
- id: errors
  phase: response_headers
  action: block
  expression: 'http.response.code == 500'
  action_parameters:
    response: { status_code: 502, content: "try later" }
"#;
        let mut tx = started(&waf("", rules));
        assert_eq!(
            tx.response_headers(&response(500, &[])),
            Verdict::Block(block(502, Some("try later")))
        );
        let record = tx.finish(Some(&response(502, &[])), None);
        assert_eq!(record.status, 502);
        assert_eq!(record.bytes_sent, 9);
    }

    #[test]
    fn response_body_passes_through_when_not_inspected() {
        let mut tx = started(&waf("", BLOCK_SECRET_RESPONSE));
        assert_eq!(tx.response_headers(&response(200, &[])), Verdict::Pass);
        assert_eq!(
            tx.response_body(Bytes::from_static(b"secret"), true),
            forward(b"secret")
        );
        assert_eq!(tx.action(), "pass");
        assert_eq!(tx.finish(Some(&response(200, &[])), None).bytes_sent, 6);
    }

    #[test]
    fn response_body_is_held_then_released() {
        let mut tx = started(&waf_with_body(inspect_responses(), BLOCK_SECRET_RESPONSE));
        let mut feed = |chunk, end| tx.response_body(Bytes::from_static(chunk), end);
        assert_eq!(feed(b"hel", false), BodyVerdict::Hold);
        assert_eq!(feed(b"lo", true), forward(b"hello"));
        assert_eq!(tx.finish(Some(&response(200, &[])), None).bytes_sent, 5);
    }

    #[test]
    fn response_body_block_replaces_the_rest_of_the_body() {
        let mut tx = started(&waf_with_body(inspect_responses(), BLOCK_SECRET_RESPONSE));
        let mut feed = |chunk, end| tx.response_body(Bytes::from_static(chunk), end);
        assert_eq!(feed(b"sec", false), BodyVerdict::Hold);
        assert_eq!(
            feed(b"ret", true),
            BodyVerdict::Block(block(403, Some("redacted")))
        );
        // Anything the upstream still sends is discarded.
        assert_eq!(feed(b"more", true), BodyVerdict::Hold);
        assert_eq!(tx.action(), "block");
        assert_eq!(tx.finish(Some(&response(200, &[])), None).bytes_sent, 8);
    }

    #[test]
    fn response_body_over_limit_can_be_suppressed_by_a_truncated_rule() {
        let rules = r#"
- id: too-large
  phase: response_body
  action: block
  expression: http.response.body.truncated
  action_parameters:
    response: { content: "response blocked" }
"#;
        let body = BodySettings {
            max_response_body_buffer: 4,
            ..inspect_responses()
        };
        let mut tx = started(&waf_with_body(body, rules));
        assert_eq!(
            tx.response_body(Bytes::from_static(b"abcdef"), false),
            BodyVerdict::Block(block(403, Some("response blocked")))
        );
    }

    #[test]
    fn rewrites_response_body_only_with_inspection_and_rules() {
        assert!(!waf("", BLOCK_SECRET_RESPONSE).rewrites_response_body());
        assert!(!waf_with_body(inspect_responses(), BLOCK_ADMIN).rewrites_response_body());
        assert!(waf_with_body(inspect_responses(), BLOCK_SECRET_RESPONSE).rewrites_response_body());
    }

    #[test]
    fn finish_builds_the_audit_entry() {
        let (waf, audits) = waf_with_audit("", BLOCK_ADMIN);
        let (mut tx, _) = start(&waf, "/admin", &[("user-agent", "curl")]);
        // The connection ends before the body does.
        let _ = tx.request_body(Bytes::from_static(b"payload"), false);
        let sent = response(418, &[("content-type", "text/plain")]);
        let record = tx.finish(Some(&sent), None);
        let audits = audits.lock().unwrap();
        assert_eq!(audits.len(), 1, "one audit entry per transaction");
        let audit = &audits[0];
        assert_eq!(audit.request_id, record.request_id);
        assert_eq!(audit.waf.action, "block");
        assert_eq!(audit.waf.rules.len(), 1);
        assert_eq!(audit.waf.rules[0].action, "block");
        assert_eq!(audit.request.path, "/admin");
        assert_eq!(
            audit.request.headers,
            Headers(vec![
                ("user-agent".into(), vec!["curl".into()]),
                ("host".into(), vec!["example.com".into()])
            ])
        );
        assert_eq!(audit.request.body.as_deref(), Some("payload"));
        assert_eq!(audit.request.body_size, 7);
        let response = audit.response.as_ref().expect("response was written");
        assert_eq!(response.status, 418);
        assert_eq!(response.headers, Headers::from(&sent.headers));
    }

    #[test]
    fn audit_payloads_belong_to_each_rule() {
        let rules = r#"
- id: up
  action: score
  expression: 'true'
  action_parameters: { increment: 10 }
- id: at-10
  action: log
  expression: 'waf.score >= 10'
- id: up-more
  action: score
  expression: 'true'
  action_parameters: { increment: 5 }
- id: at-15
  action: log
  expression: 'waf.score >= 15 and http.request.uri.path == "/x"'
"#;
        let (waf, audits) = waf_with_audit("log_payloads: true", rules);
        let (mut tx, _) = start(&waf, "/x", &[]);
        tx.finish(None, None);
        let audits = audits.lock().unwrap();
        let waf = &audits[0].waf;
        assert_eq!(waf.score, 15);
        let ids: Vec<&str> = waf.rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["up", "at-10", "up-more", "at-15"]);
        // Each rule keeps the values it matched on, not the latest ones.
        assert_eq!(waf.rules[1].payloads["waf.score"], 10);
        assert_eq!(waf.rules[3].payloads["waf.score"], 15);
        assert_eq!(waf.rules[3].payloads["http.request.uri.path"], "/x");
        assert!(!waf.rules[3].payloads.contains_key("http.host"));
    }

    #[test]
    fn finish_runs_logging_phase_rules() {
        let rules = r#"
- id: tail
  phase: logging
  action: log
  expression: 'http.request.body.raw contains "x"'
"#;
        let (waf, audits) = waf_with_audit("", rules);
        let mut tx = started(&waf);
        let _ = tx.request_body(Bytes::from_static(b"xyz"), true);
        tx.finish(None, None);
        let audits = audits.lock().unwrap();
        let audit = audits.first().expect("logging rule should be recorded");
        assert_eq!(audit.waf.rules[0].id, "tail");
        assert!(audit.response.is_none());
    }

    #[test]
    fn finish_without_a_request_still_logs() {
        let mut tx = waf("", BLOCK_ADMIN).transaction();
        let record = tx.finish(None, Some("boom".into()));
        assert_eq!(record.status, 0);
        assert_eq!(record.host, "-");
        assert_eq!(record.client_ip, "-");
        assert_eq!(record.error.as_deref(), Some("boom"));
    }
}
