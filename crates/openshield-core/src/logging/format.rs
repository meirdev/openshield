use super::{AuditLogEntry, Formatter, Headers};

pub struct JsonFormatter;

impl Formatter for JsonFormatter {
    fn format(&self, entry: &AuditLogEntry) -> Vec<u8> {
        let mut buf = serde_json::to_vec(entry).unwrap_or_default();
        buf.push(b'\n');
        buf
    }
}

pub struct TextFormatter;

/// Longest body excerpt shown, in bytes.
const BODY_EXCERPT: usize = 500;

impl Formatter for TextFormatter {
    fn format(&self, entry: &AuditLogEntry) -> Vec<u8> {
        use std::fmt::Write as _;

        let req = &entry.request;
        let mut out = String::new();
        let target = if req.query.is_empty() {
            req.path.clone()
        } else {
            format!("{}?{}", req.path, req.query)
        };
        let status = entry
            .response
            .as_ref()
            .map_or_else(|| "-".to_string(), |r| r.status.to_string());
        let _ = writeln!(
            out,
            "{} [{}] {} {} {} \"{} {} {}\" -> {}",
            entry.timestamp,
            entry.request_id,
            entry.waf.action,
            req.client_ip,
            req.host,
            req.method,
            target,
            req.protocol,
            status
        );

        if entry.waf.detection_only {
            let _ = writeln!(out, "  detection only: not enforced");
        }
        if !entry.waf.rules.is_empty() {
            let _ = writeln!(out, "  rules:");
        }
        for rule in &entry.waf.rules {
            let _ = writeln!(out, "    {} {}", rule.id, rule.action);
            for (field, value) in &rule.payloads {
                let _ = writeln!(out, "      {field}: {value}");
            }
        }
        if entry.waf.score != 0 {
            let _ = writeln!(out, "  score: {}", entry.waf.score);
        }

        write_headers(&mut out, '>', &req.headers);
        write_body(&mut out, '>', req.body.as_deref(), req.body_size);
        if let Some(resp) = &entry.response {
            write_headers(&mut out, '<', &resp.headers);
            write_body(&mut out, '<', resp.body.as_deref(), resp.body_size);
        }
        out.into_bytes()
    }
}

fn write_headers(out: &mut String, mark: char, headers: &Headers) {
    use std::fmt::Write as _;
    for (name, values) in &headers.0 {
        for value in values {
            let _ = writeln!(out, "  {mark} {name}: {value}");
        }
    }
}

fn write_body(out: &mut String, mark: char, body: Option<&str>, size: u64) {
    use std::fmt::Write as _;
    let Some(body) = body else {
        if size > 0 {
            let _ = writeln!(out, "  {mark} body ({size} bytes, not captured)");
        }
        return;
    };
    let excerpt = excerpt(body, BODY_EXCERPT);
    let more = if excerpt.len() < body.len() {
        "…"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "  {mark} body ({size} bytes): {}{more}",
        excerpt.replace('\r', "\\r").replace('\n', "\\n")
    );
}

/// The longest prefix of `s` within `max` bytes that ends on a character
/// boundary.
fn excerpt(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {

    use super::super::{AuditRequest, AuditResponse, AuditWaf, MatchedRule};
    use super::*;

    fn headers(lines: &[(&str, &str)]) -> Headers {
        let mut builder = http::Response::builder();
        for (name, value) in lines {
            builder = builder.header(*name, *value);
        }
        Headers::from(builder.body(()).unwrap().headers())
    }

    fn entry() -> AuditLogEntry {
        AuditLogEntry {
            request_id: "7f3c".into(),
            timestamp: "2026-10-25T10:00:00.000Z".into(),
            waf: AuditWaf {
                action: "block".into(),
                detection_only: false,
                score: 10,
                rules: vec![
                    MatchedRule {
                        id: "admin".into(),
                        action: "block".into(),
                        payloads: serde_json::Map::from_iter([(
                            "http.request.uri.path".to_string(),
                            serde_json::Value::String("/admin".into()),
                        )]),
                    },
                    MatchedRule {
                        id: "942100".into(),
                        action: "log".into(),
                        payloads: serde_json::Map::new(),
                    },
                ],
            },
            request: AuditRequest {
                client_ip: "10.0.0.1".into(),
                method: "POST".into(),
                protocol: "HTTP/1.1".into(),
                host: "example.com".into(),
                path: "/admin".into(),
                query: "x=1".into(),
                headers: headers(&[
                    ("content-type", "text/plain"),
                    ("user-agent", "curl"),
                    ("Cookie", "a=1"),
                    ("cookie", "b=2"),
                ]),
                body: Some("pay\nload".into()),
                body_size: 8,
            },
            response: Some(AuditResponse {
                status: 418,
                headers: headers(&[("content-type", "text/plain")]),
                body: None,
                body_size: 4,
            }),
        }
    }

    #[test]
    fn text_record_is_a_summary_line_plus_details() {
        let text = String::from_utf8(TextFormatter.format(&entry())).unwrap();
        assert_eq!(
            text,
            "2026-10-25T10:00:00.000Z [7f3c] block 10.0.0.1 example.com \"POST /admin?x=1 HTTP/1.1\" -> 418\n\
             \x20 rules:\n\
             \x20   admin block\n\
             \x20     http.request.uri.path: \"/admin\"\n\
             \x20   942100 log\n\
             \x20 score: 10\n\
             \x20 > content-type: text/plain\n\
             \x20 > user-agent: curl\n\
             \x20 > cookie: a=1\n\
             \x20 > cookie: b=2\n\
             \x20 > body (8 bytes): pay\\nload\n\
             \x20 < content-type: text/plain\n\
             \x20 < body (4 bytes, not captured)\n"
        );
    }

    #[test]
    fn empty_parts_are_omitted() {
        let mut e = entry();
        e.waf.score = 0;
        e.waf.rules.truncate(1);
        e.waf.rules[0].payloads.clear();
        e.request.query.clear();
        e.request.body = None;
        e.request.body_size = 0;
        e.response = None;
        let text = String::from_utf8(TextFormatter.format(&e)).unwrap();
        assert_eq!(
            text,
            "2026-10-25T10:00:00.000Z [7f3c] block 10.0.0.1 example.com \"POST /admin HTTP/1.1\" -> -\n\
             \x20 rules:\n\
             \x20   admin block\n\
             \x20 > content-type: text/plain\n\
             \x20 > user-agent: curl\n\
             \x20 > cookie: a=1\n\
             \x20 > cookie: b=2\n"
        );
    }

    #[test]
    fn body_excerpt_respects_character_boundaries() {
        let body = "é".repeat(400); // 800 bytes
        let mut e = entry();
        e.request.body = Some(body.clone());
        e.request.body_size = body.len() as u64;
        let text = String::from_utf8(TextFormatter.format(&e)).unwrap();
        let line = text.lines().find(|l| l.starts_with("  > body")).unwrap();
        assert!(line.ends_with('…'));
        assert_eq!(excerpt(&body, BODY_EXCERPT).len(), 500);
        assert_eq!(excerpt("abc", 2), "ab");
        assert_eq!(excerpt("abc", 3), "abc");
    }

    #[test]
    fn json_is_one_object_per_line() {
        let bytes = JsonFormatter.format(&entry());
        assert!(bytes.ends_with(b"\n"));
        let v: serde_json::Value = serde_json::from_slice(&bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(
            v["waf"],
            serde_json::json!({
                "action": "block",
                "score": 10,
                "rules": [
                    {"id": "admin", "action": "block", "payloads": {"http.request.uri.path": "/admin"}},
                    {"id": "942100", "action": "log"}
                ]
            }),
            "detection_only is omitted when off, payloads when empty"
        );
        assert_eq!(v["request"]["path"], "/admin");
        // Headers are an object of value arrays, names folded to lowercase.
        assert_eq!(
            v["request"]["headers"],
            serde_json::json!({
                "content-type": ["text/plain"],
                "user-agent": ["curl"],
                "cookie": ["a=1", "b=2"]
            })
        );
        // Key order follows first appearance.
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.find("\"content-type\"").unwrap() < text.find("\"cookie\"").unwrap());

        let mut e = entry();
        e.waf.detection_only = true;
        let v: serde_json::Value = serde_json::from_slice(&JsonFormatter.format(&e)).unwrap();
        assert_eq!(v["waf"]["detection_only"], true);
    }
}
