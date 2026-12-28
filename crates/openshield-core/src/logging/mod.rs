mod format;
mod sink;

use std::path::PathBuf;

pub use format::{JsonFormatter, TextFormatter};
use serde::{Deserialize, Serialize};
pub use sink::FileSink;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Json,
    Text,
}

impl LogFormat {
    pub fn formatter(self) -> Box<dyn Formatter> {
        match self {
            Self::Json => Box::new(JsonFormatter),
            Self::Text => Box::new(TextFormatter),
        }
    }
}

/// Where and how the audit log is written.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditLogConfig {
    /// `/dev/stdout`, `/dev/stderr`, or a file that is appended to.
    pub path: PathBuf,
    pub format: LogFormat,
}

impl Default for AuditLogConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/dev/stderr"),
            format: LogFormat::Json,
        }
    }
}

/// Renders an entry as the bytes of one record, newline included.
pub trait Formatter: Send + Sync {
    fn format(&self, entry: &AuditLogEntry) -> Vec<u8>;
}

/// Receives audit entries. Hosts add their own, such as one forwarding to
/// the server's error log.
pub trait AuditSink: Send + Sync {
    fn write(&self, entry: &AuditLogEntry);
}

/// The sinks audit entries go to. Empty until the host adds one, for
/// example a [`FileSink`] opened from an [`AuditLogConfig`].
#[derive(Default)]
pub struct AuditLog {
    sinks: Vec<Box<dyn AuditSink>>,
}

impl AuditLog {
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    pub fn add_sink(&mut self, sink: Box<dyn AuditSink>) {
        self.sinks.push(sink);
    }

    pub fn write(&self, entry: &AuditLogEntry) {
        for sink in &self.sinks {
            sink.write(entry);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEntry {
    pub request_id: String,
    pub timestamp: String,
    pub waf: AuditWaf,
    pub request: AuditRequest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<AuditResponse>,
}

/// What the WAF decided and why.
#[derive(Debug, Clone, Serialize)]
pub struct AuditWaf {
    /// The terminal action: `pass`, `allow`, `block` or `challenge`.
    pub action: String,
    /// The action was recorded but not enforced.
    #[serde(skip_serializing_if = "is_false")]
    pub detection_only: bool,
    /// The final `waf.score`.
    #[serde(skip_serializing_if = "is_zero")]
    pub score: i64,
    /// Matches of logging-enabled rules, in evaluation order.
    pub rules: Vec<MatchedRule>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MatchedRule {
    pub id: String,
    pub action: String,
    /// With `log_payloads`, the fields this rule's expression references,
    /// as they were when it matched.
    #[serde(skip_serializing_if = "serde_json::Map::is_empty")]
    pub payloads: serde_json::Map<String, serde_json::Value>,
}

/// Header values grouped by lowercase name, in order of first appearance.
/// Serialized as a JSON object: `{"cookie": ["a=1", "b=2"]}`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Headers(pub Vec<(String, Vec<String>)>);

impl Headers {
    pub fn group(pairs: &[(String, String)]) -> Self {
        let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
        for (name, value) in pairs {
            let name = name.to_ascii_lowercase();
            match grouped.iter_mut().find(|(n, _)| *n == name) {
                Some((_, values)) => values.push(value.clone()),
                None => grouped.push((name, vec![value.clone()])),
            }
        }
        Self(grouped)
    }
}

impl Serialize for Headers {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().map(|(name, values)| (name, values)))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRequest {
    pub client_ip: String,
    pub method: String,
    pub protocol: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub headers: Headers,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub body_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditResponse {
    pub status: u16,
    pub headers: Headers,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub body_size: usize,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}
