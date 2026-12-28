//! The proxy's configuration: server settings plus the embedded WAF config.
//!
//! Both live in one YAML file. The server keys are read here; every other
//! key belongs to [`WafConfig`].

use std::path::{Path, PathBuf};

use openshield_core::BodySettings;
use openshield_core::config::WafConfig;
use openshield_core::logging::{AuditLogConfig, LogFormat};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// Process log level: debug, info, warn or error. `RUST_LOG` overrides it.
    pub level: String,
    pub format: LogFormat,
    /// `/dev/stdout`, `/dev/stderr`, or a file that is appended to.
    pub access_log: PathBuf,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: LogFormat::Json,
            access_log: PathBuf::from("/dev/stdout"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub listen: String,
    pub upstream: String,

    #[serde(default)]
    pub tls: Option<TlsConfig>,

    #[serde(default)]
    pub workers: Option<usize>,

    #[serde(default = "default_pid_file")]
    pub pid_file: String,

    #[serde(default = "default_upgrade_sock")]
    pub upgrade_sock: String,

    #[serde(default)]
    pub upstream_keepalive_pool: Option<usize>,

    #[serde(default)]
    pub logging: LoggingConfig,

    #[serde(default)]
    pub metrics: Option<MetricsConfig>,

    /// Where the WAF's audit records are written.
    #[serde(default)]
    pub audit_log: AuditLogConfig,

    #[serde(default)]
    pub geoip: Option<GeoIpConfig>,

    /// How much of each body the proxy holds for the WAF to inspect.
    #[serde(flatten)]
    pub body: BodySettings,

    #[serde(flatten)]
    pub waf: WafConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GeoIpConfig {
    pub city_mmdb: PathBuf,
    pub asn_mmdb: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetricsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_metrics_listen")]
    pub listen: String,
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        Self::from_yaml(&content)
    }

    pub fn from_yaml(yaml: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let config: ServerConfig = openshield_core::config::parse_yaml(yaml)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), Box<dyn std::error::Error>> {
        if self.listen.is_empty() {
            return Err("listen address is required".into());
        }
        if self.upstream.is_empty() {
            return Err("upstream address is required".into());
        }
        self.waf.validate()
    }
}

fn default_true() -> bool {
    true
}
fn default_metrics_listen() -> String {
    "127.0.0.1:9090".into()
}
fn default_pid_file() -> String {
    "/tmp/openshield.pid".into()
}
fn default_upgrade_sock() -> String {
    "/tmp/openshield_upgrade.sock".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_and_waf_keys_share_one_file() {
        let cfg = ServerConfig::from_yaml(
            r#"
listen: "127.0.0.1:8080"
upstream: "https://app.internal"
workers: 2
upstream_keepalive_pool: 64
tls: {cert: c.pem, key: k.pem}
logging: {format: text, access_log: /tmp/a.log}
metrics: {listen: "0.0.0.0:9100"}
detection_only: true
max_request_body_buffer: 4096
log_payloads: true
geoip: {city_mmdb: city.mmdb, asn_mmdb: asn.mmdb}
lists:
  - {name: admins, kind: ip, items: [{ip: 10.0.0.0/8}]}
rulesets:
  - name: main
    kind: root
    rules:
      - id: r1
        action: block
        expression: 'ip.src in $admins'
"#,
        )
        .unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8080");
        assert_eq!(cfg.workers, Some(2));
        assert_eq!(cfg.upstream_keepalive_pool, Some(64));
        assert_eq!(cfg.pid_file, "/tmp/openshield.pid");
        assert!(cfg.tls.is_some());
        assert_eq!(cfg.logging.format, LogFormat::Text);
        assert_eq!(cfg.logging.access_log, PathBuf::from("/tmp/a.log"));
        assert_eq!(cfg.logging.level, "info");
        assert_eq!(cfg.audit_log.path, PathBuf::from("/dev/stderr"));
        let metrics = cfg.metrics.unwrap();
        assert!(metrics.enabled);
        assert_eq!(metrics.listen, "0.0.0.0:9100");

        assert!(cfg.waf.detection_only);
        assert_eq!(cfg.body.max_request_body_buffer, 4096);
        assert_eq!(cfg.body.max_response_body_buffer, 1_048_576);
        assert!(!cfg.body.inspect_response_body);
        let geoip = cfg.geoip.unwrap();
        assert_eq!(geoip.city_mmdb, PathBuf::from("city.mmdb"));
        assert_eq!(geoip.asn_mmdb, PathBuf::from("asn.mmdb"));
        assert!(cfg.waf.log_payloads);
        assert_eq!(cfg.waf.lists.len(), 1);
        assert_eq!(cfg.waf.rulesets[0].rules[0].id, "r1");
    }

    #[test]
    fn minimal_config_needs_only_listen_and_upstream() {
        let cfg = ServerConfig::from_yaml("listen: a\nupstream: b\n").unwrap();
        assert!(cfg.waf.rulesets.is_empty());
        assert!(!cfg.waf.log_payloads);
    }

    #[test]
    fn missing_server_keys_are_rejected() {
        assert!(ServerConfig::from_yaml("upstream: b\n").is_err());
        assert!(ServerConfig::from_yaml("listen: ''\nupstream: b\n").is_err());
    }

    #[test]
    fn waf_validation_still_runs() {
        let err = ServerConfig::from_yaml(
            "listen: a\nupstream: b\nlists:\n  - {name: x, kind: ip, items: []}\n  - {name: x, kind: asn, items: []}\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate list name"), "{err}");
    }

    #[test]
    fn old_logging_log_payloads_key_fails_loudly() {
        let err =
            ServerConfig::from_yaml("listen: a\nupstream: b\nlogging:\n  log_payloads: true\n")
                .unwrap_err();
        assert!(err.to_string().contains("log_payloads"), "{err}");
    }
}
