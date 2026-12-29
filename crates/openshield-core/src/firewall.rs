//! A configured firewall instance: everything built once from the config and
//! shared by every [`Transaction`].

use std::sync::Arc;

use log::info;
use serde::Deserialize;
use wirefilter_engine::Scheme;

use crate::compiler;
use crate::config::WafConfig;
use crate::geoip::GeoIp;
use crate::logging::{AuditLog, AuditSink};
use crate::transaction::Transaction;
use crate::waf::engine::{Engine, Phase};
use crate::waf::fields::UsedFields;
use crate::waf::jwt::JwtValidator;
use crate::waf::lists::Lists;
use crate::waf::ratelimit::{MemoryStore, RateLimitManager, RateLimitStore};
use crate::waf::scheme;

/// How much of each body is held for inspection. These belong to the host,
/// not the WAF configuration: they bound the memory a request may use and
/// how long the other side waits for a verdict. Rules only see whether a
/// body was cut short, through the `.truncated` fields.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct BodySettings {
    /// Request bytes retained for inspection.
    pub max_request_body_buffer: usize,
    /// Capture response bodies and run `response_body` rules on them.
    pub inspect_response_body: bool,
    /// Response bytes retained for inspection.
    pub max_response_body_buffer: usize,
}

impl Default for BodySettings {
    fn default() -> Self {
        Self {
            max_request_body_buffer: 1024 * 1024,
            inspect_response_body: false,
            max_response_body_buffer: 1024 * 1024,
        }
    }
}

/// Builds a [`Waf`]; see [`Waf::builder`].
pub struct WafBuilder<'c> {
    config: &'c WafConfig,
    body: BodySettings,
    geoip: Option<GeoIp>,
    audit_log: AuditLog,
    store: Arc<dyn RateLimitStore>,
}

impl WafBuilder<'_> {
    /// Replace the default body settings (1 MiB each way, response bodies
    /// not inspected).
    pub fn body_settings(mut self, body: BodySettings) -> Self {
        self.body = body;
        self
    }

    /// Look up the location and network of clients whose
    /// [`Connection`](crate::Connection) arrives without `geo`.
    pub fn geoip(mut self, geoip: GeoIp) -> Self {
        self.geoip = Some(geoip);
        self
    }

    /// Send audit entries to `sink` as well. With no sinks, no entries are
    /// built.
    pub fn audit_sink(mut self, sink: impl AuditSink + 'static) -> Self {
        self.audit_log.add_sink(Box::new(sink));
        self
    }

    /// Count rate limits in `store` instead of this process's memory, such
    /// as one shared between worker processes.
    pub fn rate_limit_store(mut self, store: Arc<dyn RateLimitStore>) -> Self {
        self.store = store;
        self
    }

    /// Compile the configuration.
    pub fn build(self) -> Result<Arc<Waf>, Box<dyn std::error::Error>> {
        let config = self.config;
        let scheme = scheme::build(&config.token_ids());
        info!("WAF scheme: {} fields", scheme.field_count());

        let mut used_fields = UsedFields::default();
        let engine = compiler::compile(
            config,
            &scheme,
            RateLimitManager::with_store(self.store),
            &mut used_fields,
        )
        .map_err(|e| format!("failed to compile rules: {e}"))?;
        info!("Rules compiled: {}", engine.rule_count());

        let jwt = JwtValidator::new(&config.token_configurations, &scheme)
            .map_err(|e| format!("failed to load token configurations: {e}"))?;
        used_fields.extend(jwt.fields());
        if !jwt.is_empty() {
            info!(
                "Token configurations: {}",
                config.token_configurations.len()
            );
        }

        let lists =
            Lists::from_config(&config.lists).map_err(|e| format!("failed to load lists: {e}"))?;

        if config.detection_only {
            info!("Detection-only mode: rules evaluate but no requests will be blocked");
        }

        Ok(Arc::new(Waf {
            has_request_body_rules: engine.has_phase(&Phase::RequestBody),
            has_response_body_rules: engine.has_phase(&Phase::ResponseBody),
            scheme,
            used_fields,
            engine,
            jwt,
            lists,
            geoip: self.geoip,
            audit_log: self.audit_log,
            detection_only: config.detection_only,
            body: self.body,
        }))
    }
}

/// The firewall: compiled rules, validators, lists and lookups.
///
/// Build one with [`Waf::builder`] and start a [`Transaction`] per request.
pub struct Waf {
    pub(crate) scheme: Scheme,
    /// The fields rules, token sources and rate limits read.
    pub(crate) used_fields: UsedFields,
    pub(crate) engine: Engine,
    pub(crate) jwt: JwtValidator,
    pub(crate) lists: Lists,
    pub(crate) geoip: Option<GeoIp>,
    pub(crate) audit_log: AuditLog,
    /// Evaluate rules and log, but never block.
    pub(crate) detection_only: bool,
    pub(crate) body: BodySettings,
    pub(crate) has_request_body_rules: bool,
    pub(crate) has_response_body_rules: bool,
}

impl Waf {
    /// Start from a validated configuration. By default bodies are inspected
    /// as in [`BodySettings::default`], rate limits are counted in this
    /// process, and there is no GeoIP lookup and no audit log.
    pub fn builder(config: &WafConfig) -> WafBuilder<'_> {
        WafBuilder {
            config,
            body: BodySettings::default(),
            geoip: None,
            audit_log: AuditLog::default(),
            store: Arc::new(MemoryStore::new()),
        }
    }

    /// Start processing a new request.
    pub fn transaction(self: &Arc<Self>) -> Transaction {
        Transaction::new(Arc::clone(self))
    }

    pub fn rule_count(&self) -> usize {
        self.engine.rule_count()
    }

    /// True when some rule reads the client's location or network.
    pub fn uses_geo(&self) -> bool {
        self.used_fields.any_under("ip.src.")
    }

    /// True when some rule runs in the `request_body` phase, so a host that
    /// must choose whether to read the body at all should read it.
    pub fn inspects_request_body(&self) -> bool {
        self.has_request_body_rules
    }

    /// True when a response body may be withheld or replaced, so the host
    /// must not promise the upstream's `Content-Length` to the client.
    pub fn rewrites_response_body(&self) -> bool {
        self.body.inspect_response_body && self.has_response_body_rules
    }
}
