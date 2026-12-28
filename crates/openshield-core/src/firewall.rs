//! A configured firewall instance: everything built once from the config and
//! shared by every [`Transaction`].

use std::sync::Arc;

use log::info;
use serde::Deserialize;
use wirefilter_engine::Scheme;

use crate::challenge::ChallengeManager;
use crate::compiler;
use crate::config::WafConfig;
use crate::geoip::GeoIp;
use crate::logging::{AuditLog, AuditSink};
use crate::transaction::Transaction;
use crate::waf::engine::{Engine, Phase};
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

/// The firewall: compiled rules, validators, lists and lookups.
///
/// Build one with [`Waf::from_config`], wrap it in an [`Arc`], and start a
/// [`Transaction`] per request.
pub struct Waf {
    pub(crate) scheme: Scheme,
    pub(crate) engine: Engine,
    pub(crate) jwt: JwtValidator,
    pub(crate) lists: Lists,
    pub(crate) geoip: Option<GeoIp>,
    pub(crate) challenge: Option<ChallengeManager>,
    pub(crate) audit_log: AuditLog,
    /// Evaluate rules and log, but never block or challenge.
    pub(crate) detection_only: bool,
    pub(crate) body: BodySettings,
    pub(crate) has_request_body_rules: bool,
    pub(crate) has_response_body_rules: bool,
}

impl Waf {
    pub fn add_audit_sink(&mut self, sink: Box<dyn AuditSink>) {
        self.audit_log.add_sink(sink);
    }

    /// Replace the default body settings (1 MiB each way, response bodies
    /// not inspected).
    pub fn set_body_settings(&mut self, body: BodySettings) {
        self.body = body;
    }

    /// Build with the in-process rate-limit store.
    pub fn from_config(config: &WafConfig) -> Result<Self, Box<dyn std::error::Error>> {
        Self::from_config_with_store(config, Arc::new(MemoryStore::new()))
    }

    /// Build with a rate-limit store of the host's choosing, such as one in
    /// memory shared between worker processes.
    pub fn from_config_with_store(
        config: &WafConfig,
        store: Arc<dyn RateLimitStore>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let geoip = match config.geoip.as_ref() {
            Some(geo_cfg) => {
                let g = GeoIp::open(&geo_cfg.city_mmdb, &geo_cfg.asn_mmdb)
                    .map_err(|e| format!("failed to open MaxMind databases: {e}"))?;
                info!(
                    "GeoIP loaded: city={:?}, asn={:?}",
                    geo_cfg.city_mmdb, geo_cfg.asn_mmdb
                );
                Some(g)
            }
            None => None,
        };

        let scheme = scheme::build(&config.token_ids());
        info!("WAF scheme: {} fields", scheme.field_count());

        let engine = compiler::compile(config, &scheme, Some(RateLimitManager::with_store(store)))
            .map_err(|e| format!("failed to compile rules: {e}"))?;
        info!("Rules compiled: {}", engine.rule_count());

        let jwt = JwtValidator::new(&config.token_configurations, &scheme)
            .map_err(|e| format!("failed to load token configurations: {e}"))?;
        if !jwt.is_empty() {
            info!(
                "Token configurations: {}",
                config.token_configurations.len()
            );
        }

        let lists =
            Lists::from_config(&config.lists).map_err(|e| format!("failed to load lists: {e}"))?;

        let challenge = config.challenge.as_ref().map(|cfg| {
            info!("Challenge page enabled (Turnstile)");
            ChallengeManager::new(cfg)
        });

        let audit_log = AuditLog::new(&config.audit_log).map_err(|e| {
            format!(
                "failed to open audit log {}: {e}",
                config.audit_log.path.display()
            )
        })?;
        info!(
            "Audit log: {} ({:?})",
            config.audit_log.path.display(),
            config.audit_log.format
        );

        if config.detection_only {
            info!("Detection-only mode: rules evaluate but no requests will be blocked");
        }

        let has_request_body_rules = engine.has_phase(&Phase::RequestBody);
        let has_response_body_rules = engine.has_phase(&Phase::ResponseBody);

        Ok(Self {
            scheme,
            engine,
            jwt,
            lists,
            geoip,
            challenge,
            audit_log,
            detection_only: config.detection_only,
            body: BodySettings::default(),
            has_request_body_rules,
            has_response_body_rules,
        })
    }

    /// Start processing a new request.
    pub fn transaction(self: &Arc<Self>) -> Transaction {
        Transaction::new(Arc::clone(self))
    }

    pub fn scheme(&self) -> &Scheme {
        &self.scheme
    }

    pub fn body_settings(&self) -> &BodySettings {
        &self.body
    }

    pub fn challenge(&self) -> Option<&ChallengeManager> {
        self.challenge.as_ref()
    }

    pub fn rule_count(&self) -> usize {
        self.engine.rule_count()
    }

    /// True when some rule runs in the `request_body` phase, so a host that
    /// must choose whether to read the body at all should read it.
    pub fn inspects_request_body(&self) -> bool {
        self.has_request_body_rules
    }

    /// True when a response body may be withheld or replaced, so the host
    /// must not promise the upstream `Content-Length` to the client.
    pub fn rewrites_response_body(&self) -> bool {
        self.body.inspect_response_body && self.has_response_body_rules
    }
}
