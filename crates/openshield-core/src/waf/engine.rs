use std::collections::HashMap;
use std::sync::Arc;

use log::{debug, info};
use serde_json::Value;
use wirefilter_engine::{ExecutionContext, Filter, FilterValue, LhsValue};

use super::functions::JsonCache;
use super::payload;
use super::ratelimit::{RateLimitKey, RateLimitManager};
use super::scheme::SCORE_FIELD;
use crate::logging::MatchedRule;

#[derive(Debug, Clone)]
pub enum Action {
    Block {
        status_code: u16,
        content_type: Option<String>,
        content: Option<String>,
    },
    Allow,
    Log,
    Score {
        increment: i64,
    },
}

impl Action {
    /// The action's configuration name, as recorded in the audit log.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Block { .. } => "block",
            Self::Allow => "allow",
            Self::Log => "log",
            Self::Score { .. } => "score",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Phase {
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
    ResponseBody,
    Logging,
}

pub struct CompiledRule {
    pub id: String,
    pub phase: Phase,
    pub action: Action,
    pub filter: Filter,
    /// The expression of the `execute` rule that included this one, shared
    /// by all the rules it included.
    pub guard: Option<Arc<Filter>>,
    /// The values that select a rate-limited rule's counter.
    pub ratelimit_characteristics: Option<Vec<FilterValue>>,
    pub log_fields: Vec<String>,
    pub logging: bool,
}

pub enum RuleAction {
    Block {
        rule_id: String,
        status_code: u16,
        content_type: Option<String>,
        content: Option<String>,
    },
    Allow {
        rule_id: String,
    },
    NoMatch,
}

pub struct Engine {
    rules: HashMap<Phase, Vec<CompiledRule>>,
    pub ratelimit_mgr: RateLimitManager,
    log_payloads: bool,
}

impl Engine {
    pub fn new(
        rules: Vec<CompiledRule>,
        ratelimit_mgr: RateLimitManager,
        log_payloads: bool,
    ) -> Self {
        let mut grouped: HashMap<Phase, Vec<CompiledRule>> = HashMap::new();
        for rule in rules {
            grouped.entry(rule.phase.clone()).or_default().push(rule);
        }

        let total: usize = grouped.values().map(|v| v.len()).sum();
        info!("Engine loaded {} rules ({} phases)", total, grouped.len());
        for (phase, phase_rules) in &grouped {
            debug!("  {:?}: {} rules", phase, phase_rules.len());
        }

        Self {
            rules: grouped,
            ratelimit_mgr,
            log_payloads,
        }
    }

    /// Rules in `phase`, in execution order (test introspection).
    #[cfg(test)]
    pub fn rules_in(&self, phase: &Phase) -> &[CompiledRule] {
        self.rules.get(phase).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn evaluate(
        &self,
        phase: &Phase,
        ctx: &mut ExecutionContext<'_>,
        score: &mut i64,
        matched_rules: &mut Vec<MatchedRule>,
    ) -> RuleAction {
        let Some(phase_rules) = self.rules.get(phase) else {
            return RuleAction::NoMatch;
        };

        let _json_cache = JsonCache::enable();
        // The `execute` rule being run and whether its expression matched.
        // It is decided once, on reaching the first of its rules, so scores
        // added by the ruleset do not change whether the rest of it runs.
        let mut executing: Option<(&Arc<Filter>, bool)> = None;

        for rule in phase_rules {
            if let Some(guard) = &rule.guard {
                let runs = match executing {
                    Some((current, runs)) if Arc::ptr_eq(current, guard) => runs,
                    _ => matches(guard, ctx),
                };
                executing = Some((guard, runs));
                if !runs {
                    continue;
                }
            }

            if !matches(&rule.filter, ctx) {
                continue;
            }

            // Rate limit check
            if let Some(characteristics) = &rule.ratelimit_characteristics {
                let key = build_ratelimit_key(characteristics, ctx);
                let exceeded = self.ratelimit_mgr.check(&rule.id, &key);
                if !exceeded {
                    debug!("Rule '{}' matched but rate limit not exceeded", rule.id);
                    continue;
                }
                debug!("Rule '{}' rate limit exceeded", rule.id);
            }

            debug!("Rule '{}' matched (action: {:?})", rule.id, rule.action);

            if rule.logging {
                let payloads = if self.log_payloads {
                    payload::capture(ctx.scheme(), ctx, &rule.log_fields)
                } else {
                    serde_json::Map::new()
                };
                matched_rules.push(MatchedRule {
                    id: rule.id.clone(),
                    action: rule.action.name().into(),
                    payloads,
                });
            }

            match &rule.action {
                Action::Block {
                    status_code,
                    content_type,
                    content,
                } => {
                    info!("BLOCK by rule '{}' (status {})", rule.id, status_code);
                    return RuleAction::Block {
                        rule_id: rule.id.clone(),
                        status_code: *status_code,
                        content_type: content_type.clone(),
                        content: content.clone(),
                    };
                }
                Action::Allow => {
                    info!("ALLOW by rule '{}'", rule.id);
                    return RuleAction::Allow {
                        rule_id: rule.id.clone(),
                    };
                }
                Action::Log => {
                    info!("LOG by rule '{}'", rule.id);
                }
                Action::Score { increment } => {
                    *score = score.saturating_add(*increment);
                    debug!(
                        "SCORE by rule '{}': {:+} (now {})",
                        rule.id, increment, score
                    );
                    // Later rules, in this phase too, see the new value.
                    let _ = ctx.set_field_value_from_name(SCORE_FIELD, LhsValue::Int(*score));
                }
            }
        }

        RuleAction::NoMatch
    }

    pub fn rule_count(&self) -> usize {
        self.rules.values().map(|v| v.len()).sum()
    }

    pub fn has_phase(&self, phase: &Phase) -> bool {
        self.rules.get(phase).is_some_and(|v| !v.is_empty())
    }
}

fn matches(filter: &Filter, ctx: &ExecutionContext<'_>) -> bool {
    // Fails only for a filter compiled against another scheme, and the
    // compiler and the contexts share the firewall's.
    filter
        .execute(ctx)
        .expect("rules and contexts share one scheme")
}

fn build_ratelimit_key(
    characteristics: &[FilterValue],
    ctx: &ExecutionContext<'_>,
) -> RateLimitKey {
    let mut key = RateLimitKey::new();
    for characteristic in characteristics {
        let value = characteristic
            .execute(ctx)
            .expect("rules and contexts share one scheme");
        key.push(value.ok().map(|value| match payload::to_json(&value) {
            Value::String(text) => text,
            other => other.to_string(),
        }));
    }
    key
}

#[cfg(test)]
mod tests {

    use serde_json::{Map, Value};
    use wirefilter_engine::{FilterValue, LhsValue, Scheme};

    use super::{Action, CompiledRule, Engine, Phase, RuleAction};
    use crate::config::RateLimitConfig;
    use crate::waf::ratelimit::RateLimitManager;

    const HOST: &str = "http.host";
    const MATCH: &str = r#"http.host == "evil.com""#;

    fn scheme() -> Scheme {
        crate::waf::scheme::build(&[])
    }

    fn compile_rule(
        scheme: &Scheme,
        id: &str,
        phase: Phase,
        action: Action,
        expr: &str,
        logging: bool,
        ratelimit_characteristics: Option<Vec<FilterValue>>,
    ) -> CompiledRule {
        let ast = scheme.parse(expr).expect("expression should parse");
        let log_fields = crate::waf::payload::referenced_fields(&ast);
        let filter = ast.compile();
        CompiledRule {
            id: id.to_string(),
            phase,
            action,
            filter,
            guard: None,
            ratelimit_characteristics,
            log_fields,
            logging,
        }
    }

    struct Outcome {
        action: RuleAction,
        score: i64,
        /// (rule id, action) of each recorded match.
        matched: Vec<(String, String)>,
        /// Every recorded match's payloads, merged.
        payloads: Map<String, Value>,
    }

    /// Run a single phase against the engine with `fields` set on the context.
    fn evaluate_once(
        engine: &Engine,
        scheme: &Scheme,
        phase: Phase,
        fields: &[(&str, &[u8])],
    ) -> Outcome {
        let mut ctx = crate::waf::scheme::new_context(scheme);
        for (name, val) in fields {
            let f = scheme.get_field(name).expect("field should exist");
            ctx.set_field_value(f, LhsValue::Bytes(val.to_vec().into()))
                .expect("set field value");
        }
        let mut score = 0;
        let mut records = Vec::new();
        let action = engine.evaluate(&phase, &mut ctx, &mut score, &mut records);
        Outcome {
            action,
            score,
            matched: records
                .iter()
                .map(|r| (r.id.clone(), r.action.clone()))
                .collect(),
            payloads: records.into_iter().flat_map(|r| r.payloads).collect(),
        }
    }

    fn block_action() -> Action {
        Action::Block {
            status_code: 403,
            content_type: None,
            content: None,
        }
    }

    fn evil_host() -> [(&'static str, &'static [u8]); 1] {
        [(HOST, b"evil.com")]
    }

    #[test]
    fn matching_block_rule_returns_block() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "r1",
            Phase::RequestHeaders,
            block_action(),
            MATCH,
            true,
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), false);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        match out.action {
            RuleAction::Block {
                rule_id,
                status_code,
                ..
            } => {
                assert_eq!(rule_id, "r1");
                assert_eq!(status_code, 403);
            }
            _ => panic!("expected Block"),
        }
        assert_eq!(out.matched, vec![("r1".to_string(), "block".to_string())]);
    }

    #[test]
    fn non_matching_rule_returns_no_match() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "r1",
            Phase::RequestHeaders,
            block_action(),
            MATCH,
            true,
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), false);
        let out = evaluate_once(
            &engine,
            &scheme,
            Phase::RequestHeaders,
            &[(HOST, b"good.com")],
        );
        assert!(matches!(out.action, RuleAction::NoMatch));
        assert!(out.matched.is_empty());
    }

    #[test]
    fn log_action_records_matched_rule() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "log-rule",
            Phase::RequestHeaders,
            Action::Log,
            MATCH,
            true,
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), false);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        // Log is non-terminal: evaluation continues and returns NoMatch.
        assert!(matches!(out.action, RuleAction::NoMatch));
        assert_eq!(
            out.matched,
            vec![("log-rule".to_string(), "log".to_string())]
        );
    }

    #[test]
    fn score_action_accumulates_and_records() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "score-rule",
            Phase::RequestHeaders,
            Action::Score { increment: 10 },
            MATCH,
            true,
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), false);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert_eq!(out.score, 10);
        assert_eq!(
            out.matched,
            vec![("score-rule".to_string(), "score".to_string())]
        );
    }

    #[test]
    fn logging_false_suppresses_log_record() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "quiet-log",
            Phase::RequestHeaders,
            Action::Log,
            MATCH,
            false, // logging disabled
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), false);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert!(out.matched.is_empty(), "disabled logging must not record");
    }

    #[test]
    fn logging_false_keeps_score_effect_but_suppresses_record() {
        // The score still accumulates (it's the rule's effect, not logging) —
        // only the audit record of the hit is suppressed.
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "quiet-score",
            Phase::RequestHeaders,
            Action::Score { increment: 10 },
            MATCH,
            false,
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), false);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert_eq!(out.score, 10, "score still applies");
        assert!(out.matched.is_empty(), "disabled logging must not record");
    }

    #[test]
    fn score_is_visible_to_later_rules_in_the_same_phase() {
        let scheme = scheme();
        let score = |id: &str, increment| {
            let action = Action::Score { increment };
            compile_rule(
                &scheme,
                id,
                Phase::RequestHeaders,
                action,
                MATCH,
                true,
                None,
            )
        };
        let block = |id: &str, expr: &str| {
            let action = Action::Block {
                status_code: 403,
                content_type: None,
                content: None,
            };
            compile_rule(&scheme, id, Phase::RequestHeaders, action, expr, true, None)
        };
        let rules = vec![
            block("too-early", "waf.score != 0"),
            score("up", 15),
            score("down", -5),
            block("threshold", "waf.score >= 10"),
        ];
        let engine = Engine::new(rules, RateLimitManager::new(), false);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert_eq!(out.score, 10);
        match out.action {
            RuleAction::Block { rule_id, .. } => assert_eq!(rule_id, "threshold"),
            _ => panic!("expected block by 'threshold'"),
        }
    }

    #[test]
    fn logging_false_clears_log_flag_on_block() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "quiet-block",
            Phase::RequestHeaders,
            block_action(),
            MATCH,
            false,
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), false);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert!(matches!(out.action, RuleAction::Block { .. }));
        assert!(out.matched.is_empty(), "disabled logging must not record");
    }

    #[test]
    fn rules_evaluate_in_order_non_terminal_before_terminal() {
        // A Log rule (non-terminal) is recorded, then a Block rule (terminal)
        // returns. Insertion order within a phase is preserved.
        let scheme = scheme();
        let log_rule = compile_rule(
            &scheme,
            "first-log",
            Phase::RequestHeaders,
            Action::Log,
            MATCH,
            true,
            None,
        );
        let block_rule = compile_rule(
            &scheme,
            "then-block",
            Phase::RequestHeaders,
            block_action(),
            MATCH,
            true,
            None,
        );
        let engine = Engine::new(vec![log_rule, block_rule], RateLimitManager::new(), false);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        match out.action {
            RuleAction::Block { rule_id, .. } => assert_eq!(rule_id, "then-block"),
            _ => panic!("expected Block"),
        }
        assert_eq!(
            out.matched,
            vec![
                ("first-log".to_string(), "log".to_string()),
                ("then-block".to_string(), "block".to_string())
            ]
        );
    }

    #[test]
    fn only_rules_for_the_requested_phase_run() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "resp-rule",
            Phase::ResponseHeaders,
            block_action(),
            MATCH,
            true,
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), false);
        // Running a different phase must not fire the ResponseHeaders rule.
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert!(matches!(out.action, RuleAction::NoMatch));
    }

    #[test]
    fn payload_captured_when_enabled_and_logging_on() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "cap",
            Phase::RequestHeaders,
            Action::Log,
            MATCH,
            true,
            None,
        );
        let engine = Engine::new(
            vec![rule],
            RateLimitManager::new(),
            /* log_payloads */ true,
        );
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert!(
            out.payloads.contains_key(HOST),
            "referenced field should be captured"
        );
    }

    #[test]
    fn payload_not_captured_when_logging_off() {
        let scheme = scheme();
        let rule = compile_rule(
            &scheme,
            "cap",
            Phase::RequestHeaders,
            Action::Log,
            MATCH,
            false, // logging disabled -> no capture even with log_payloads on
            None,
        );
        let engine = Engine::new(vec![rule], RateLimitManager::new(), true);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert!(out.payloads.is_empty());
    }

    fn ratelimit_engine(scheme: &Scheme, requests_per_period: u64) -> Engine {
        let rule = compile_rule(
            scheme,
            "rl",
            Phase::RequestHeaders,
            block_action(),
            MATCH,
            true,
            Some(vec![scheme.parse_value("ip.src").unwrap().compile()]),
        );
        let mut mgr = RateLimitManager::new();
        mgr.add_rule(
            "rl",
            &RateLimitConfig {
                characteristics: vec![],
                period: 60,
                requests_per_period,
                mitigation_timeout: 0,
            },
        );
        Engine::new(vec![rule], mgr, false)
    }

    #[test]
    fn ratelimited_rule_fires_when_limit_exceeded() {
        // limit 0 -> the first matching request already exceeds.
        let scheme = scheme();
        let engine = ratelimit_engine(&scheme, 0);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert!(matches!(out.action, RuleAction::Block { .. }));
    }

    #[test]
    fn ratelimited_rule_skipped_when_under_limit() {
        // High limit -> a single request stays under and the rule is gated off,
        // even though its expression matches.
        let scheme = scheme();
        let engine = ratelimit_engine(&scheme, 1000);
        let out = evaluate_once(&engine, &scheme, Phase::RequestHeaders, &evil_host());
        assert!(matches!(out.action, RuleAction::NoMatch));
    }
}
