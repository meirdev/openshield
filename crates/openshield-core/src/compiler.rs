use std::collections::HashSet;
use std::sync::Arc;

use log::{debug, warn};
use wirefilter_engine::{Filter, FilterValue, Scheme};

use crate::config;
use crate::waf::engine::{Action, CompiledRule, Engine, Phase};
use crate::waf::fields::UsedFields;
use crate::waf::functions::RuleCompiler;
use crate::waf::payload;
use crate::waf::ratelimit::RateLimitManager;

/// Compile the root rulesets from config into an Engine, expanding
/// `execute` rules in place. The fields the rules read are added to `used`.
pub fn compile(
    config: &config::WafConfig,
    scheme: &Scheme,
    mut mgr: RateLimitManager,
    used: &mut UsedFields,
) -> Result<Engine, Box<dyn std::error::Error>> {
    let mut rules = Vec::new();

    let mut executed = HashSet::new();

    for root in config
        .rulesets
        .iter()
        .filter(|r| r.kind == config::RulesetKind::Root)
    {
        debug!("Compiling root ruleset '{}'", root.name);

        for rule_cfg in &root.rules {
            if !rule_cfg.enabled {
                debug!("Skipping disabled rule '{}'", rule_cfg.id);
                continue;
            }

            if let config::Action::Execute = rule_cfg.action {
                let params = rule_cfg.action_parameters.as_ref();
                let id = params
                    .and_then(|p| p.id.as_deref())
                    .ok_or_else(|| format!("rule '{}': execute requires an id", rule_cfg.id))?;
                let ruleset = config
                    .rulesets
                    .iter()
                    .find(|r| r.name == id)
                    .ok_or_else(|| format!("rule '{}': unknown ruleset '{}'", rule_cfg.id, id))?;
                let overrides = params.and_then(|p| p.overrides.clone()).unwrap_or_default();
                let (guard, guard_fields) = parse_expression(rule_cfg, scheme)?;
                used.extend(guard_fields);
                let guard = Arc::new(guard);

                debug!("Expanding ruleset '{}' via rule '{}'", id, rule_cfg.id);
                executed.insert(id);
                for rs_rule in &ruleset.rules {
                    let (enabled, action) = overrides.resolve(rs_rule);
                    if !enabled {
                        debug!("  skipping disabled rule '{}'", rs_rule.id);
                        continue;
                    }
                    let guard = Some(Arc::clone(&guard));
                    rules.push(compile_rule(
                        rs_rule, &action, guard, scheme, &mut mgr, used,
                    )?);
                }
                continue;
            }

            rules.push(compile_rule(
                rule_cfg,
                &rule_cfg.action,
                None,
                scheme,
                &mut mgr,
                used,
            )?);
        }
    }

    for rs in &config.rulesets {
        if rs.kind != config::RulesetKind::Root && !executed.contains(rs.name.as_str()) {
            warn!(
                "Ruleset '{}' is never executed; its rules will not run",
                rs.name
            );
        }
    }

    Ok(Engine::new(rules, mgr, config.log_payloads))
}

/// Compile a single rule. `action` may differ from `rule_cfg.action` when an
/// `execute` override applies; `guard` is that rule's expression.
fn compile_rule(
    rule_cfg: &config::RuleConfig,
    action: &config::Action,
    guard: Option<Arc<Filter>>,
    scheme: &Scheme,
    mgr: &mut RateLimitManager,
    used: &mut UsedFields,
) -> Result<CompiledRule, Box<dyn std::error::Error>> {
    debug!("Compiling rule '{}'", rule_cfg.id);

    let (filter, log_fields) = parse_expression(rule_cfg, scheme)?;
    used.extend(log_fields.iter().cloned());

    let phase = convert_phase(&rule_cfg.phase);
    let action = convert_action(rule_cfg, action)?;

    let ratelimit_characteristics = if let Some(ref rl_cfg) = rule_cfg.ratelimit {
        mgr.add_rule(&rule_cfg.id, rl_cfg);
        debug!(
            "  rate limit: {} per {}s, then {}s of mitigation",
            rl_cfg.requests_per_period, rl_cfg.period, rl_cfg.mitigation_timeout
        );
        Some(compile_characteristics(rule_cfg, rl_cfg, scheme, used)?)
    } else {
        None
    };

    Ok(CompiledRule {
        id: rule_cfg.id.clone(),
        phase,
        action,
        filter,
        guard,
        ratelimit_characteristics,
        log_fields,
        logging: rule_cfg.logging.enabled,
    })
}

/// Compile a rule's expression, and list the fields it reads.
fn parse_expression(
    rule: &config::RuleConfig,
    scheme: &Scheme,
) -> Result<(Filter, Vec<String>), String> {
    let ast = scheme
        .parse(&rule.expression)
        .map_err(|e| format!("Failed to parse rule '{}': {}", rule.id, e))?;
    let fields = payload::referenced_fields(&ast);
    let filter = ast.compile_with_compiler(&mut RuleCompiler::new(scheme));
    Ok((filter, fields))
}

/// Compile the expressions whose values select a rule's counter; `ip.src`
/// when none are given.
fn compile_characteristics(
    rule: &config::RuleConfig,
    ratelimit: &config::RateLimitConfig,
    scheme: &Scheme,
    used: &mut UsedFields,
) -> Result<Vec<FilterValue>, String> {
    let default = ["ip.src".to_string()];
    let expressions = if ratelimit.characteristics.is_empty() {
        &default[..]
    } else {
        &ratelimit.characteristics
    };
    expressions
        .iter()
        .map(|expression| {
            let ast = scheme.parse_value(expression).map_err(|e| {
                format!(
                    "rule '{}': rate limit characteristic '{expression}': {e}",
                    rule.id
                )
            })?;
            used.extend(payload::value_fields(&ast));
            Ok(ast.compile_with_compiler(&mut RuleCompiler::new(scheme)))
        })
        .collect()
}

fn convert_phase(phase: &config::Phase) -> Phase {
    match phase {
        config::Phase::RequestHeaders => Phase::RequestHeaders,
        config::Phase::RequestBody => Phase::RequestBody,
        config::Phase::ResponseHeaders => Phase::ResponseHeaders,
        config::Phase::ResponseBody => Phase::ResponseBody,
        config::Phase::Logging => Phase::Logging,
    }
}

fn convert_action(
    rule: &config::RuleConfig,
    action: &config::Action,
) -> Result<Action, Box<dyn std::error::Error>> {
    Ok(match action {
        config::Action::Block => {
            let (status_code, content_type, content) =
                if let Some(ref params) = rule.action_parameters {
                    if let Some(ref resp) = params.response {
                        (
                            resp.status_code,
                            resp.content_type.clone(),
                            resp.content.clone(),
                        )
                    } else {
                        (403, None, None)
                    }
                } else {
                    (403, None, None)
                };
            Action::Block {
                status_code,
                content_type,
                content,
            }
        }
        config::Action::Allow => Action::Allow,
        config::Action::Log => Action::Log,
        config::Action::Score => {
            let increment = rule
                .action_parameters
                .as_ref()
                .and_then(|p| p.increment)
                .ok_or_else(|| format!("rule '{}' has action 'score' but no increment", rule.id))?;
            Action::Score { increment }
        }
        config::Action::Execute => {
            return Err(format!("rule '{}': nested execute is not supported", rule.id).into());
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(yaml: &str) -> Result<Engine, Box<dyn std::error::Error>> {
        let cfg: config::WafConfig = serde_saphyr::from_str(yaml)?;
        let scheme = crate::waf::scheme::build(&cfg.token_ids());
        compile_all(&cfg, &scheme)
    }

    fn compile_all(
        cfg: &config::WafConfig,
        scheme: &Scheme,
    ) -> Result<Engine, Box<dyn std::error::Error>> {
        compile(
            cfg,
            scheme,
            RateLimitManager::new(),
            &mut UsedFields::default(),
        )
    }

    const BASE: &str = r#"
rulesets:
  - name: crs
    rules:
      - id: "1"
        categories: [a]
        action: block
        expression: 'http.request.uri.path contains "1"'
      - id: "2"
        categories: [b]
        action: log
        expression: 'http.request.uri.path contains "2"'
      - id: "3"
        enabled: false
        action: log
        expression: 'http.request.uri.path contains "3"'
"#;

    fn ids(engine: &Engine) -> Vec<String> {
        engine
            .rules_in(&Phase::RequestHeaders)
            .iter()
            .map(|r| r.id.clone())
            .collect()
    }

    #[test]
    fn only_root_rulesets_run_in_config_order() {
        let engine = load(&format!(
            r#"{BASE}
  - name: first
    kind: root
    rules:
      - id: a
        action: log
        expression: 'http.host == "x"'
  - name: second
    kind: root
    rules:
      - id: b
        action: log
        expression: 'http.host == "y"'
"#
        ))
        .unwrap();
        // `crs` is not a root ruleset and is never executed, so none of its
        // rules are loaded.
        assert_eq!(ids(&engine), vec!["a", "b"]);
    }

    #[test]
    fn execute_expands_ruleset_in_place_and_skips_disabled() {
        let engine = load(&format!(
            r#"{BASE}
  - name: main
    kind: root
    rules:
      - id: before
        action: log
        expression: 'http.host == "x"'
      - id: run
        action: execute
        expression: "true"
        action_parameters:
          id: crs
      - id: after
        action: log
        expression: 'http.host == "y"'
      - id: off
        enabled: false
        action: log
        expression: 'http.host == "z"'
"#
        ))
        .unwrap();
        assert_eq!(ids(&engine), vec!["before", "1", "2", "after"]);
    }

    #[test]
    fn execute_applies_action_overrides() {
        let engine = load(&format!(
            r#"{BASE}
  - name: main
    kind: root
    rules:
      - id: run
        action: execute
        expression: "true"
        action_parameters:
          id: crs
          overrides:
            action: log
            categories:
              - category: b
                enabled: false
            rules:
              - id: "3"
                enabled: true
                action: allow
"#
        ))
        .unwrap();
        let rules = engine.rules_in(&Phase::RequestHeaders);
        assert_eq!(ids(&engine), vec!["1", "3"]);
        assert!(matches!(rules[0].action, Action::Log));
        assert!(matches!(rules[1].action, Action::Allow));
    }

    /// A root rule running `crs` when `guard` matches.
    fn guarded(guard: &str, crs_rules: &str) -> String {
        format!(
            r#"
rulesets:
  - name: crs
    rules:
{crs_rules}
  - name: main
    kind: root
    rules:
      - {{id: run, action: execute, expression: '{guard}', action_parameters: {{id: crs}}}}
"#
        )
    }

    /// The IDs of the rules that match a request for `path`.
    fn matches_for(yaml: &str, path: &str) -> Vec<String> {
        let cfg: config::WafConfig = serde_saphyr::from_str(yaml).unwrap();
        let scheme = crate::waf::scheme::build(&[]);
        let engine = compile_all(&cfg, &scheme).unwrap();
        let mut ctx = crate::waf::scheme::new_context(&scheme);
        ctx.set_field_value_from_name("http.request.uri.path", path.to_string())
            .unwrap();
        let mut matched = Vec::new();
        engine.evaluate(&Phase::RequestHeaders, &mut ctx, &mut 0, &mut matched);
        matched.into_iter().map(|m| m.id).collect()
    }

    #[test]
    fn execute_expression_guards_each_rule() {
        let yaml = guarded(
            r#"http.request.uri.path contains "a""#,
            r#"      - {id: "1", action: log, expression: 'http.request.uri.path contains "1"'}
      - {id: "2", action: log, expression: 'http.request.uri.path contains "2"'}"#,
        );
        assert_eq!(matches_for(&yaml, "/a12"), ["1", "2"]);
        assert_eq!(matches_for(&yaml, "/a2"), ["2"]);
        assert!(matches_for(&yaml, "/12").is_empty());
    }

    #[test]
    fn execute_expression_is_evaluated_once() {
        // The first rule changes what the guard would say now, but the
        // ruleset is already running.
        let yaml = guarded(
            "waf.score == 0",
            r#"      - {id: up, action: score, expression: "true", action_parameters: {increment: 5}}
      - {id: after, action: log, expression: "waf.score == 5"}"#,
        );
        assert_eq!(matches_for(&yaml, "/"), ["up", "after"]);
    }

    #[test]
    fn rate_limit_characteristics_are_checked() {
        let compile = |characteristics: &str| {
            load(&format!(
                r#"
rulesets:
  - name: main
    kind: root
    rules:
      - id: rl
        action: block
        expression: "true"
        ratelimit: {{characteristics: ['{characteristics}'], period: 60, requests_per_period: 1}}
"#
            ))
        };
        for valid in [
            "ip.src",
            r#"http.request.headers["x-api-key"]"#,
            r#"http.request.headers["x-api-key"][0]"#,
            "lower(http.host)",
        ] {
            assert!(compile(valid).is_ok(), "{valid}");
        }
        let err = compile("ip.source").err().unwrap().to_string();
        assert!(
            err.contains("rule 'rl'") && err.contains("ip.source"),
            "{err}"
        );
    }

    #[test]
    fn rate_limits_count_each_value_separately() {
        let cfg: config::WafConfig = serde_saphyr::from_str(
            r#"
rulesets:
  - name: main
    kind: root
    rules:
      - id: rl
        action: log
        expression: "true"
        ratelimit:
          characteristics: ['http.request.uri.args["a"]', 'http.request.uri.args["b"]']
          period: 60
          requests_per_period: 1
"#,
        )
        .unwrap();
        let scheme = crate::waf::scheme::build(&[]);
        let engine = compile_all(&cfg, &scheme).unwrap();
        let limited = |name: &str| {
            let mut ctx = crate::waf::scheme::new_context(&scheme);
            let args = crate::waf::fields::map_of_arrays([(name, "1")]);
            ctx.set_field_value_from_name("http.request.uri.args", args)
                .unwrap();
            let mut matched = Vec::new();
            engine.evaluate(&Phase::RequestHeaders, &mut ctx, &mut 0, &mut matched);
            !matched.is_empty()
        };
        assert!(!limited("a"));
        assert!(!limited("b"), "a=1 and b=1 are different keys");
        assert!(!limited("c"), "so is having neither");
        assert!(limited("a"));
        assert!(limited("c"));
    }

    #[test]
    fn execute_with_true_runs_ruleset_unconditionally() {
        let cfg: config::WafConfig = serde_saphyr::from_str(&format!(
            r#"{BASE}
  - name: main
    kind: root
    rules:
      - id: run
        action: execute
        expression: "true"
        action_parameters:
          id: crs
"#
        ))
        .unwrap();
        let scheme = crate::waf::scheme::build(&cfg.token_ids());
        let engine = compile_all(&cfg, &scheme).unwrap();

        // The constant is not a payload field.
        let rules = engine.rules_in(&Phase::RequestHeaders);
        assert_eq!(rules[0].log_fields, vec!["http.request.uri.path"]);

        let mut ctx = crate::waf::scheme::new_context(&scheme);
        let path = scheme.get_field("http.request.uri.path").unwrap();
        ctx.set_field_value(path, "/a1").unwrap();
        let action = engine.evaluate(&Phase::RequestHeaders, &mut ctx, &mut 0, &mut Vec::new());
        match action {
            crate::waf::engine::RuleAction::Block { rule_id, .. } => assert_eq!(rule_id, "1"),
            _ => panic!("expected Block by rule '1'"),
        }
    }

    fn jwt_config(rules: &str) -> config::WafConfig {
        use crate::waf::jwt::test_support::hs256_config;

        serde_saphyr::from_str(&format!(
            "token_configurations:{}rulesets:\n  - name: main\n    kind: \
             root\n    rules:\n{rules}",
            hs256_config("api")
        ))
        .unwrap()
    }

    #[test]
    fn jwt_rules_gate_requests_on_token_and_claims() {
        use serde_json::json;

        use crate::request::test_support::parts;
        use crate::request::{Connection, Request};
        use crate::waf::engine::RuleAction;
        use crate::waf::fields::FieldWriter;
        use crate::waf::jwt::JwtValidator;
        use crate::waf::jwt::test_support::hs256_token;
        use crate::waf::populate;

        let cfg = jwt_config(
            r#"
      - id: require-jwt
        action: block
        expression: 'not is_jwt_valid("api")'
      - id: admins-only
        action: block
        expression: 'http.request.uri.path == "/admin" and not any(http.request.jwt.claims.aud["api"][*] == "admin")'
"#,
        );
        let scheme = crate::waf::scheme::build(&cfg.token_ids());
        let engine = compile_all(&cfg, &scheme).unwrap();
        let jwt = JwtValidator::new(&cfg.token_configurations, &scheme).unwrap();

        // The ID of the rule that blocks the request, if any.
        let blocked_by = |path: &str, authorization: Option<&str>| {
            let headers: Vec<(&str, &[u8])> = authorization
                .iter()
                .map(|value| ("authorization", value.as_bytes()))
                .collect();
            let req = Request::new(&parts("GET", path, &headers), Connection::default());
            let mut ctx = crate::waf::scheme::new_context(&scheme);
            let mut fields = FieldWriter {
                ctx: &mut ctx,
                scheme: &scheme,
                used: &UsedFields::all(),
            };
            populate::request_fields(&mut fields, &req);
            let outcomes = jwt.evaluate(fields.ctx);
            populate::jwt_fields(&mut fields, &outcomes);
            match engine.evaluate(&Phase::RequestHeaders, &mut ctx, &mut 0, &mut Vec::new()) {
                RuleAction::Block { rule_id, .. } => Some(rule_id),
                _ => None,
            }
        };
        let require_jwt = Some("require-jwt".to_string());

        assert_eq!(blocked_by("/", None), require_jwt);
        assert_eq!(blocked_by("/", Some("Bearer junk")), require_jwt);

        let user = format!("Bearer {}", hs256_token(&json!({"aud": "users"})));
        assert_eq!(blocked_by("/", Some(&user)), None);
        assert_eq!(
            blocked_by("/admin", Some(&user)),
            Some("admins-only".to_string())
        );

        let admin = hs256_token(&json!({"aud": ["users", "admin"]}));
        assert_eq!(blocked_by("/admin", Some(&admin)), None);
    }

    #[test]
    fn jwt_rule_with_unknown_token_configuration_fails_to_compile() {
        let cfg = jwt_config(
            "      - id: typo\n        action: block\n        expression: 'not \
             is_jwt_valid(\"apii\")'\n",
        );
        let scheme = crate::waf::scheme::build(&cfg.token_ids());
        let err = match compile_all(&cfg, &scheme) {
            Ok(_) => panic!("expected parse error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("Failed to parse rule 'typo'"), "{err}");
        assert!(err.contains("unknown token configuration 'apii'"), "{err}");
    }

    #[test]
    fn execute_guard_parse_error_names_the_rule() {
        let err = match load(&format!(
            r#"{BASE}
  - name: main
    kind: root
    rules:
      - id: run
        action: execute
        expression: 'http.nope == "x"'
        action_parameters:
          id: crs
"#
        )) {
            Ok(_) => panic!("expected parse error"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("Failed to parse rule 'run'"),
            "{err}"
        );
    }
}
