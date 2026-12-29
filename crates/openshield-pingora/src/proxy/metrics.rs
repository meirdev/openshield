use openshield_core::TransactionSummary;
use prometheus::{
    Histogram, IntCounter, IntCounterVec, IntGauge, register_histogram, register_int_counter,
    register_int_counter_vec, register_int_gauge,
};

lazy_static::lazy_static! {
    pub static ref TOTAL_REQUESTS: IntCounter =
        register_int_counter!("openshield_requests_total", "Total HTTP requests processed").unwrap();
    pub static ref ACTIVE_CONNECTIONS: IntGauge =
        register_int_gauge!("openshield_connections_active", "Currently active connections").unwrap();
    pub static ref BYTES_RECEIVED: IntCounter =
        register_int_counter!("openshield_bytes_received_total", "Total bytes received from clients").unwrap();
    pub static ref BYTES_SENT: IntCounter =
        register_int_counter!("openshield_bytes_sent_total", "Total bytes sent to clients").unwrap();
    static ref REQUEST_DURATION: Histogram = register_histogram!(
        "openshield_request_duration_seconds",
        "Time from receiving a request to finishing its response",
        vec![0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]
    )
    .unwrap();
    static ref WAF_ACTIONS: IntCounterVec = register_int_counter_vec!(
        "openshield_waf_actions_total",
        "Requests by the WAF's terminal action",
        &["action"]
    )
    .unwrap();
    static ref WAF_RULE_MATCHES: IntCounterVec = register_int_counter_vec!(
        "openshield_waf_rule_matches_total",
        "Matches of each rule that has logging enabled",
        &["rule"]
    )
    .unwrap();
}

/// Count a finished request.
pub fn record(summary: &TransactionSummary) {
    REQUEST_DURATION.observe(summary.duration_ms / 1000.0);
    WAF_ACTIONS.with_label_values(&[&summary.waf_action]).inc();
    for rule in &summary.waf_matched_rules {
        WAF_RULE_MATCHES.with_label_values(&[rule]).inc();
    }
}
