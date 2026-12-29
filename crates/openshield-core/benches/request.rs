//! Per-request cost of the WAF core and its hot spots. Run with
//! `cargo bench -p openshield-core --bench request`.

use std::hint::black_box;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use openshield_core::config::WafConfig;
use openshield_core::logging::{FileSink, LogFormat};
use openshield_core::waf::fields::{FieldWriter, UsedFields};
use openshield_core::waf::functions::JsonCache;
use openshield_core::waf::jwt::JwtValidator;
use openshield_core::waf::lists::Lists;
use openshield_core::waf::{populate, scheme};
use openshield_core::{
    BodySettings, Bytes, Connection, Limits, MemoryStore, RateLimitKey, RateLimitStore,
    Transaction, Waf, http,
};
use wirefilter_engine::{ExecutionContext, Scheme};

const JWT_SECRET: &[u8] = b"openshield-demo-secret-change-me!";
const JWT_SECRET_B64: &str = "b3BlbnNoaWVsZC1kZW1vLXNlY3JldC1jaGFuZ2UtbWUh";

/// A ruleset of the shape a real deployment has: lists, scored detections,
/// a few path rules, a rate limit. Ends inside the root ruleset's rule list
/// so callers can append rules.
const RULES: &str = r#"
rulesets:
  - name: detections
    rules:
      - id: sqli-args
        action: score
        expression: 'any(url_decode(http.request.uri.args.values[*])[*] matches r"(?i)\x27\s*or\s*\x27|union\s+select")'
        action_parameters: {increment: 10}
      - id: xss-args
        action: score
        expression: 'any(url_decode(http.request.uri.args.values[*])[*] matches r"(?i)<script|javascript:|\bon\w+\s*=")'
        action_parameters: {increment: 10}
      - id: sqli-cookies
        action: score
        expression: 'any(url_decode(http.request.cookies.values[*])[*] matches r"(?i)\x27\s*or\s*\x27|union\s+select")'
        action_parameters: {increment: 5}
      - id: sqli-ua
        action: score
        expression: 'http.user_agent matches r"(?i)union\s+select"'
        action_parameters: {increment: 3}
  - name: main
    kind: root
    rules:
      - id: blocked-ips
        action: block
        expression: "ip.src in $blocked_ips"
      - id: hosting-asns
        action: block
        expression: "ip.src.asnum in $hosting"
      - id: admin-office-only
        action: block
        expression: 'starts_with(http.request.uri.path, "/admin/") and not ip.src in $office'
      - id: no-php
        action: block
        expression: 'lower(http.request.uri.path) matches "\\.(php|asp|jsp)$"'
      - id: login-rate-limit
        action: block
        expression: 'http.request.method == "POST" and http.request.uri.path == "/login"'
        ratelimit: {characteristics: [ip.src], period: 60, requests_per_period: 100}
      - id: run-detections
        action: execute
        expression: "true"
        action_parameters: {id: detections}
      - id: log-5xx
        phase: response_headers
        action: log
        expression: "http.response.code >= 500"
"#;

const BODY_RULE: &str = r#"
      - id: block-injection
        phase: request_body
        action: block
        expression: "waf.score >= 10"
"#;

const LOG_EVERY_REQUEST: &str = r#"
      - id: log-all
        action: log
        expression: "true"
"#;

#[derive(Default)]
struct Opts {
    blocked_ips: Option<Vec<String>>,
    body_rule: bool,
    log_every_request: bool,
    inspect_response_body: bool,
    jwt_tokens: bool,
    text_audit: bool,
}

fn config(opts: &Opts) -> String {
    let default_blocked = ["203.0.113.0/24".to_string(), "198.51.100.0/24".to_string()];
    let blocked = opts.blocked_ips.as_deref().unwrap_or(&default_blocked);
    let mut yaml = format!(
        r#"
lists:
  - name: blocked_ips
    kind: ip
    items: [{}]
  - name: office
    kind: ip
    items: [{{ip: 10.0.0.0/8}}]
  - name: hosting
    kind: asn
    items: [{{asn: 16509}}, {{asn: 14061}}, {{asn: 24940}}, {{asn: 16276}}, {{asn: 63949}}]
"#,
        blocked
            .iter()
            .map(|ip| format!("{{ip: \"{ip}\"}}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if opts.jwt_tokens {
        yaml.push_str(&JWT_TOKENS.replace("{JWT_SECRET_B64}", JWT_SECRET_B64));
    }
    yaml.push_str(RULES);
    if opts.body_rule {
        yaml.push_str(BODY_RULE);
    }
    if opts.log_every_request {
        yaml.push_str(LOG_EVERY_REQUEST);
    }
    yaml
}

const JWT_TOKENS: &str = r#"
token_configurations:
  - id: api
    token_sources: ['http.request.headers["authorization"][0]']
    credentials:
      keys:
        - {kty: oct, kid: k1, alg: HS256, k: {JWT_SECRET_B64}}
"#;

fn waf(opts: &Opts) -> Arc<Waf> {
    let config = WafConfig::from_yaml(&config(opts)).expect("config");
    let format = if opts.text_audit {
        LogFormat::Text
    } else {
        LogFormat::Json
    };
    let audit = FileSink::open(Path::new("/dev/null"), format.formatter()).expect("audit log");
    Waf::builder(&config)
        .body_settings(BodySettings {
            inspect_response_body: opts.inspect_response_body,
            ..BodySettings::default()
        })
        .audit_sink(audit)
        .build()
        .expect("waf")
}

/// What a host has at hand when a request arrives.
struct Incoming {
    ip: IpAddr,
    parts: http::request::Parts,
}

impl Incoming {
    fn connection(&self) -> Connection {
        Connection {
            client_ip: Some(self.ip),
            tls: true,
            geo: None,
        }
    }

    /// A transaction past its headers phase.
    fn start(&self, waf: &Arc<Waf>) -> Transaction {
        let mut tx = waf.transaction();
        let _ = black_box(tx.request_headers(&self.parts, self.connection()));
        tx
    }

    /// Fill all fields of `ctx`.
    fn populate(&self, ctx: &mut ExecutionContext<'static>, scheme: &Scheme) {
        let request = openshield_core::waf::Request::new(&self.parts, self.connection());
        populate::request_fields(&mut writer(ctx, scheme, &UsedFields::all()), &request);
    }
}

fn writer<'a>(
    ctx: &'a mut ExecutionContext<'static>,
    scheme: &'a Scheme,
    used: &'a UsedFields,
) -> FieldWriter<'a> {
    FieldWriter { ctx, scheme, used }
}

/// A browser-like request with the headers, cookies and arguments a typical
/// API call carries.
fn request(ip: &str, method: &str, path: &str, query: &str) -> Incoming {
    let headers = [
        ("host", "api.example.com"),
        (
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0 Safari/537.36",
        ),
        ("accept", "application/json, text/plain, */*"),
        ("accept-language", "en-US,en;q=0.9,de;q=0.8"),
        ("accept-encoding", "gzip, deflate, br"),
        (
            "authorization",
            "Bearer eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIn0.e30.x",
        ),
        (
            "cookie",
            "session=4f9c2b7e1a; theme=dark; lang=en; consent=1; ab=variant-b",
        ),
        ("content-type", "application/json"),
        ("x-request-id", "4d1b7c0e-5a2f-4b3c-9d8e-1f2a3b4c5d6e"),
        ("x-forwarded-for", "203.0.113.9, 10.0.0.2"),
        ("referer", "https://app.example.com/dashboard"),
        ("sec-fetch-mode", "cors"),
    ];
    let uri = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = http::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    Incoming {
        ip: ip.parse().unwrap(),
        parts: builder.body(()).unwrap().into_parts().0,
    }
}

fn with_header(mut req: Incoming, name: &'static str, value: Option<&str>) -> Incoming {
    req.parts.headers.remove(name);
    if let Some(value) = value {
        req.parts.headers.insert(name, value.parse().unwrap());
    }
    req
}

fn benign() -> Incoming {
    request(
        "192.0.2.10",
        "GET",
        "/api/v1/pets/42",
        "limit=10&sort=name&page=2&fields=name,age&include=owner",
    )
}

fn attack() -> Incoming {
    request("192.0.2.10", "GET", "/search", "q=1'%20OR%20'1'='1&page=2")
}

fn blocked_ip() -> Incoming {
    request("203.0.113.5", "GET", "/", "")
}

fn post_json() -> Incoming {
    request("192.0.2.10", "POST", "/api/v1/pets", "")
}

fn response() -> http::response::Parts {
    http::Response::builder()
        .header("content-type", "application/json")
        .header("content-length", "128")
        .header("cache-control", "no-store")
        .header("x-request-id", "4d1b7c0e-5a2f-4b3c-9d8e-1f2a3b4c5d6e")
        .body(())
        .unwrap()
        .into_parts()
        .0
}

fn json_body(size: usize) -> Vec<u8> {
    let prefix = br#"{"name":"rex","age":3,"notes":""#;
    let suffix = br#""}"#;
    let mut body = prefix.to_vec();
    body.resize(size.saturating_sub(suffix.len()), b'a');
    body.extend_from_slice(suffix);
    body
}

fn multipart_body(parts: usize, part_size: usize) -> (String, Vec<u8>) {
    let boundary = "----openshield-bench";
    let mut body = Vec::new();
    for i in 0..parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"field{i}\"\r\n\r\n").as_bytes(),
        );
        body.resize(body.len() + part_size, b'a');
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

fn valid_token() -> String {
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let claims = serde_json::json!({
        "sub": "user-42", "iss": "openshield", "aud": "api", "exp": exp,
        "scope": "pets:read pets:write",
    });
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("k1".into());
    encode(&header, &claims, &EncodingKey::from_secret(JWT_SECRET)).unwrap()
}

/// Formats every record like a real logger would, then discards it.
struct SinkLogger;

impl log::Log for SinkLogger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        let _ = writeln!(
            std::io::sink(),
            "[{} {}] {}",
            record.level(),
            record.target(),
            record.args()
        );
    }

    fn flush(&self) {}
}

static LOGGER: SinkLogger = SinkLogger;

fn transaction(c: &mut Criterion) {
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(log::LevelFilter::Off);

    let base = waf(&Opts {
        body_rule: true,
        ..Opts::default()
    });
    let full = waf(&Opts {
        body_rule: true,
        jwt_tokens: true,
        ..Opts::default()
    });

    let mut group = c.benchmark_group("transaction");
    group.throughput(Throughput::Elements(1));
    for (name, waf) in [("base", &base), ("jwt", &full)] {
        for (kind, req) in [("benign", benign()), ("attack", attack())] {
            group.bench_with_input(
                BenchmarkId::new(format!("request_headers/{kind}"), name),
                waf,
                |b, waf| b.iter(|| req.start(waf)),
            );
        }
        let (req, resp) = (benign(), response());
        group.bench_with_input(
            BenchmarkId::new("full_cycle/benign", name),
            waf,
            |b, waf| {
                b.iter(|| {
                    let mut tx = req.start(waf);
                    let _ = black_box(tx.request_body(Bytes::new(), true));
                    let _ = black_box(tx.response_headers(&resp));
                    let _ = black_box(tx.response_body(Bytes::from_static(b"{\"ok\":true}"), true));
                    tx.finish(Some(&resp), None)
                })
            },
        );
    }

    // A blocked request logs at info level; the default `logging.level`.
    for (name, level) in [
        ("log_off", log::LevelFilter::Off),
        ("log_info", log::LevelFilter::Info),
    ] {
        group.bench_function(BenchmarkId::new("request_headers/blocked", name), |b| {
            log::set_max_level(level);
            let req = blocked_ip();
            b.iter(|| req.start(&base));
            log::set_max_level(log::LevelFilter::Off);
        });
    }
    group.finish();
}

/// Every transaction gets the list matchers; their size must not matter.
fn new_transaction(c: &mut Criterion) {
    let mut group = c.benchmark_group("transaction/new");
    for entries in [2usize, 1_000, 10_000] {
        let blocked = (0..entries)
            .map(|i| format!("10.{}.{}.0/24", i / 250, i % 250))
            .collect();
        let waf = waf(&Opts {
            blocked_ips: Some(blocked),
            ..Opts::default()
        });
        group.bench_with_input(
            BenchmarkId::new("ip_list_entries", entries),
            &waf,
            |b, waf| b.iter(|| black_box(waf.transaction())),
        );
    }
    group.finish();
}

/// `finish` runs on every request; only matched ones write an audit entry.
fn finish(c: &mut Criterion) {
    let (req, resp) = (benign(), response());
    let mut group = c.benchmark_group("finish");
    for (name, log_every_request, text_audit) in [
        ("unmatched", false, false),
        ("audit_json", true, false),
        ("audit_text", true, true),
    ] {
        let waf = waf(&Opts {
            log_every_request,
            text_audit,
            ..Opts::default()
        });
        group.bench_function(name, |b| {
            b.iter_batched(
                || req.start(&waf),
                |mut tx| black_box(tx.finish(Some(&resp), None)),
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

/// Held bodies are collected in one buffer; `http.request.body.raw` and the
/// parsed fields are copies, made only when a rule reads them.
fn body(c: &mut Criterion) {
    const SIZE: usize = 256 * 1024;
    let chunks = |body: Vec<u8>| -> Vec<Bytes> {
        body.chunks(16 * 1024).map(Bytes::copy_from_slice).collect()
    };
    let json = chunks(json_body(SIZE));
    let (multipart_ct, multipart) = multipart_body(4, SIZE / 4);
    let multipart = chunks(multipart);

    let with_rules = waf(&Opts {
        body_rule: true,
        ..Opts::default()
    });
    let without_rules = waf(&Opts::default());
    let inspecting = waf(&Opts {
        inspect_response_body: true,
        ..Opts::default()
    });
    let post = post_json();
    let upload = with_header(post_json(), "content-type", Some(&multipart_ct));

    let mut group = c.benchmark_group("body");
    group.throughput(Throughput::Bytes(SIZE as u64));
    for (name, waf, req, chunks) in [
        ("json_256k/body_rules", &with_rules, &post, &json),
        ("json_256k/no_body_rules", &without_rules, &post, &json),
        (
            "multipart_256k/body_rules",
            &with_rules,
            &upload,
            &multipart,
        ),
    ] {
        group.bench_function(BenchmarkId::new("request", name), |b| {
            b.iter_batched(
                || req.start(waf),
                |mut tx| {
                    for chunk in chunks {
                        let _ = black_box(tx.request_body(chunk.clone(), false));
                    }
                    black_box(tx.request_body(Bytes::new(), true))
                },
                BatchSize::SmallInput,
            )
        });
    }
    group.bench_function("response/json_256k/inspect_no_rules", |b| {
        let resp = response();
        b.iter_batched(
            || {
                let mut tx = benign().start(&inspecting);
                let _ = black_box(tx.response_headers(&resp));
                tx
            },
            |mut tx| {
                for chunk in &json {
                    let _ = black_box(tx.response_body(chunk.clone(), false));
                }
                black_box(tx.response_body(Bytes::new(), true))
            },
            BatchSize::SmallInput,
        )
    });
    group.finish();
}

fn populate_fields(c: &mut Criterion) {
    let sch = scheme::build(&[]);
    let lists = Lists::default();
    let req = benign();
    let new_context = || {
        let mut ctx = scheme::new_context(&sch);
        lists.install(&mut ctx, &sch);
        ctx
    };

    let mut group = c.benchmark_group("populate");
    group.bench_function("all_request_fields", |b| {
        b.iter(|| {
            let mut ctx = new_context();
            req.populate(&mut ctx, &sch);
            ctx
        })
    });
    group.bench_function("new_context+lists", |b| b.iter(new_context));
    group.finish();
}

/// Individual expressions on a populated context: the cost of a rule.
fn expressions(c: &mut Criterion) {
    let config = WafConfig::from_yaml(&config(&Opts::default())).unwrap();
    let sch = scheme::build(&[]);
    let lists = Lists::from_config(&config.lists).unwrap();
    let mut ctx = scheme::new_context(&sch);
    lists.install(&mut ctx, &sch);
    benign().populate(&mut ctx, &sch);
    let json: String = (0..2000)
        .map(|i| format!("\"k{i}\":\"value-{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    let json = format!("{{{json}}}");
    populate::body_fields(
        &mut writer(&mut ctx, &sch, &UsedFields::all()),
        &post_json().parts.headers,
        json.as_bytes(),
        json.len() as u64,
        false,
    );

    let cases = [
        ("path_eq", r#"http.request.uri.path == "/admin""#),
        ("ip_list", "ip.src in $blocked_ips"),
        ("asn_list", "ip.src.asnum in $hosting"),
        (
            "lower_matches",
            r#"lower(http.request.uri.path) matches "\.(php|asp|jsp)$""#,
        ),
        (
            "regex_args",
            r#"any(url_decode(http.request.uri.args.values[*])[*] matches r"(?i)\x27\s*or\s*\x27|union\s+select")"#,
        ),
        (
            "regex_cookies",
            r#"any(url_decode(http.request.cookies.values[*])[*] matches r"(?i)\x27\s*or\s*\x27|union\s+select")"#,
        ),
        (
            "header_lookup",
            r#"http.request.headers["x-request-id"][0] != """#,
        ),
        (
            "json_lookup",
            r#"lookup_json_string(http.request.uri.query, "a") == "b""#,
        ),
        // Within one evaluation the body is parsed once for all lookups.
        (
            "json_lookup_body_64k/1",
            r#"lookup_json_string(http.request.body.raw, "k1999") == "x""#,
        ),
        (
            "json_lookup_body_64k/5",
            r#"lookup_json_string(http.request.body.raw, "k1") == "x" or lookup_json_string(http.request.body.raw, "k2") == "x" or lookup_json_string(http.request.body.raw, "k3") == "x" or lookup_json_string(http.request.body.raw, "k4") == "x" or lookup_json_string(http.request.body.raw, "k5") == "x""#,
        ),
        // `except` copies the whole map before the lookup.
        (
            "except_headers",
            r#"has_key(except(http.request.headers, "accept"), "x")"#,
        ),
        // Two owned copies of every value, although neither transform changes them.
        (
            "transform_chain_args",
            r#"any(url_decode(lower(http.request.uri.args.values))[*] == "zzz")"#,
        ),
    ];
    let mut group = c.benchmark_group("expression");
    for (name, expr) in cases {
        let filter = sch.parse(expr).unwrap().compile();
        group.bench_function(name, |b| {
            b.iter(|| {
                let _cache = JsonCache::enable();
                black_box(filter.execute(&ctx).unwrap())
            })
        });
    }
    group.finish();
}

fn jwt(c: &mut Criterion) {
    let config = WafConfig::from_yaml(&config(&Opts {
        jwt_tokens: true,
        ..Opts::default()
    }))
    .unwrap();
    let sch = scheme::build(&["api".into()]);
    let jwt = JwtValidator::new(&config.token_configurations, &sch).unwrap();
    let valid = format!("Bearer {}", valid_token());
    let cases = [
        ("no_token", None),
        ("valid_hs256", Some(valid.as_str())),
        (
            "bad_signature",
            Some("Bearer eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIn0.e30.x"),
        ),
    ];

    let mut group = c.benchmark_group("jwt");
    for (name, authorization) in cases {
        let mut ctx = scheme::new_context(&sch);
        let req = with_header(benign(), "authorization", authorization);
        req.populate(&mut ctx, &sch);
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            b.iter(|| black_box(jwt.evaluate(&ctx)))
        });
        group.bench_function(BenchmarkId::new("evaluate+fields", name), |b| {
            b.iter(|| {
                let outcomes = jwt.evaluate(&ctx);
                populate::jwt_fields(&mut writer(&mut ctx, &sch, &UsedFields::all()), &outcomes);
            })
        });
    }
    group.finish();
}

fn ratelimit(c: &mut Criterion) {
    const THREADS: u64 = 8;
    let store = MemoryStore::new();
    let key = |n: u64| {
        let mut key = RateLimitKey::new();
        key.push(Some(format!("192.0.2.{n}")));
        key
    };

    let mut group = c.benchmark_group("ratelimit");
    for (name, timeout) in [("no_mitigation", 0), ("mitigation_60s", 60)] {
        let limits = Limits {
            period: Duration::from_secs(60),
            requests_per_period: u64::MAX,
            mitigation_timeout: Duration::from_secs(timeout),
        };
        let single = key(1);
        group.bench_function(BenchmarkId::new("single_thread", name), |b| {
            b.iter(|| black_box(store.check_and_incr(name, &single, &limits)))
        });
        // Each thread has its own key; wall time per request shows how the
        // store's locks scale.
        group.bench_function(BenchmarkId::new("8_threads", name), |b| {
            b.iter_custom(|iters| {
                let per_thread = iters.div_ceil(THREADS);
                let start = Instant::now();
                std::thread::scope(|s| {
                    for t in 0..THREADS {
                        let key = key(t);
                        let store = &store;
                        s.spawn(move || {
                            for _ in 0..per_thread {
                                black_box(store.check_and_incr(name, &key, &limits));
                            }
                        });
                    }
                });
                start.elapsed()
            })
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    transaction,
    new_transaction,
    finish,
    body,
    populate_fields,
    expressions,
    jwt,
    ratelimit
);
criterion_main!(benches);
