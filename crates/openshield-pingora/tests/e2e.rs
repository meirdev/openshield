//! Runs the built proxy with `examples/config.yaml` in front of an echo
//! upstream and sends the requests the example README describes.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, get_current_timestamp};
use reqwest::StatusCode;

const JWT_SECRET: &[u8] = b"openshield-demo-secret-change-me!";

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

/// A listener on a port no other listener in this test process was given.
///
/// [`free_port`] drops its probe before the proxy binds, so the kernel may
/// hand that port to a parallel test's proxy or upstream; the proxy then
/// fails to bind, and its test talks to whatever got the port. Every port
/// goes through here, so none is handed out twice.
fn listen_unique() -> TcpListener {
    static TAKEN: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        if TAKEN.lock().unwrap().insert(port) {
            return listener;
        }
    }
}

/// A port for the proxy to listen on.
fn free_port() -> u16 {
    listen_unique().local_addr().unwrap().port()
}

/// A minimal HTTP/1.1 server answering every request with `200` and a JSON
/// echo, closing the connection after each response.
fn spawn_upstream() -> u16 {
    let listener = listen_unique();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || echo(stream));
        }
    });
    port
}

fn echo(mut stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut content_length = 0;
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line);
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body).unwrap();

    let mut parts = request_line.split_whitespace();
    let payload = serde_json::json!({
        "method": parts.next().unwrap_or(""),
        "path": parts.next().unwrap_or(""),
        "head": head.to_ascii_lowercase(),
        "body": String::from_utf8_lossy(&body),
    })
    .to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
}

/// The proxy process; killed when dropped, so a failing assertion does not
/// leave it running.
struct Proxy {
    child: Child,
    url: String,
    log_dir: PathBuf,
}

/// The openshield binary for the configuration at `config`.
fn openshield(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_openshield"));
    command.arg("-c").arg(config);
    command
}

/// A new directory for one test's files.
fn test_dir(port: u16) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("openshield-e2e-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

impl Proxy {
    /// The proxy with the example configuration.
    fn example(upstream_port: u16) -> Self {
        let config = std::fs::read_to_string(examples_dir().join("config.yaml"))
            .unwrap()
            .replace("127.0.0.1:3000", &format!("127.0.0.1:{upstream_port}"));
        Self::start(&config)
    }

    /// The proxy with one root ruleset holding `rules`, a YAML list indented
    /// by six spaces, and other top-level `settings`.
    fn with_rules(settings: &str, rules: &str) -> Self {
        let rules = if rules.is_empty() { "[]" } else { rules };
        Self::start(&format!(
            "listen: 127.0.0.1:8080\n{settings}\nrulesets:\n  - name: main\n    kind: root\n    \
             rules:\n      {rules}\n"
        ))
    }

    /// The proxy with `config`, where port 8080 stands for its own.
    fn start(config: &str) -> Self {
        let port = free_port();
        let dir = test_dir(port);
        let config = config.replace("127.0.0.1:8080", &format!("127.0.0.1:{port}"));
        let config = format!(
            "{config}\npid_file: {dir}/openshield.pid\nupgrade_sock: {dir}/upgrade.sock\n",
            dir = dir.display()
        );
        let config_path = dir.join("config.yaml");
        std::fs::write(&config_path, config).unwrap();

        let child = openshield(&config_path)
            .stdout(std::fs::File::create(dir.join("stdout.log")).unwrap())
            .stderr(std::fs::File::create(dir.join("stderr.log")).unwrap())
            .spawn()
            .expect("proxy binary should start");
        let mut proxy = Self {
            child,
            url: format!("http://127.0.0.1:{port}"),
            log_dir: dir,
        };
        proxy.wait_until_listening(port);
        proxy
    }

    fn wait_until_listening(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("proxy exited early with {status}\n{}", self.logs());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("proxy did not start listening\n{}", self.logs());
    }

    fn logs(&self) -> String {
        let read = |name| std::fs::read_to_string(self.log_dir.join(name)).unwrap_or_default();
        format!(
            "--- stdout ---\n{}--- stderr ---\n{}",
            read("stdout.log"),
            read("stderr.log")
        )
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.log_dir);
    }
}

fn token() -> String {
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("demo".into());
    let claims = serde_json::json!({"sub": "alice", "exp": get_current_timestamp() + 300});
    encode(&header, &claims, &EncodingKey::from_secret(JWT_SECRET)).unwrap()
}

/// Reads one response (status line, headers, `Content-Length` body) and
/// returns the status line and the `Connection` header, lowercased. `None`
/// when the server closed the connection instead of answering.
fn read_response(reader: &mut BufReader<TcpStream>) -> Option<(String, String)> {
    let mut status = String::new();
    if reader.read_line(&mut status).ok()? == 0 {
        return None;
    }
    let (mut connection, mut length) = (String::new(), 0);
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        match name.trim().to_ascii_lowercase().as_str() {
            "connection" => connection = value.trim().to_ascii_lowercase(),
            "content-length" => length = value.trim().parse().ok()?,
            _ => {}
        }
    }
    reader.read_exact(&mut vec![0; length]).ok()?;
    Some((status.trim_end().to_string(), connection))
}

/// Sends `path` on a raw connection. If the response advertises keep-alive,
/// the connection must really stay usable: a client that pools it would
/// otherwise send its next request into a closed socket.
fn assert_keepalive_honest(proxy: &Proxy, what: &str, request: &str) {
    let addr = proxy.url.trim_start_matches("http://");
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);

    writer.write_all(request.as_bytes()).unwrap();
    let (status, connection) =
        read_response(&mut reader).unwrap_or_else(|| panic!("{what}: no response"));
    if connection == "close" {
        return;
    }
    // A write may still land in the kernel buffer of a closing socket; the
    // missing response is what shows the connection was not kept alive.
    let _ = writer.write_all(raw_get("/").as_bytes());
    assert!(
        read_response(&mut reader).is_some(),
        "{what}: {status} said `Connection: {connection}` but the proxy closed the connection"
    );
}

fn raw_get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n")
}

/// Sends `request` and checks the status and that the body contains
/// `body_contains`: the configured message for blocked requests, part of
/// the upstream's echo for forwarded ones.
async fn expect(
    what: &str,
    request: reqwest::RequestBuilder,
    status: StatusCode,
    body_contains: &str,
) {
    let response = request
        .send()
        .await
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    let got = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(got, status, "{what}: unexpected status; body: {body}");
    assert!(
        body.contains(body_contains),
        "{what}: body {body:?} lacks {body_contains:?}"
    );
}

#[tokio::test]
async fn example_configuration_end_to_end() {
    let upstream = spawn_upstream();
    let proxy = Proxy::example(upstream);
    let client = reqwest::Client::new();
    let url = |path: &str| format!("{}{path}", proxy.url);
    let forwarded = StatusCode::OK;

    expect(
        "plain request",
        client.get(url("/")),
        forwarded,
        r#""path":"/""#,
    )
    .await;

    // Blocked in the request_body phase, where pingora drops the connection
    // afterwards.
    let body = r#"{"name":"rex","role":"admin"}"#;
    assert_keepalive_honest(
        &proxy,
        "admin signup",
        &format!(
            "POST /signup HTTP/1.1\r\nHost: example.com\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    // Blocked in the request_headers phase, where the connection is kept
    // alive, and forwarded.
    assert_keepalive_honest(
        &proxy,
        "private api without token",
        &raw_get("/api/private/profile"),
    );
    assert_keepalive_honest(&proxy, "plain request", &raw_get("/"));

    expect(
        "benign query",
        client.get(url("/search?q=cats")),
        forwarded,
        r#""path":"/search?q=cats""#,
    )
    .await;

    expect(
        "scanner user agent",
        client
            .get(url("/"))
            .header("user-agent", "Mozilla sqlmap/1.7"),
        StatusCode::FORBIDDEN,
        "scanner blocked",
    )
    .await;

    for attempt in 1..=5 {
        expect(
            &format!("login attempt {attempt}"),
            client.post(url("/login")),
            forwarded,
            r#""method":"POST""#,
        )
        .await;
    }
    expect(
        "sixth login attempt",
        client.post(url("/login")),
        StatusCode::TOO_MANY_REQUESTS,
        "too many login attempts",
    )
    .await;
    expect(
        "other paths are not rate limited",
        client.post(url("/logout")),
        forwarded,
        "",
    )
    .await;

    expect(
        "private api without token",
        client.get(url("/api/private/profile")),
        StatusCode::UNAUTHORIZED,
        "valid token required",
    )
    .await;
    expect(
        "private api with garbage token",
        client
            .get(url("/api/private/profile"))
            .bearer_auth("not.a.jwt"),
        StatusCode::UNAUTHORIZED,
        "valid token required",
    )
    .await;
    expect(
        "private api with token",
        client.get(url("/api/private/profile")).bearer_auth(token()),
        forwarded,
        r#""path":"/api/private/profile""#,
    )
    .await;

    expect(
        "user signup",
        client
            .post(url("/signup"))
            .header("content-type", "application/json")
            .body(r#"{"name":"rex","role":"user"}"#),
        forwarded,
        r#"\"role\":\"user\""#,
    )
    .await;
    expect(
        "admin signup",
        client
            .post(url("/signup"))
            .header("content-type", "application/json")
            .body(r#"{"name":"rex","role":"admin"}"#),
        StatusCode::FORBIDDEN,
        "role not allowed",
    )
    .await;

    // The blocks above should have produced audit records.
    let logs = proxy.logs();
    assert!(logs.contains("  rules:\n    scanners block\n"), "{logs}");
    assert!(
        logs.contains("  rules:\n    no-admin-signup block\n"),
        "{logs}"
    );
}

/// Sends raw bytes on a new connection and returns the whole response.
fn send_raw(proxy: &Proxy, headers: &[u8]) -> String {
    let mut stream = TcpStream::connect(proxy.url.trim_start_matches("http://")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = [
        b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n",
        headers,
        b"\r\n",
    ]
    .concat();
    stream.write_all(&request).unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    String::from_utf8_lossy(&response).into_owned()
}

fn assert_status(response: &str, status: u16, what: &str) {
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status} ")),
        "{what}: {response}"
    );
}

#[test]
fn headers_cannot_be_hidden_from_rules() {
    let upstream = spawn_upstream();
    let proxy = Proxy::with_rules(
        &format!("upstream: 127.0.0.1:{upstream}"),
        r#"
      - {id: ua, action: block, expression: 'http.user_agent contains "sqlmap"'}
      - {id: cookie, action: block, expression: 'any(http.request.cookies.values[*] contains "evil")'}"#,
    );
    assert_status(&send_raw(&proxy, b"User-Agent: curl\r\n"), 200, "benign");
    for (headers, what) in [
        (&b"User-Agent: sqlmap\r\n"[..], "plain"),
        (b"User-Agent: sqlmap\xff\r\n", "not UTF-8"),
        (
            b"User-Agent: curl\r\nUser-Agent: sqlmap\r\n",
            "second user agent",
        ),
        (b"Cookie: a=evil\r\n", "cookie"),
        (b"Cookie: a=evil\xff\r\n", "cookie, not UTF-8"),
        (b"Cookie: a=1\r\nCookie: b=evil\r\n", "second cookie header"),
    ] {
        assert_status(&send_raw(&proxy, headers), 403, what);
    }
}

#[test]
fn rate_limits_can_count_by_header() {
    let upstream = spawn_upstream();
    let proxy = Proxy::with_rules(
        &format!("upstream: 127.0.0.1:{upstream}"),
        r#"
      - id: per-key
        action: block
        expression: "true"
        ratelimit:
          characteristics: ['http.request.headers["x-api-key"]']
          period: 60
          requests_per_period: 1"#,
    );
    for (key, status) in [("a", 200), ("b", 200), ("c", 200), ("a", 403), ("d", 200)] {
        let header = format!("X-Api-Key: {key}\r\n");
        assert_status(&send_raw(&proxy, header.as_bytes()), status, key);
    }
}

#[test]
fn trusted_proxies_name_the_client() {
    let upstream = spawn_upstream();
    let rules = r#"
      - {id: banned, action: block, expression: "ip.src == 192.0.2.1"}"#;
    let forwarded = b"X-Forwarded-For: 192.0.2.1\r\nX-Forwarded-Proto: https\r\n";

    let settings = format!("upstream: 127.0.0.1:{upstream}");
    let proxy = Proxy::with_rules(&settings, rules);
    let response = send_raw(&proxy, forwarded);
    assert_status(&response, 200, "the header proves nothing");
    assert!(response.contains("x-real-ip: 127.0.0.1"), "{response}");
    assert!(
        response.contains("x-forwarded-proto: http\\r"),
        "{response}"
    );

    let proxy = Proxy::with_rules(
        &format!("{settings}\ntrusted_proxies: [127.0.0.0/8]"),
        rules,
    );
    assert_status(&send_raw(&proxy, forwarded), 403, "trusted");
    let response = send_raw(
        &proxy,
        b"X-Forwarded-For: 192.0.2.1, 192.0.2.2\r\nX-Forwarded-Proto: https\r\n",
    );
    assert_status(&response, 200, "192.0.2.1 was only claimed");
    for sent in [
        "x-real-ip: 192.0.2.2",
        "x-forwarded-for: 192.0.2.1, 192.0.2.2, 127.0.0.1",
        "x-forwarded-proto: https\\r",
    ] {
        assert!(response.contains(sent), "{sent}: {response}");
    }
}

#[test]
fn response_header_rules_can_block() {
    let upstream = spawn_upstream();
    let proxy = Proxy::with_rules(
        &format!("upstream: 127.0.0.1:{upstream}"),
        r#"
      - id: no-json
        phase: response_headers
        action: block
        expression: 'http.response.content_type.media_type == "application/json"'
        action_parameters: {response: {status_code: 502, content: "withheld"}}"#,
    );
    let response = send_raw(&proxy, b"");
    assert_status(&response, 502, "blocked");
    assert!(response.ends_with("\r\n\r\nwithheld"), "{response}");
}

#[test]
fn requests_avoid_dead_upstreams() {
    let (dead, alive) = (free_port(), spawn_upstream());
    let proxy = Proxy::with_rules(
        &format!("upstream: ['http://127.0.0.1:{dead}', 'http://127.0.0.1:{alive}']"),
        "",
    );
    for _ in 0..6 {
        let response = send_raw(&proxy, b"");
        assert_status(&response, 200, "the other upstream answers");
        assert!(
            response.contains(&format!("host: 127.0.0.1:{alive}")),
            "{response}"
        );
    }

    let proxy = Proxy::with_rules(&format!("upstream: 127.0.0.1:{dead}"), "");
    assert_status(&send_raw(&proxy, b""), 502, "nobody answers");
}

#[test]
fn slow_upstreams_time_out() {
    // Accepts connections, through the backlog, and never answers.
    let silent = listen_unique();
    let port = silent.local_addr().unwrap().port();
    let proxy = Proxy::with_rules(
        &format!("upstream: 127.0.0.1:{port}\nupstream_timeouts: {{read: 1}}"),
        "",
    );
    assert_status(&send_raw(&proxy, b""), 504, "read timeout");
}

#[test]
fn metrics_count_actions_and_rules() {
    let (upstream, metrics) = (spawn_upstream(), free_port());
    let proxy = Proxy::with_rules(
        &format!("upstream: 127.0.0.1:{upstream}\nmetrics: {{listen: '127.0.0.1:{metrics}'}}"),
        r#"
      - {id: ua, action: block, expression: 'http.user_agent == "bad"'}"#,
    );
    send_raw(&proxy, b"");
    send_raw(&proxy, b"User-Agent: bad\r\n");

    let mut stream = TcpStream::connect(("127.0.0.1", metrics)).unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).unwrap();
    for line in [
        r#"openshield_waf_actions_total{action="block"} 1"#,
        r#"openshield_waf_actions_total{action="pass"} 1"#,
        r#"openshield_waf_rule_matches_total{rule="ua"} 1"#,
        "openshield_request_duration_seconds_count 2",
    ] {
        assert!(body.contains(line), "{line}: {body}");
    }
}

/// Runs the binary on `config` until it exits by itself, and returns whether
/// it succeeded and what it printed.
fn run_to_exit(config: &str, test: bool) -> (bool, String) {
    let dir = test_dir(free_port());
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        format!(
            "{config}\npid_file: {dir}/pid\nupgrade_sock: {dir}/sock\n",
            dir = dir.display()
        ),
    )
    .unwrap();
    let mut command = openshield(&path);
    if test {
        command.arg("--test");
    }
    let output = dir.join("output.log");
    let mut child = command
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&output).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = std::fs::read_to_string(&output).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let status = status.unwrap_or_else(|| panic!("still running\n{output}"));
    (status.success(), output)
}

#[test]
fn bad_configurations_are_refused() {
    let base = "listen: 127.0.0.1:0\nupstream: 127.0.0.1:1";
    let (ok, output) = run_to_exit(base, true);
    assert!(ok, "{output}");

    let tls = "tls: {cert: /nonexistent.pem, key: /nonexistent.key}";
    let ratelimit = r#"rulesets:
  - name: main
    kind: root
    rules:
      - {id: rl, action: block, expression: "true", ratelimit: {characteristics: [ip.source]}}"#;
    for (extra, expected) in [
        ("detecion_only: true", "detecion_only"),
        (tls, "/nonexistent.pem"),
        (ratelimit, "ip.source"),
    ] {
        for test in [true, false] {
            let (ok, output) = run_to_exit(&format!("{base}\n{extra}"), test);
            assert!(!ok && output.contains(expected), "{expected}: {output}");
        }
    }

    // A port that is taken only matters when actually starting.
    let taken = listen_unique();
    let config = format!("listen: {}\nupstream: b", taken.local_addr().unwrap());
    let (ok, output) = run_to_exit(&config, false);
    assert!(!ok && output.contains("Failed to listen"), "{output}");
    let (ok, output) = run_to_exit(&config, true);
    assert!(ok, "{output}");
}

#[test]
fn a_bad_configuration_does_not_stop_a_running_proxy() {
    let upstream = spawn_upstream();
    let mut proxy = Proxy::with_rules(&format!("upstream: 127.0.0.1:{upstream}"), "");
    std::fs::write(proxy.log_dir.join("config.yaml"), "listen: [").unwrap();
    let hup = Command::new("kill")
        .args(["-HUP", &proxy.child.id().to_string()])
        .status()
        .unwrap();
    assert!(hup.success());

    let deadline = Instant::now() + Duration::from_secs(20);
    while !proxy.logs().contains("Not reloading") {
        assert!(Instant::now() < deadline, "{}", proxy.logs());
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(proxy.child.try_wait().unwrap().is_none(), "still running");
    assert_status(&send_raw(&proxy, b""), 200, "still serving");
}
