# Example

A complete configuration that exercises OpenShield's features in front of a small echo application. The same setup is run by the end-to-end test in `crates/openshield-pingora/tests/e2e.rs`.

| File          | Purpose                                                          |
| ------------- | ---------------------------------------------------------------- |
| `config.yaml` | Proxy and WAF configuration: lists, a rate limit, JWT, rules     |
| `upstream.py` | The protected application: echoes each request as JSON           |
| `token.py`    | Mints a JWT the `api` token configuration accepts                |

## Run

Build the proxy, then in this directory start the application and the proxy:

```bash
cargo build --release
cd examples
python3 upstream.py &
../target/release/openshield -c config.yaml
```

The access log goes to stdout and the audit log, one record per request on which rules matched, to stderr.

## Try it

Requests the proxy forwards return the echo application's `200` with a JSON copy of the request. Blocked requests return the status and message configured on the rule.

```bash
# Forwarded
curl -i http://127.0.0.1:8080/

# Scanner user agents: 403
curl -i -A "sqlmap/1.7" http://127.0.0.1:8080/

# More than five login attempts per minute: 429 for the next minute
for i in $(seq 6); do curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:8080/login; done

# A private API needs a valid JWT: 401 without one
curl -i http://127.0.0.1:8080/api/private/profile
curl -i -H "Authorization: Bearer $(python3 token.py)" http://127.0.0.1:8080/api/private/profile

# Request bodies are inspected too: signing up as an admin is refused
curl -i -H 'Content-Type: application/json' -d '{"name":"rex","role":"user"}' http://127.0.0.1:8080/signup    # 200
curl -i -H 'Content-Type: application/json' -d '{"name":"rex","role":"admin"}' http://127.0.0.1:8080/signup   # 403
```

Check a changed configuration without starting the proxy:

```bash
../target/release/openshield --test -c config.yaml
```

## Not included

Turnstile challenges need site and secret keys from Cloudflare; see [Turnstile challenges](https://meirdev.github.io/openshield/protections/turnstile-challenges/) to add a `challenge` block and a rule with `action: challenge`.
