---
title: Overview
description: "One YAML file configures the proxy and the WAF. Here is how it is organized."
sidebar:
  order: 1
---

OpenShield reads one YAML file, `config.yaml` or the file given with `-c`. Two groups of keys live in it:

- **Server keys** belong to the host: where to listen, where the application is, TLS, which proxies to trust, worker threads, GeoIP databases, how much of each body to hold for inspection, where logs go, and metrics. See [proxy settings](../proxy/).
- **WAF keys** describe what to inspect and how: lists, token configurations and rulesets. They are the same in every host.

```yaml
# Server
listen: "127.0.0.1:8080"
upstream: "http://127.0.0.1:3000"
logging:
  format: json
  access_log: /dev/stdout
audit_log:
  path: /dev/stderr

# WAF
lists:
  - name: office
    kind: ip
    items: [{ ip: 203.0.113.0/24 }]
rulesets:
  - name: main
    kind: root
    rules:
      - id: office-only-admin
        action: block
        expression: '(http.request.uri.path == "/admin" or starts_with(http.request.uri.path, "/admin/")) and not ip.src in $office'
```

This rule protects both `/admin` and paths below `/admin/`, allowing access only from the `office` list. Replace its example addresses with the ones you intend to allow.

## Loading and validation

The proxy needs only `listen` and `upstream` to start forwarding traffic. To enforce a policy, add active rules to a root ruleset and give them distinct IDs. Rate-limit counters use those IDs, so reusing one can unintentionally share counts.

Relative file paths resolve from the process's working directory. For example, when OpenShield starts in `/srv/app`, `city_mmdb: ./GeoLite2-City.mmdb` resolves there even if the configuration is in `/etc/openshield`. Use absolute paths or a fixed working directory to keep this predictable.

Before starting, run `openshield --test -c config.yaml` to validate and initialize the WAF without opening a listener. The check opens log files, so their directories must exist and be writable. Unknown keys are errors wherever they appear, so a misspelled setting is not silently ignored. See [Running](../../operations/running/#validate) for the scope of validation.

## Sections

| Section                                 | Keys                                                                                                     |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| [Proxy](../proxy/)                      | `listen`, `upstream`, `upstream_timeouts`, `upstream_keepalive_pool`, `trusted_proxies`, `tls`, `workers`, `pid_file`, `upgrade_sock`, `metrics` |
| [Body inspection](../body-inspection/)  | `max_request_body_buffer`, `inspect_response_body`, `max_response_body_buffer`                           |
| [Logging](../logging/)                  | `logging`, `audit_log`, `log_payloads`, `detection_only`                                                 |
| [Rules](../../rules/rulesets/)          | `rulesets`, `lists`                                                                                      |
| [Protections](../../protections/geoip/) | `geoip`, `token_configurations`                                                             |
