---
title: Logs
description: "What the access and audit logs contain, in JSON and in text."
sidebar:
  order: 2
---

The two logs share a `request_id`, so an audit record can be traced to its access line. Settings are under [Logging](../../configuration/logging/).

## Access log

The host writes an access-log entry after each response, recording the request, HTTP outcome, and WAF decision:

```json
{
  "request_id": "1ae4c898-…",
  "timestamp": "2026-10-25T09:44:33.326Z",
  "client_ip": "127.0.0.1",
  "method": "GET",
  "protocol": "HTTP/1.1",
  "host": "127.0.0.1:8080",
  "path": "/download",
  "query": "file=..%2F..%2Fetc%2Fpasswd",
  "status": 403,
  "duration_ms": 0.412,
  "bytes_received": 0,
  "bytes_sent": 18,
  "waf_action": "block",
  "waf_matched_rules": ["traversal-args", "block-suspicious"]
}
```

The `waf_action` field records the most recent terminal decision as `pass`, `allow`, `block`, or `challenge`. It can differ from the HTTP outcome—for example, detection-only mode can record `block` alongside an upstream `200`—so read `status` for the response actually sent. The text format shows the same distinction:

```text
2026-10-25T09:44:33.326Z [1ae4c898-…] 127.0.0.1 GET /download?file=… -> 403 0.412ms waf=block
```

## Audit log

The WAF writes an audit record when at least one logging-enabled rule matches, collecting the request's matches and supporting data into a single entry:

```json
{
  "request_id": "1ae4c898-…",
  "timestamp": "2026-10-25T09:44:33.326Z",
  "waf": {
    "action": "block",
    "score": 10,
    "rules": [
      {
        "id": "traversal-args",
        "action": "score",
        "payloads": { "http.request.uri.args.values": ["../../etc/passwd"] }
      },
      {
        "id": "block-suspicious",
        "action": "block",
        "payloads": { "waf.score": 10 }
      }
    ]
  },
  "request": {
    "client_ip": "127.0.0.1",
    "method": "GET",
    "protocol": "HTTP/1.1",
    "host": "127.0.0.1:8080",
    "path": "/download",
    "query": "file=..%2F..%2Fetc%2Fpasswd",
    "headers": {
      "host": ["127.0.0.1:8080"],
      "user-agent": ["curl/8.18.0"]
    },
    "body_size": 0
  },
  "response": {
    "status": 403,
    "headers": { "content-type": ["text/plain"] },
    "body_size": 18
  }
}
```

`waf.action` is the terminal decision and `waf.score` the final [score](../../rules/scores/), omitted when zero. `waf.rules` lists the logging-enabled matches in evaluation order. With `log_payloads: true`, each match carries `payloads`: the fields its expression references, with the values they had when it matched, so two rules reading `waf.score` at different times each show their own value. Under [detection-only mode](../../configuration/logging/#detection-only-mode), `waf.detection_only` is `true` and the action was not enforced.

`log_payloads` does not control the rest of the record. Headers are an object from lowercase name to the list of values, in order of first appearance, so a repeated header such as `cookie` keeps every value.

Captured bodies contain the retained buffer decoded as text. The proxy can capture request bodies without body rules, while response-body capture requires `inspect_response_body: true`. The `response` object itself appears when the host supplies response headers.

Body-size fields measure data seen by the core, which may be less than the full transfer if inspection ends early. An uninspected response body may therefore report zero; see [Body sizes and truncation](../../configuration/body-inspection/#body-sizes-and-truncation).

The text format puts a summary on one line and details below it: each matched rule with its payloads indented under it, then request lines marked `>` and response lines `<`. Detection-only records add a `detection only: not enforced` line.

```text
2026-10-25T09:44:33.326Z [1ae4c898-…] block 127.0.0.1 127.0.0.1:8080 "GET /download?file=… HTTP/1.1" -> 403
  rules:
    traversal-args score
      http.request.uri.args.values: ["../../etc/passwd"]
    block-suspicious block
      waf.score: 10
  score: 10
  > host: 127.0.0.1:8080
  > user-agent: curl/8.18.0
  < content-type: text/plain
```

Text output limits body excerpts to 500 bytes; JSON includes the captured buffer. File writes use a lock to prevent cooperating OpenShield processes from interleaving records.

## Shipping logs elsewhere

Choose JSON when your collector expects one record per line, or configure multiline collection for text audit records. If you are embedding the core, you can also provide a custom destination through its `AuditSink` trait.
