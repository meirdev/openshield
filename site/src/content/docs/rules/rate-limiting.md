---
title: Rate limiting
description: "Count matches per key and act only past a limit."
sidebar:
  order: 7
---

Add `ratelimit` to a rule to count matching requests per key. The rule acts only after the count exceeds `requests_per_period`. Put this fragment under a root ruleset's `rules:`:

```yaml
- id: login-attempts
  action: block
  expression: 'http.request.method == "POST" and http.request.uri.path == "/login"'
  ratelimit:
    characteristics: [ip.src]
    period: 60
    requests_per_period: 5
    mitigation_timeout: 300
  action_parameters:
    response: { status_code: 429, content: "too many attempts" }
```

| Parameter             | Meaning                                                                                         |
| --------------------- | ----------------------------------------------------------------------------------------------- |
| `characteristics`     | Expressions whose values form the key. Empty or omitted means `ip.src`                          |
| `period`              | Counting window in seconds                                                                      |
| `requests_per_period` | Matches allowed per key within the window                                                       |
| `mitigation_timeout`  | Seconds to keep applying the action after the limit is exceeded; `0` re-evaluates every request |

In this example, the sixth matching request in a fresh window returns `429` and starts a 300-second mitigation period. Once that period expires, the next matching request is checked against the current count; expiry does not reset it.

The `characteristics` field selects which requests share a counter. For example, `[ip.src, http.request.uri.path]` counts each client's requests to each path separately, while `['http.request.headers["x-api-key"]']` gives each API key its own counter. An entry can be a field, an element of one, or a function call such as `lower(http.host)`; one that does not parse is refused at startup.

Requests that lack a value share a counter with each other, separate from every request that has one. A token-based rule should therefore require a valid token and subject.

Only requests that reach the rule and match its expression count toward the limit. The counter also includes the rule ID, so give rate-limited rules distinct IDs to keep their counts separate.

## Where counts live

The proxy uses Pingora's count-min-sketch estimator, shared across threads in one process. A [reload](../../operations/running/#reload) starts a new process and resets those counts.

These are estimates for traffic control rather than exact billing counts, and they are not shared across independent instances.
