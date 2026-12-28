---
title: Scores
description: "A per-request counter that lets several weak signals add up to one decision."
sidebar:
  order: 6
---

Each request has one score, the integer field `waf.score`, which starts at zero. A matching `score` rule adds its `increment` and evaluation continues. Any rule that runs later can compare the total with a threshold.

This WAF fragment adds points for path traversal signals in query arguments and cookies, then blocks once the total reaches a threshold:

```yaml
rulesets:
  - name: main
    kind: root
    rules:
      - id: traversal-args
        action: score
        expression: 'any(url_decode(http.request.uri.args.values[*])[*] contains "../")'
        action_parameters:
          increment: 10
      - id: traversal-cookies
        action: score
        expression: 'any(url_decode(http.request.cookies.values[*])[*] contains "../")'
        action_parameters:
          increment: 5

      - id: block-suspicious
        action: block
        expression: "waf.score >= 10"
```

`increment` is required and may be negative, so a rule can also lower the score, for example for a trusted client. In this example, one query-argument match adds enough points to block on its own, so the threshold still needs tuning for false positives.

The new value is visible to the very next rule, in the same phase and in every later one. Order therefore matters: a threshold rule only sees points from rules that ran before it. To combine header and body signals, put the threshold rule in `request_body`, which also runs for requests without a body.

The final score appears in the audit record and is discarded after the request. To count activity across requests, use [Rate limiting](../rate-limiting/).
