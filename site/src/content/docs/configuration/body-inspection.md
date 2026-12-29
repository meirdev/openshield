---
title: Body inspection
description: "Body buffering, partial inspection, and oversized-body handling."
sidebar:
  order: 3
---

When a configuration contains active `request_body` rules, OpenShield holds request data until those rules can evaluate it. Without them, the proxy streams the body while retaining a capped copy for fields and audit logging. To hold and enforce rules on response bodies as well, enable `inspect_response_body` and add `response_body` rules.

These are server keys: they bound the memory each request may use and how long the other side waits for a verdict. Rules never see the limits themselves, only whether a body was cut short. When embedding the [library](../../hosts/library/), pass them with `WafBuilder::body_settings`.

| Setting                    | Default           | Purpose                                     |
| -------------------------- | ----------------- | ------------------------------------------- |
| `max_request_body_buffer`  | `1048576` (1 MiB) | Request bytes retained for inspection       |
| `inspect_response_body`    | `false`           | Enable response-body capture and processing |
| `max_response_body_buffer` | `1048576` (1 MiB) | Response bytes retained for inspection      |

## Over the limit

When a body exceeds its buffer, the body phase evaluates the part that was retained, with `http.request.body.truncated` (or `http.response.body.truncated`) set to `true`. If the rules allow it, OpenShield releases the held data and streams the rest of the body without further inspection.

An oversized body is not blocked on its own. To refuse what the WAF could not fully inspect, block on the truncated field, before other terminal rules in a root ruleset:

```yaml
- id: block-truncated-request
  phase: request_body
  action: block
  expression: "http.request.body.truncated"
  action_parameters:
    response: { status_code: 413, content: "request body too large" }
```

Because this is a rule, an earlier terminal match can skip it, and detection-only mode disables its enforcement. The same rule in `response_body` on `http.response.body.truncated` replaces the rest of an oversized response, since its status and headers have already been sent. For an upload limit that applies independently of WAF rules, enforce it in front of the proxy, for example at the load balancer.

## Body sizes and truncation

The `.raw` fields contain the retained bytes, and `.truncated` indicates whether the buffer omitted any received data.

Bodies are inspected as they were sent. OpenShield does not decompress them, so rules cannot match text inside a body with a `Content-Encoding` such as `gzip`. If your application accepts compressed requests that the rules must see, refuse them:

```yaml
- id: no-compressed-requests
  action: block
  expression: 'has_key(http.request.headers, "content-encoding")'
  action_parameters:
    response: { status_code: 415, content: "compressed requests are not accepted" }
```

`http.request.body.size` is the size the client declared in `Content-Length`, as in Cloudflare, so it is the full size even when the body is truncated. It is set already in `request_headers`, which lets a header rule refuse a large upload before the body is read:

```yaml
- id: upload-too-large
  action: block
  expression: "http.request.body.size > 10485760"
  action_parameters:
    response: { status_code: 413, content: "request body too large" }
```

Without a valid `Content-Length` (for example a chunked upload), the field is absent in `request_headers` and in the body phase holds the bytes received when the body fields were populated. If inspection ends early and the rest of the body streams through, that count stops, so it may be smaller than the final transfer. `http.response.body.size` always counts received bytes this way.

## What the body phase sees

Alongside `http.request.body.raw`, parsed URL-encoded forms populate `http.request.body.form`, while multipart forms populate `http.request.body.multipart` and its metadata. These parsed fields may be incomplete if the buffer was truncated.

The `request_body` phase also runs for requests without a body, allowing it to check [scores](../../rules/scores/) accumulated from headers. See [Phases](../../rules/phases/) for execution order.
