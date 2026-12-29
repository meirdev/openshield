---
title: Phases
description: "The five points at which rules run, and what each can see and do."
sidebar:
  order: 2
---

A rule's `phase` selects the data and point in the lifecycle at which it runs. The default is `request_headers`. Within each phase, rules run in configuration order, with executed rulesets expanded in place.

| Phase              | Runs when                         | Available                                                                                                          | Can                                      |
| ------------------ | --------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------- |
| `request_headers`  | The request headers arrive        | Client IP and GeoIP, URI, headers, cookies, query arguments, JWT results and claims                                | Block, allow, log, score                 |
| `request_body`     | Body inspection finishes          | Everything above, plus the raw body, form fields and multipart parts                                               | Block, allow, log, score                 |
| `response_headers` | The upstream's headers arrive     | Everything above, plus the response status and headers                                                             | Block, allow, log, score                 |
| `response_body`    | Response body inspection finishes | Everything above, plus the response body                                                                           | Replace or suppress the body, log, score |
| `logging`          | The request is complete           | Everything collected                                                                                               | Log, score                               |

A block in a request phase sends the rule's response instead of forwarding the request body. In `response_headers` it replaces the whole response, since nothing has reached the client yet. A `response_body` block changes the remaining body, while the client keeps the upstream's status and headers.

A block in `logging` comes too late to have an effect, but like every terminal action it still ends the phase, so use `log` or `score` there.

Body phases evaluate at end of stream or when partial processing reaches the inspection limit; they do not necessarily see the entire body. `request_body` also runs for requests without a body, which matters for [scores](../scores/) built from header rules. See [Body inspection](../../configuration/body-inspection/) for buffering and truncation.

A request blocked in `request_headers` does not proceed through the upstream phases. The logging phase can still record it, but fields from phases that never ran will not be available.

## Choosing a phase

Choose the earliest phase that has the data a rule needs. A header-phase block avoids sending the request upstream, while rules that inspect the body or form fields must wait for `request_body`.

A rule that reads the [score](../scores/) sees only increments from rules that ran before it, in the same phase or an earlier one. Use `logging` for decisions that only contribute to the audit record, after the response has been handled.
