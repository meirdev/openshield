---
title: Logging
description: "The access log, the audit log, payload capture and detection-only mode."
sidebar:
  order: 4
---

The **access log** records the HTTP outcome for each request and belongs to the host. The **audit log** records requests with at least one logging-enabled rule match. The WAF builds each record; where it is written is a server setting.

```yaml
logging: # the proxy's
  level: info # process log level; RUST_LOG overrides it
  format: json # json or text
  access_log: /dev/stdout
audit_log: # the proxy's: where the WAF's records go
  path: /dev/stderr
  format: json # json or text
log_payloads: false # the WAF's
detection_only: false
```

| Setting              | Default       | Description                                                                                                         |
| -------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------- |
| `logging.level`      | `info`        | Level of the process log: `debug`, `info`, `warn`, `error`. `debug` explains why tokens are rejected                 |
| `logging.format`     | `json`        | Access log format                                                                                                   |
| `logging.access_log` | `/dev/stdout` | `/dev/stdout`, `/dev/stderr` or a file that is appended to                                                          |
| `audit_log.path`     | `/dev/stderr` | Same choices. Several processes may share one file: each record is written under a file lock                        |
| `audit_log.format`   | `json`        | Audit log format                                                                                                    |
| `log_payloads`       | `false`       | Add `payloads` to each matched rule in the audit record: the field values its expression referenced                 |
| `detection_only`     | `false`       | Record rule decisions without enforcing their block or challenge outcomes                                           |

What the records contain, and the text formats, are described under [Logs](../../operations/logs/).

When embedding the [library](../../hosts/library/), the WAF writes no audit log until you add a sink with `Waf::add_audit_sink`, such as `FileSink::from_config` or your own `AuditSink`. Without a sink, audit records are not built at all.

## Per rule

Setting a rule's `logging: {enabled: false}` omits its ID from the audit record and the access log's matched-rule list without changing its action. If no logging-enabled rule matches, the request produces no audit record, although its access log can still report `waf_action: block` or `challenge`. This setting does not control process logging.

## Detection-only mode

With `detection_only: true`, OpenShield records rule decisions without enforcing their blocking or challenge actions. A request can therefore have a logged `block` decision while receiving `200` from the upstream; its audit record marks this with `"detection_only": true`.

Evaluation otherwise follows its normal order: terminal matches stop the phase, and scores and rate-limit counters still change. If you want evaluation to continue after a match, use `action: log`. Host limits apply separately, as described in [Body inspection](../body-inspection/).

## Captured data

Setting `log_payloads: false` removes the per-rule `payloads`, but does not redact the rest of the audit record. Headers, cookies, query strings, and captured bodies can still appear, including request bodies captured by the proxy without body rules. The [audit log reference](../../operations/logs/#audit-log) explains what is retained.

## Rotation

Log files are opened once and appended to. `logrotate` with `copytruncate` works; a rename-based rotation needs a restart or a [reload](../../operations/running/#reload) to reopen the files.
