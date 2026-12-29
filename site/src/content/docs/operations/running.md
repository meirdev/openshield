---
title: Running
description: "Validate configuration, start the proxy, reload, and inspect process logs."
sidebar:
  order: 1
---

## Validate

```bash
openshield --test -c config.yaml
```

Run this command with the service's working directory and permissions so file resolution and access checks match production. It loads the configuration, compiles active rules, initializes WAF resources, loads the TLS certificate and key, and opens log destinations before exiting without binding a listener.

The check does not test upstream connectivity.

## Start

```bash
openshield -c config.yaml
```

The process stays in the foreground; run it under systemd or another supervisor. It writes `pid_file` and logs to the configured outputs.

## Reload

```bash
kill -HUP "$(cat /tmp/openshield.pid)"
```

On `SIGHUP` the proxy first runs the same check as `--test` on its configuration file. If it fails, the error is logged and the running process carries on unchanged. Otherwise it spawns a replacement with `--upgrade` and transfers the listening sockets to it through `upgrade_sock` before draining its connections.

The check cannot foresee everything, so keep listener and upgrade-socket settings consistent across the handoff, and check startup logs to confirm that the new process accepts requests.

Because the replacement is a new process, its rate-limit counters start from zero.

## Debug

The process log goes to stderr and is controlled by `logging.level` or the `RUST_LOG` variable:

```bash
RUST_LOG=openshield=debug,pingora=info openshield -c config.yaml
```

At `debug`, OpenShield logs each rule match and why JWTs were rejected.

## Exit codes

Startup failures exit with `1`: an invalid configuration, unreadable files, or a `listen` address that is not available. The reason is on stderr.
