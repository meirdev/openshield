---
title: Proxy settings
description: "Listening, the upstream, TLS, workers and metrics for the openshield proxy."
sidebar:
  order: 2
---

These keys configure the `openshield` binary.

| Setting                   | Default                        | Description                                                                                                       |
| ------------------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------- |
| `listen`                  | Required                       | Address to accept requests on, such as `0.0.0.0:443`                                                              |
| `upstream`                | Required                       | The application: `http://` or `https://`, host and optional port, no path; or a list of them, see below           |
| `upstream_timeouts`       | See below                      | How long to wait for the upstream                                                                                 |
| `trusted_proxies`         | `[]`                           | Addresses and CIDRs of proxies in front of this one; see [Client addresses](#client-addresses-and-forwarded-headers) |
| `tls`                     | Omitted                        | Serve HTTPS with `cert` and `key` files; see below                                                                |
| `workers`                 | CPU count                      | Worker threads                                                                                                    |
| `upstream_keepalive_pool` | Pingora default                | Size of the pool of idle connections to the upstream                                                              |
| `pid_file`                | `/tmp/openshield.pid`          | Where the process ID is written                                                                                   |
| `upgrade_sock`            | `/tmp/openshield_upgrade.sock` | Unix socket used to hand listening sockets to a replacement process on [reload](../../operations/running/#reload) |
| `metrics`                 | Omitted                        | Expose Prometheus metrics; see below                                                                              |

## Upstream

```yaml
upstream:
  - "http://10.0.0.5:3000"
  - "http://10.0.0.6:3000"
upstream_timeouts:
  connect: 10
  read: 60
  write: 60
```

With several servers, or a name that resolves to several addresses, requests are distributed round-robin. Each address is checked with a TCP connection every five seconds, and one that does not accept it is skipped until it does. A request whose connection attempt fails is tried on another address before the client gets a `502`. Names are resolved at startup and every 30 seconds.

Timeouts are in seconds, and the values shown are the defaults. `connect` covers establishing a connection, `read` and `write` each wait for the next piece of data rather than the whole transfer. A timeout results in a `504`. Set one to `0` to wait forever, for example `read` for an application that streams with long pauses.

## TLS

```yaml
tls:
  cert: ./cert.pem
  key: ./key.pem
```

The certificate and key are checked at startup. Adding `tls` enables HTTPS and HTTP/2 on the listener; omitting it leaves the listener on plain HTTP. The upstream connection is configured independently by the scheme in `upstream`.

## Metrics

```yaml
metrics:
  enabled: true
  listen: "127.0.0.1:9090"
```

The values shown are the defaults when the block is present. Metrics are served at `/metrics` on that address; the names are listed under [Metrics](../../operations/metrics/).

## Client addresses and forwarded headers

By default `ip.src` is the address of the immediate TCP peer, whatever the request's headers say. Behind a load balancer or CDN, IP-based rules, GeoIP, and IP-based rate limits would then all see that proxy's address, so list the proxies you run:

```yaml
trusted_proxies: [10.0.0.0/8, 192.0.2.10]
```

For requests from these addresses, the client is taken from `X-Forwarded-For`: the last entry that is not itself a trusted proxy. Entries before that one were supplied by the client and are ignored. `X-Forwarded-Proto` from a trusted proxy likewise decides the `ssl` field. List only proxies that append to `X-Forwarded-For`; anyone who can connect from a trusted address can claim to be any client.

When forwarding to the application, the proxy sets `Host` to the configured upstream host and port, preserves the original host in `X-Forwarded-Host`, and sets `X-Forwarded-Proto` and `X-Real-IP` to what it determined about the client. It appends the peer address to an existing `X-Forwarded-For` value. Configure the application's trusted-proxy handling accordingly; the header's earlier entries may have been supplied by the client.
