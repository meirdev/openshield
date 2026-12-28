---
title: Lists
description: "Named sets of IP ranges or autonomous system numbers, referenced from expressions with $name."
sidebar:
  order: 5
---

Define lists at the top level and reference them with `$name`:

```yaml
lists:
  - name: office
    kind: ip
    items:
      - { ip: 203.0.113.0/24, comment: "HQ" }
      - { ip: "2001:db8::/32" }
      - { ip: 198.51.100.7, comment: "VPN gateway" }
  - name: hosting
    kind: asn
    items:
      - { asn: 16509, comment: "Amazon" }
      - { asn: 14061 }
```

```text
ip.src in $office
ip.src.asnum in $hosting
```

| `kind` | Item                                 | Matches when                                                   |
| ------ | ------------------------------------ | -------------------------------------------------------------- |
| `ip`   | `{ ip: string, comment?: string }`   | The address equals an item or lies inside one of the CIDRs     |
| `asn`  | `{ asn: integer, comment?: string }` | The number equals an item, typically matched on `ip.src.asnum` |

`comment` is for the people who maintain the list; the WAF ignores it. Names are unique and `kind` is required. An item that does not fit its kind, such as a bare string, an `asn` in an `ip` list, a CIDR with host bits set like `10.0.0.1/8`, or a negative ASN, is a configuration error.

`ip.src.asnum` comes from [GeoIP](../../protections/geoip/), so ASN lists need an ASN database configured. Lists are compiled at startup and shared across requests. To change a list, update the configuration and reload the host.

To match strings, write the values in the expression instead, for example `http.user_agent matches r"(?i)sqlmap|nikto"` or `http.host in {"a.example" "b.example"}`.
