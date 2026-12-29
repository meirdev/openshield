//! Working out who the client is when requests arrive through proxies.

use std::net::{IpAddr, SocketAddr};

use http::HeaderMap;
use ip_network::IpNetwork;
use pingora::proxy::Session;

/// The two ends of the connection as far as this proxy can tell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Client {
    /// Where the TCP connection comes from.
    pub peer: Option<IpAddr>,
    /// The client: the peer itself, or the address a trusted peer vouches
    /// for.
    pub ip: Option<IpAddr>,
    /// Whether the client's own connection uses TLS.
    pub tls: bool,
}

impl Client {
    pub fn of(session: &Session, trusted: &[IpNetwork]) -> Self {
        let peer = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|a| a.ip());
        let tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        Self::resolve(peer, tls, &session.req_header().headers, trusted)
    }

    fn resolve(
        peer: Option<IpAddr>,
        tls: bool,
        headers: &HeaderMap,
        trusted: &[IpNetwork],
    ) -> Self {
        // A dual-stack listener reports IPv4 peers as IPv6.
        let peer = peer.map(|ip| ip.to_canonical());
        let is_trusted = |ip: IpAddr| trusted.iter().any(|network| network.contains(ip));
        let Some(trusted_peer) = peer.filter(|ip| is_trusted(*ip)) else {
            return Self {
                peer,
                ip: peer,
                tls,
            };
        };

        // Each proxy appends the address it saw, so only the entries added
        // by trusted proxies mean anything: walk back from the last one to
        // the first address that is not one of them. Whatever is further
        // left was supplied by that client.
        let mut ip = trusted_peer;
        let forwarded: Vec<&[u8]> = headers
            .get_all("x-forwarded-for")
            .iter()
            .flat_map(|v| v.as_bytes().split(|b| *b == b','))
            .collect();
        for entry in forwarded.into_iter().rev() {
            let Some(hop) = parse_address(entry) else {
                break;
            };
            ip = hop;
            if !is_trusted(hop) {
                break;
            }
        }

        let tls = match headers.get("x-forwarded-proto") {
            Some(proto) => proto.as_bytes().eq_ignore_ascii_case(b"https"),
            None => tls,
        };
        Self {
            peer,
            ip: Some(ip),
            tls,
        }
    }
}

/// An address as written in `X-Forwarded-For`, where some proxies include
/// the port.
fn parse_address(entry: &[u8]) -> Option<IpAddr> {
    let entry = std::str::from_utf8(entry).ok()?.trim();
    let ip = entry
        .parse::<IpAddr>()
        .or_else(|_| entry.parse::<SocketAddr>().map(|a| a.ip()))
        .ok()?;
    Some(ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(peer: &str, headers: &[(&'static str, &str)], trusted: &[&str]) -> Client {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(*name, value.parse().unwrap());
        }
        let trusted: Vec<IpNetwork> = trusted.iter().map(|n| n.parse().unwrap()).collect();
        Client::resolve(Some(peer.parse().unwrap()), false, &map, &trusted)
    }

    fn client_ip(peer: &str, forwarded: &[&str], trusted: &[&str]) -> String {
        let headers: Vec<_> = forwarded.iter().map(|v| ("x-forwarded-for", *v)).collect();
        resolve(peer, &headers, trusted).ip.unwrap().to_string()
    }

    #[test]
    fn headers_from_untrusted_peers_are_ignored() {
        assert_eq!(client_ip("1.1.1.1", &["2.2.2.2"], &[]), "1.1.1.1");
        assert_eq!(
            client_ip("1.1.1.1", &["2.2.2.2"], &["10.0.0.0/8"]),
            "1.1.1.1"
        );
        let client = resolve("1.1.1.1", &[("x-forwarded-proto", "https")], &[]);
        assert!(!client.tls);
    }

    #[test]
    fn the_last_untrusted_address_is_the_client() {
        let trusted = &["10.0.0.0/8"];
        assert_eq!(client_ip("10.0.0.1", &["2.2.2.2"], trusted), "2.2.2.2");
        // The client sent 9.9.9.9 itself.
        assert_eq!(
            client_ip("10.0.0.1", &["9.9.9.9, 2.2.2.2, 10.0.0.7"], trusted),
            "2.2.2.2"
        );
        assert_eq!(
            client_ip("10.0.0.1", &["9.9.9.9", "2.2.2.2,10.0.0.7"], trusted),
            "2.2.2.2",
            "several header lines"
        );
    }

    #[test]
    fn falls_back_to_the_last_known_hop() {
        let trusted = &["10.0.0.0/8"];
        assert_eq!(client_ip("10.0.0.1", &[], trusted), "10.0.0.1");
        assert_eq!(client_ip("10.0.0.1", &["10.0.0.2"], trusted), "10.0.0.2");
        assert_eq!(
            client_ip("10.0.0.1", &["2.2.2.2, unknown, 10.0.0.2"], trusted),
            "10.0.0.2",
            "nothing beyond an unreadable entry is trusted"
        );
    }

    #[test]
    fn address_forms() {
        let trusted = &["10.0.0.0/8"];
        assert_eq!(
            client_ip("::ffff:10.0.0.1", &["2.2.2.2"], trusted),
            "2.2.2.2"
        );
        assert_eq!(client_ip("10.0.0.1", &["2.2.2.2:4711"], trusted), "2.2.2.2");
        assert_eq!(
            client_ip("10.0.0.1", &["[2001:db8::1]:4711"], trusted),
            "2001:db8::1"
        );
    }

    #[test]
    fn a_trusted_proxy_says_how_the_client_connected() {
        let headers = &[("x-forwarded-proto", "https")];
        assert!(resolve("10.0.0.1", headers, &["10.0.0.0/8"]).tls);
    }
}
