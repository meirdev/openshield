//! The application servers requests are forwarded to.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::uri::Authority;
use log::warn;
use pingora::ErrorType;
use pingora::lb::discovery::ServiceDiscovery;
use pingora::lb::health_check::TcpHealthCheck;
use pingora::lb::selection::RoundRobin;
use pingora::lb::{Backend, Backends, Extensions, LoadBalancer};
use pingora::prelude::*;
use pingora::protocols::l4::socket::SocketAddr as PeerAddr;
use serde::Deserialize;

const DNS_REFRESH: Duration = Duration::from_secs(30);
const HEALTH_CHECK: Duration = Duration::from_secs(5);

/// One configured server: `http://` or `https://`, a host, and optionally a
/// port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub tls: bool,
    /// A name or an address, without the brackets of an IPv6 one.
    pub host: String,
    pub port: u16,
}

impl FromStr for Upstream {
    type Err = String;

    fn from_str(url: &str) -> Result<Self, String> {
        let err = |reason: &str| format!("invalid upstream '{url}': {reason}");
        let (tls, rest) = match url.split_once("://") {
            Some(("http", rest)) => (false, rest),
            Some(("https", rest)) => (true, rest),
            Some(_) => return Err(err("the scheme must be http or https")),
            None => (false, url),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '?', '#']) {
            return Err(err("a path is not supported"));
        }
        if rest.contains('@') {
            return Err(err("credentials are not supported"));
        }
        let authority: Authority = rest.parse().map_err(|_| err("not a host and port"))?;
        let port = match rest[authority.host().len()..].strip_prefix(':') {
            Some(port) => port.parse().map_err(|_| err("invalid port"))?,
            None => {
                if tls {
                    443
                } else {
                    80
                }
            }
        };
        let host = authority.host().trim_matches(['[', ']']);
        if host.is_empty() || port == 0 {
            return Err(err("a host and a non-zero port are required"));
        }
        Ok(Self {
            tls,
            host: host.to_string(),
            port,
        })
    }
}

impl Upstream {
    /// The `Host` header to send: the port is left out when it is the
    /// scheme's own.
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match (self.tls, self.port) {
            (false, 80) | (true, 443) => host,
            (_, port) => format!("{host}:{port}"),
        }
    }
}

impl std::fmt::Display for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = if self.tls { "https" } else { "http" };
        write!(f, "{scheme}://{}", self.host_header())
    }
}

/// How long to wait for the upstream, in seconds; `0` waits forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamTimeouts {
    /// Establishing a connection, TLS included.
    pub connect: u64,
    /// Between two reads of a response.
    pub read: u64,
    /// Between two writes of a request.
    pub write: u64,
}

impl Default for UpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect: 10,
            read: 60,
            write: 60,
        }
    }
}

/// Resolves the configured hosts, all of whose addresses become backends.
struct Dns {
    upstreams: Vec<Arc<Upstream>>,
    /// The last answer for each upstream, used while its name does not
    /// resolve.
    known: Mutex<Vec<Vec<SocketAddr>>>,
}

#[async_trait]
impl ServiceDiscovery for Dns {
    async fn discover(&self) -> Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        let mut backends = BTreeSet::new();
        for (i, upstream) in self.upstreams.iter().enumerate() {
            let resolved = tokio::net::lookup_host((&*upstream.host, upstream.port)).await;
            let addresses = match resolved {
                Ok(addresses) => {
                    let addresses: Vec<_> = addresses.collect();
                    self.known.lock().unwrap()[i].clone_from(&addresses);
                    addresses
                }
                Err(e) => {
                    warn!("Failed to resolve upstream {upstream}: {e}");
                    self.known.lock().unwrap()[i].clone()
                }
            };
            for address in addresses {
                let mut ext = Extensions::new();
                ext.insert(Arc::clone(upstream));
                backends.insert(Backend {
                    addr: PeerAddr::Inet(address),
                    weight: 1,
                    ext,
                });
            }
        }
        if backends.is_empty() {
            return Error::e_explain(ErrorType::ConnectNoRoute, "no upstream resolves");
        }
        Ok((backends, HashMap::new()))
    }
}

pub type Balancer = LoadBalancer<RoundRobin>;

/// Balance over `upstreams`. The names are resolved once here, so requests
/// can be served as soon as the listener is up, and again every
/// [`DNS_REFRESH`] by the background service the balancer has to run as.
pub fn balancer(upstreams: &[Upstream]) -> std::io::Result<Balancer> {
    let is_name = |u: &Upstream| u.host.parse::<std::net::IpAddr>().is_err();
    let discovery = Dns {
        upstreams: upstreams.iter().cloned().map(Arc::new).collect(),
        known: Mutex::new(vec![Vec::new(); upstreams.len()]),
    };
    let mut balancer = LoadBalancer::from_backends(Backends::new(Box::new(discovery)));
    if upstreams.iter().any(is_name) {
        balancer.update_frequency = Some(DNS_REFRESH);
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    if let Err(e) = runtime.block_on(balancer.update()) {
        warn!("{e}; requests will fail until one does");
    }
    // With a single server there is nothing to choose: it is always tried.
    if upstreams.len() > 1 || balancer.backends().get_backend().len() > 1 {
        balancer.set_health_check(TcpHealthCheck::new());
        balancer.health_check_frequency = Some(HEALTH_CHECK);
    }
    Ok(balancer)
}

/// The next backend, skipping those in `tried`. A healthy one if there is
/// any, but better one that failed its check than none.
pub fn select(balancer: &Balancer, tried: &[PeerAddr]) -> Option<(PeerAddr, Arc<Upstream>)> {
    let count = balancer.backends().get_backend().len();
    let untried = |b: &Backend| !tried.contains(&b.addr);
    let backend = balancer
        .select_with(b"", count, |b, healthy| healthy && untried(b))
        .or_else(|| balancer.select_with(b"", count, |b, _| untried(b)))?;
    let upstream = backend.ext.get::<Arc<Upstream>>()?.clone();
    Some((backend.addr, upstream))
}

/// The connection to make to a selected backend.
pub fn peer(address: PeerAddr, upstream: &Upstream, timeouts: UpstreamTimeouts) -> HttpPeer {
    // Addresses are already resolved, so this cannot fail on DNS.
    let address = address
        .as_inet()
        .copied()
        .expect("backends are IP addresses");
    let mut peer = HttpPeer::new(address, upstream.tls, upstream.host.clone());
    let seconds = |s: u64| (s > 0).then(|| Duration::from_secs(s));
    peer.options.connection_timeout = seconds(timeouts.connect);
    peer.options.total_connection_timeout = seconds(timeouts.connect);
    peer.options.read_timeout = seconds(timeouts.read);
    peer.options.write_timeout = seconds(timeouts.write);
    peer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(url: &str) -> (bool, String, u16) {
        let u: Upstream = url.parse().unwrap();
        (u.tls, u.host, u.port)
    }

    #[test]
    fn upstream_urls() {
        assert_eq!(parse("http://app:3000"), (false, "app".into(), 3000));
        assert_eq!(parse("https://app/"), (true, "app".into(), 443));
        assert_eq!(parse("app"), (false, "app".into(), 80));
        assert_eq!(parse("http://[::1]:3000"), (false, "::1".into(), 3000));
        assert_eq!(parse("http://[::1]"), (false, "::1".into(), 80));
        for invalid in [
            "",
            "http://",
            "ftp://app",
            "http://app:port",
            "http://app:99999",
            "http://app:0",
            "http://app:",
            "http://app/path",
            "http://user:pass@app",
            "http://::1",
        ] {
            let err = invalid.parse::<Upstream>().unwrap_err();
            assert!(err.contains("invalid upstream"), "{err}");
        }
    }

    #[test]
    fn host_header_omits_the_default_port() {
        let header = |url: &str| url.parse::<Upstream>().unwrap().host_header();
        assert_eq!(header("http://app"), "app");
        assert_eq!(header("https://app"), "app");
        assert_eq!(header("https://app:80"), "app:80");
        assert_eq!(header("http://[::1]:3000"), "[::1]:3000");
    }

    #[test]
    fn selection_rotates_and_skips_tried_backends() {
        let upstreams =
            ["http://127.0.0.1:1001", "http://127.0.0.1:1002"].map(|u| u.parse().unwrap());
        let balancer = balancer(&upstreams).unwrap();
        let (first, _) = select(&balancer, &[]).unwrap();
        let (second, _) = select(&balancer, &[]).unwrap();
        assert_ne!(first, second);
        for _ in 0..3 {
            let (other, upstream) = select(&balancer, std::slice::from_ref(&first)).unwrap();
            assert_eq!(other, second);
            assert_eq!(
                Some(upstream.port),
                second.as_inet().map(|a| a.port()),
                "the backend knows its upstream"
            );
        }
        assert!(select(&balancer, &[first, second]).is_none());
    }
}
