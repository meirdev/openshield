//! What a transaction keeps about the request it is processing.

use std::borrow::Cow;
use std::net::IpAddr;

use http::{HeaderMap, Method, Uri, Version, header};

use crate::geoip::Geo;

/// What the host knows about the client that the request itself does not
/// say.
#[derive(Debug, Clone, Default)]
pub struct Connection {
    /// The client's address, `ip.src`. Behind a proxy this is the address
    /// the host trusts to be the client's, not necessarily the TCP peer.
    pub client_ip: Option<IpAddr>,
    /// Whether the client connected over TLS.
    pub tls: bool,
    /// The client's location, when the host already knows it. When `None`,
    /// the WAF looks it up in its own databases, if it has any.
    pub geo: Option<Geo>,
}

/// An owned copy of the request head. Cloning the parts is cheap: the URI
/// and the header values are reference-counted.
pub struct Request {
    pub conn: Connection,
    pub method: Method,
    pub uri: Uri,
    pub version: Version,
    pub headers: HeaderMap,
}

impl Request {
    pub fn new(parts: &http::request::Parts, conn: Connection) -> Self {
        Self {
            conn,
            method: parts.method.clone(),
            uri: parts.uri.clone(),
            version: parts.version,
            headers: parts.headers.clone(),
        }
    }

    /// The `Host` header, or the authority of an HTTP/2 request.
    pub fn host(&self) -> &[u8] {
        match self.headers.get(header::HOST) {
            Some(host) => host.as_bytes(),
            None => self.uri.host().unwrap_or_default().as_bytes(),
        }
    }

    pub fn protocol(&self) -> &'static str {
        match self.version {
            Version::HTTP_09 => "HTTP/0.9",
            Version::HTTP_10 => "HTTP/1.0",
            Version::HTTP_2 => "HTTP/2.0",
            Version::HTTP_3 => "HTTP/3.0",
            _ => "HTTP/1.1",
        }
    }

    pub fn path(&self) -> &str {
        self.uri.path()
    }

    pub fn query(&self) -> &str {
        self.uri.query().unwrap_or_default()
    }

    /// Path and query, without the `?` when the query is empty.
    pub fn path_and_query(&self) -> Cow<'_, str> {
        match self.query() {
            "" => Cow::Borrowed(self.path()),
            query => Cow::Owned(format!("{}?{query}", self.path())),
        }
    }

    pub fn full_uri(&self) -> Vec<u8> {
        let scheme = self
            .uri
            .scheme_str()
            .unwrap_or(if self.conn.tls { "https" } else { "http" });
        let mut uri = format!("{scheme}://").into_bytes();
        uri.extend_from_slice(self.host());
        uri.extend_from_slice(self.path_and_query().as_bytes());
        uri
    }

    /// What follows the last dot of the last path segment.
    pub fn extension(&self) -> &str {
        let file = self.path().rsplit('/').next().unwrap_or_default();
        file.rsplit_once('.').map_or("", |(_, ext)| ext)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use http::request::Parts;

    /// Request parts for `method uri` with `headers`.
    pub fn parts(method: &str, uri: &str, headers: &[(&str, &[u8])]) -> Parts {
        let mut builder = http::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::parts;
    use super::*;

    fn request(uri: &str, headers: &[(&str, &[u8])], tls: bool) -> Request {
        let conn = Connection {
            tls,
            ..Default::default()
        };
        Request::new(&parts("GET", uri, headers), conn)
    }

    #[test]
    fn uri_parts() {
        let req = request("/a/b.tar.gz?x=1", &[("host", b"example.com")], true);
        assert_eq!(req.path(), "/a/b.tar.gz");
        assert_eq!(req.query(), "x=1");
        assert_eq!(req.path_and_query(), "/a/b.tar.gz?x=1");
        assert_eq!(req.full_uri(), b"https://example.com/a/b.tar.gz?x=1");
        assert_eq!(req.extension(), "gz");

        let req = request("/a.b/c?", &[("host", b"h")], false);
        assert_eq!(req.path_and_query(), "/a.b/c", "empty query");
        assert_eq!(req.full_uri(), b"http://h/a.b/c");
        assert_eq!(req.extension(), "", "a dot in a directory does not count");
    }

    #[test]
    fn host_falls_back_to_the_authority() {
        assert_eq!(
            request("https://h2.example/x", &[], true).host(),
            b"h2.example"
        );
        assert_eq!(request("/x", &[], true).host(), b"");
    }
}
