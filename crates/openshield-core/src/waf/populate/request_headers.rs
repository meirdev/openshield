use std::time::{SystemTime, UNIX_EPOCH};

use http::header;
use wirefilter_engine::LhsValue;

use super::{declared_body_size, first, header_pairs, joined, parse_form_urlencoded};
use crate::geoip::Geo;
use crate::request::Request;
use crate::waf::fields::{FieldWriter, array};

/// Name and value of each `name=value` in a cookie header.
fn parse_cookies(header: &[u8]) -> Vec<(&[u8], &[u8])> {
    header
        .split(|b| *b == b';')
        .filter_map(|cookie| {
            let eq = cookie.iter().position(|b| *b == b'=')?;
            let (name, value) = (cookie[..eq].trim_ascii(), cookie[eq + 1..].trim_ascii());
            (!name.is_empty()).then_some((name, value))
        })
        .collect()
}

fn parse_accept_language(header: &[u8]) -> impl Iterator<Item = &[u8]> {
    header
        .split(|b| *b == b',')
        .map(|lang| lang.split(|b| *b == b';').next().unwrap_or_default())
        .map(|lang| lang.trim_ascii())
        .filter(|lang| !lang.is_empty())
}

pub fn request_fields(fields: &mut FieldWriter<'_>, req: &Request) {
    let headers = &req.headers;

    if let Some(ip) = req.conn.client_ip {
        fields.set("ip.src", || LhsValue::Ip(ip));
    }
    if let Some(geo) = &req.conn.geo {
        geo_fields(fields, geo);
    }
    fields.bool("ssl", req.conn.tls);

    fields.bytes("http.request.method", req.method.as_str());
    fields.bytes("http.request.version", req.protocol());
    if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) {
        fields.int("http.request.timestamp.sec", now.as_secs() as i64);
        fields.int("http.request.timestamp.msec", now.subsec_millis().into());
    }

    if !req.host().is_empty() {
        fields.bytes("http.host", req.host());
    }
    for (field, name, separator) in [
        ("http.user_agent", header::USER_AGENT, ", "),
        ("http.referer", header::REFERER, ", "),
        ("http.cookie", header::COOKIE, "; "),
        (
            "http.x_forwarded_for",
            header::HeaderName::from_static("x-forwarded-for"),
            ", ",
        ),
    ] {
        if let Some(value) = joined(headers, &name, separator.as_bytes()) {
            fields.bytes(field, value);
        }
    }
    fields.pairs(
        [
            "http.request.headers",
            "http.request.headers.names",
            "http.request.headers.values",
        ],
        &header_pairs(headers),
    );

    if fields.used.any_under("http.request.cookies")
        && let Some(cookie) = joined(headers, &header::COOKIE, b"; ")
    {
        fields.pairs(
            [
                "http.request.cookies",
                "http.request.cookies.names",
                "http.request.cookies.values",
            ],
            &parse_cookies(&cookie),
        );
    }
    if let Some(languages) = joined(headers, &header::ACCEPT_LANGUAGE, b",") {
        fields.set("http.request.accepted_languages", || {
            array(parse_accept_language(&languages))
        });
    }

    fields.set("http.request.full_uri", || {
        LhsValue::Bytes(req.full_uri().into())
    });
    fields.bytes("http.request.uri", req.path_and_query().as_bytes());
    fields.bytes("http.request.uri.path", req.path());
    fields.bytes("http.request.uri.path.extension", req.extension());
    fields.bytes("http.request.uri.query", req.query());
    if fields.used.any_under("http.request.uri.args") && !req.query().is_empty() {
        let args = parse_form_urlencoded(req.query().as_bytes());
        fields.pairs(
            [
                "http.request.uri.args",
                "http.request.uri.args.names",
                "http.request.uri.args.values",
            ],
            &args,
        );
    }

    if let Some(mime) = first(headers, &header::CONTENT_TYPE) {
        fields.bytes("http.request.body.mime", mime);
    }
    // Known before the body arrives, so header rules can refuse a large
    // upload without reading it. The body phase keeps this value.
    if let Some(size) = declared_body_size(headers) {
        fields.int("http.request.body.size", size as i64);
    }
}

fn geo_fields(fields: &mut FieldWriter<'_>, geo: &Geo) {
    if let Some(asn) = geo.asn {
        fields.int("ip.src.asnum", asn.into());
    }
    fields.bool("ip.src.is_in_european_union", geo.is_in_european_union);
    for (name, value) in [
        ("ip.src.city", &geo.city),
        ("ip.src.continent", &geo.continent),
        ("ip.src.country", &geo.country),
        ("ip.src.postal_code", &geo.postal_code),
        ("ip.src.region", &geo.region),
        ("ip.src.region_code", &geo.region_code),
        ("ip.src.timezone.name", &geo.timezone),
    ] {
        if let Some(value) = value {
            fields.bytes(name, value);
        }
    }
    for (name, value) in [
        ("ip.src.metro_code", geo.metro_code.map(|v| v.to_string())),
        ("ip.src.lat", geo.lat.map(|v| v.to_string())),
        ("ip.src.lon", geo.lon.map(|v| v.to_string())),
    ] {
        if let Some(value) = value {
            fields.bytes(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use wirefilter_engine::{ExecutionContext, Scheme};

    use super::*;
    use crate::request::Connection;
    use crate::request::test_support::parts;
    use crate::waf::populate::test_support::{check, populated};

    fn request(uri: &str, headers: &[(&str, &[u8])]) -> Request {
        Request::new(&parts("GET", uri, headers), Connection::default())
    }

    fn populate(req: &Request) -> (Scheme, ExecutionContext<'static>) {
        populated(|fields| request_fields(fields, req))
    }

    fn with_headers(headers: &[(&str, &[u8])]) -> (Scheme, ExecutionContext<'static>) {
        populate(&request("/", headers))
    }

    #[test]
    fn body_size_from_content_length() {
        let size =
            |headers: &[(&str, &[u8])]| declared_body_size(&parts("GET", "/", headers).headers);
        assert_eq!(size(&[("content-length", b"42")]), Some(42));
        assert_eq!(
            size(&[("content-length", b"7"), ("content-length", b"7")]),
            Some(7)
        );
        assert_eq!(size(&[("content-length", b"7, 7")]), Some(7));
        assert_eq!(size(&[]), None);
        assert_eq!(
            size(&[("content-length", b"7, 8")]),
            None,
            "values disagree"
        );
        assert_eq!(size(&[("content-length", b"-1")]), None);
        assert_eq!(size(&[("content-length", b"+5")]), None);
        assert_eq!(size(&[("content-length", b"")]), None);
        assert_eq!(
            size(&[("content-length", b"5"), ("transfer-encoding", b"chunked")]),
            None,
            "transfer-encoding wins"
        );

        // The field is set already in the headers phase.
        let ctx = with_headers(&[("content-length", b"1048577")]);
        assert!(check(&ctx, "http.request.body.size > 1048576"));
        assert!(
            !check(&with_headers(&[]), "http.request.body.size >= 0"),
            "absent without the header"
        );
    }

    #[test]
    fn method_uri_and_tls_flag() {
        let mut req = request("/a/x.php?a=1&b=two", &[("host", b"example.com")]);
        req.conn.tls = true;
        let ctx = populate(&req);
        for expr in [
            r#"http.request.method == "GET""#,
            r#"http.request.version == "HTTP/1.1""#,
            r#"http.host == "example.com""#,
            r#"http.request.uri == "/a/x.php?a=1&b=two""#,
            r#"http.request.uri.path.extension == "php""#,
            r#"http.request.full_uri == "https://example.com/a/x.php?a=1&b=two""#,
            "ssl",
            r#"any(http.request.uri.args.names[*] == "a")"#,
            r#"any(http.request.uri.args.values[*] == "two")"#,
            r#"http.request.uri.args["b"][0] == "two""#,
        ] {
            assert!(check(&ctx, expr), "{expr}");
        }
    }

    #[test]
    fn cookies_parsed() {
        let ctx = with_headers(&[("cookie", b"sid=abc; theme = dark;x;=y; e=a=b")]);
        for expr in [
            r#"http.request.cookies["sid"][0] == "abc""#,
            r#"http.request.cookies["theme"][0] == "dark""#,
            r#"http.request.cookies["e"][0] == "a=b""#,
            "len(http.request.cookies.names) == 3",
        ] {
            assert!(check(&ctx, expr), "{expr}");
        }
    }

    #[test]
    fn cookies_split_over_several_headers_are_all_seen() {
        let ctx = with_headers(&[("cookie", b"a=1"), ("cookie", b"b=evil")]);
        for expr in [
            r#"http.cookie == "a=1; b=evil""#,
            r#"http.request.cookies["b"][0] == "evil""#,
            r#"any(http.request.cookies.values[*] == "evil")"#,
        ] {
            assert!(check(&ctx, expr), "{expr}");
        }
    }

    #[test]
    fn repeated_headers_are_all_seen() {
        let ctx = with_headers(&[("user-agent", b"Mozilla"), ("user-agent", b"sqlmap")]);
        assert!(check(&ctx, r#"http.user_agent contains "sqlmap""#));
        assert!(check(
            &ctx,
            r#"any(http.request.headers["user-agent"][*] == "sqlmap")"#
        ));
    }

    #[test]
    fn values_that_are_not_text_are_kept() {
        let ctx = with_headers(&[
            ("user-agent", b"sqlmap\xff"),
            ("cookie", b"a=evil\xff"),
            ("x-test", b"evil\xff"),
        ]);
        for expr in [
            r#"http.user_agent contains "sqlmap""#,
            r#"http.cookie contains "evil""#,
            r#"any(http.request.cookies.values[*] contains "evil")"#,
            r#"http.request.headers["x-test"][0] == "evil\xff""#,
        ] {
            assert!(check(&ctx, expr), "{expr}");
        }
    }

    #[test]
    fn header_arrays() {
        let ctx = with_headers(&[("x-test", b"val"), ("x-test", b"two")]);
        assert!(check(
            &ctx,
            r#"any(http.request.headers.names[*] == "x-test")"#
        ));
        assert!(check(&ctx, "len(http.request.headers.names) == 1"));
        assert!(check(
            &ctx,
            r#"any(http.request.headers.values[*] == "two")"#
        ));
    }

    #[test]
    fn accept_language_parsed_dropping_qvalues() {
        let ctx = with_headers(&[("accept-language", b"en-US,en;q=0.9,fr")]);
        assert!(check(
            &ctx,
            r#"any(http.request.accepted_languages[*] == "en-US")"#
        ));
        assert!(check(
            &ctx,
            r#"any(http.request.accepted_languages[*] == "en")"#
        ));
    }

    #[test]
    fn content_type_sets_mime() {
        let ctx = with_headers(&[("content-type", b"application/json")]);
        assert!(check(
            &ctx,
            r#"http.request.body.mime == "application/json""#
        ));
    }

    #[test]
    fn geo_fields_follow_the_connection() {
        let mut req = request("/", &[]);
        req.conn.geo = Some(Geo {
            asn: Some(3320),
            country: Some("FR".into()),
            is_in_european_union: true,
            lat: Some(48.5),
            ..Geo::default()
        });
        let ctx = populate(&req);
        for expr in [
            r#"ip.src.country == "FR" and ip.src.is_in_european_union"#,
            "ip.src.asnum == 3320",
            r#"ip.src.lat == "48.5""#,
            r#"not ip.src.city == "Paris""#,
        ] {
            assert!(check(&ctx, expr), "{expr}");
        }
        assert!(!check(&with_headers(&[]), "ip.src.is_in_european_union"));
    }
}
