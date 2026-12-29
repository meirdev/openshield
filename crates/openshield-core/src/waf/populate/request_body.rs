use http::{HeaderMap, header};
use wirefilter_engine::TypedArray;

use super::{declared_body_size, first, parse_form_urlencoded};
use crate::waf::fields::{FieldWriter, array, map_of_arrays};

const MULTIPART: &str = "http.request.body.multipart";

struct Part {
    name: Option<String>,
    filename: Option<String>,
    content_type: Option<String>,
    content_disposition: Option<String>,
    content_transfer_encoding: Option<String>,
    value: String,
}

/// Populate the request-body fields from the inspected part of the body.
/// `received` is how many bytes have arrived so far.
pub fn body_fields(
    fields: &mut FieldWriter<'_>,
    headers: &HeaderMap,
    body: &[u8],
    received: u64,
    truncated: bool,
) {
    // Like Cloudflare, report the declared size: the received bytes stop
    // counting once an oversized body streams through uninspected.
    let size = declared_body_size(headers).unwrap_or(received);
    fields.int("http.request.body.size", size as i64);
    fields.bool("http.request.body.truncated", truncated);
    fields.bytes("http.request.body.raw", body);

    let content_type = first(headers, &header::CONTENT_TYPE).unwrap_or_default();
    let content_type = String::from_utf8_lossy(content_type);

    const FORM: &str = "application/x-www-form-urlencoded";
    if fields.used.any_under("http.request.body.form")
        && content_type
            .get(..FORM.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(FORM))
    {
        let pairs = parse_form_urlencoded(body);
        fields.pairs(
            [
                "http.request.body.form",
                "http.request.body.form.names",
                "http.request.body.form.values",
            ],
            &pairs,
        );
    }

    if fields.used.any_under(MULTIPART)
        && let Ok(boundary) = multer::parse_boundary(&*content_type)
    {
        multipart_fields(fields, &parse_multipart(body, boundary));
    }
}

fn multipart_fields(fields: &mut FieldWriter<'_>, parts: &[Part]) {
    let named = parts
        .iter()
        .filter_map(|p| p.name.as_ref().map(|name| (name, &p.value)));
    fields.set(MULTIPART, || map_of_arrays(named));
    fields.set(&format!("{MULTIPART}.values"), || {
        array(parts.iter().map(|p| p.value.as_str()))
    });

    type Get = fn(&Part) -> &Option<String>;
    let per_part: [(&str, Get); 5] = [
        ("names", |p| &p.name),
        ("filenames", |p| &p.filename),
        ("content_types", |p| &p.content_type),
        ("content_dispositions", |p| &p.content_disposition),
        ("content_transfer_encodings", |p| {
            &p.content_transfer_encoding
        }),
    ];
    for (name, get) in per_part {
        fields.set(&format!("{MULTIPART}.{name}"), || {
            TypedArray::from_iter(parts.iter().map(|p| array(get(p).as_deref())))
        });
    }
}

/// Parse a complete (possibly truncated) multipart body into its parts.
fn parse_multipart(body: &[u8], boundary: String) -> Vec<Part> {
    let data = bytes::Bytes::copy_from_slice(body);
    let stream = futures::stream::once(async move { Ok::<_, std::convert::Infallible>(data) });
    futures::executor::block_on(async move {
        let mut multipart = multer::Multipart::new(stream, boundary);
        let mut parts = Vec::new();
        while let Ok(Some(field)) = multipart.next_field().await {
            let header = |name: &str| {
                field
                    .headers()
                    .get(name)
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            };
            parts.push(Part {
                name: field.name().map(String::from),
                filename: field.file_name().map(String::from),
                content_type: field.content_type().map(|m| m.to_string()),
                content_disposition: header("content-disposition"),
                content_transfer_encoding: header("content-transfer-encoding"),
                value: field.text().await.unwrap_or_default(),
            });
        }
        parts
    })
}

#[cfg(test)]
mod tests {
    use wirefilter_engine::{ExecutionContext, Scheme};

    use super::*;
    use crate::request::test_support::parts;
    use crate::waf::populate::test_support::{check, populated};

    fn populate(content_type: &str, body: &[u8]) -> (Scheme, ExecutionContext<'static>) {
        let headers = parts("POST", "/", &[("content-type", content_type.as_bytes())]).headers;
        populated(|fields| body_fields(fields, &headers, body, body.len() as u64, false))
    }

    #[test]
    fn raw_body_size_and_truncated() {
        let ctx = populated(|fields| body_fields(fields, &HeaderMap::new(), b"hello", 9, true));
        assert!(check(&ctx, r#"http.request.body.raw == "hello""#));
        assert!(check(&ctx, "http.request.body.size == 9"));
        assert!(check(&ctx, "http.request.body.truncated"));
    }

    #[test]
    fn form_body_parsed_into_fields() {
        for content_type in [
            "application/x-www-form-urlencoded",
            "Application/X-WWW-Form-Urlencoded; charset=utf-8",
        ] {
            let ctx = populate(content_type, b"user=admin&pass=secret");
            assert!(check(
                &ctx,
                r#"any(http.request.body.form.names[*] == "user")"#
            ));
            assert!(check(
                &ctx,
                r#"http.request.body.form["pass"][0] == "secret""#
            ));
        }
    }

    #[test]
    fn non_form_content_type_skips_form_parsing() {
        // Same bytes, but a JSON content-type must not populate form fields.
        let ctx = populate("application/json", b"user=admin&pass=secret");
        assert!(!check(
            &ctx,
            r#"any(http.request.body.form.values[*] == "secret")"#
        ));
    }

    #[test]
    fn multipart_fields_populated() {
        let body = b"--XX\r\nContent-Disposition: form-data; name=\"upload\"; \
            filename=\"evil.sh\"\r\nContent-Type: text/x-sh\r\n\r\nrm -rf /\r\n--XX\r\n\
            Content-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--XX--\r\n";
        let ctx = populate("multipart/form-data; boundary=XX", body);
        for expr in [
            r#"http.request.body.multipart["note"][0] == "hi""#,
            r#"any(http.request.body.multipart.values[*] == "rm -rf /")"#,
            r#"http.request.body.multipart.names[1][0] == "note""#,
            r#"http.request.body.multipart.filenames[0][0] == "evil.sh""#,
            r#"http.request.body.multipart.content_types[0][0] == "text/x-sh""#,
        ] {
            assert!(check(&ctx, expr), "{expr}");
        }
    }
}
