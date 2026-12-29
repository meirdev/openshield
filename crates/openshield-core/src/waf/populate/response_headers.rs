use http::header;

use super::{first, header_pairs};
use crate::waf::fields::FieldWriter;

pub fn response_fields(fields: &mut FieldWriter<'_>, resp: &http::response::Parts) {
    fields.int("http.response.code", resp.status.as_u16().into());
    if let Some(content_type) = first(&resp.headers, &header::CONTENT_TYPE) {
        let media_type = content_type.split(|b| *b == b';').next();
        fields.bytes(
            "http.response.content_type.media_type",
            media_type.unwrap_or_default().trim_ascii(),
        );
    }
    fields.pairs(
        [
            "http.response.headers",
            "http.response.headers.names",
            "http.response.headers.values",
        ],
        &header_pairs(&resp.headers),
    );
}

#[cfg(test)]
mod tests {
    use super::response_fields;
    use crate::waf::populate::test_support::{check, populated};

    #[test]
    fn status_and_media_type_and_headers() {
        let resp = http::Response::builder()
            .header("Content-Type", "text/html; charset=utf-8")
            .header("X-Frame-Options", "DENY")
            .body(())
            .unwrap();
        let ctx = populated(|fields| response_fields(fields, &resp.into_parts().0));

        assert!(check(&ctx, "http.response.code == 200"));
        // Media type is extracted without the charset parameter.
        assert!(check(
            &ctx,
            r#"http.response.content_type.media_type == "text/html""#
        ));
        assert!(check(
            &ctx,
            r#"any(http.response.headers.names[*] == "x-frame-options")"#
        ));
    }
}
