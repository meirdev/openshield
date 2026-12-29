use crate::waf::fields::FieldWriter;

/// Populate the response-body fields from the inspected part of the body.
/// `received` is how many bytes have arrived so far.
pub fn response_body_fields(
    fields: &mut FieldWriter<'_>,
    body: &[u8],
    received: u64,
    truncated: bool,
) {
    fields.int("http.response.body.size", received as i64);
    fields.bool("http.response.body.truncated", truncated);
    fields.bytes("http.response.body.raw", body);
}

#[cfg(test)]
mod tests {
    use super::response_body_fields;
    use crate::waf::populate::test_support::{check, populated};

    #[test]
    fn raw_size_and_truncated() {
        let ctx = populated(|fields| response_body_fields(fields, b"<html>", 6, false));
        assert!(check(&ctx, r#"http.response.body.raw == "<html>""#));
        assert!(check(&ctx, "http.response.body.size == 6"));
        assert!(check(&ctx, "not http.response.body.truncated"));
    }
}
