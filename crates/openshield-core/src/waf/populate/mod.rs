//! Turning a request and its response into field values.

mod jwt;
mod request_body;
mod request_headers;
mod response_body;
mod response_headers;

use std::borrow::Cow;

use http::{HeaderMap, HeaderName, header};
pub use jwt::jwt_fields;
pub use request_body::body_fields;
pub use request_headers::request_fields;
pub use response_body::response_body_fields;
pub use response_headers::response_fields;

fn first<'h>(headers: &'h HeaderMap, name: &HeaderName) -> Option<&'h [u8]> {
    headers.get(name).map(|v| v.as_bytes())
}

/// Every value of a header that may be sent on several lines, joined the
/// way the recipient would. HTTP/2 clients split `cookie` like this.
fn joined<'h>(
    headers: &'h HeaderMap,
    name: &HeaderName,
    separator: &[u8],
) -> Option<Cow<'h, [u8]>> {
    let mut values = headers.get_all(name).iter().map(|v| v.as_bytes());
    let first = values.next()?;
    let mut joined = Cow::Borrowed(first);
    for value in values {
        let joined = joined.to_mut();
        joined.extend_from_slice(separator);
        joined.extend_from_slice(value);
    }
    Some(joined)
}

/// Header names and values as they were sent, one pair per line.
fn header_pairs(headers: &HeaderMap) -> Vec<(&str, &[u8])> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .collect()
}

fn parse_form_urlencoded(input: &[u8]) -> Vec<(String, String)> {
    form_urlencoded::parse(input).into_owned().collect()
}

/// The body size the client declared in `Content-Length`. `None` when the
/// header is absent or invalid, when repeated values disagree, or when
/// `Transfer-Encoding` is present, since that takes precedence over it.
pub fn declared_body_size(headers: &HeaderMap) -> Option<u64> {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return None;
    }
    let mut size = None;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        // A repeated header, or a list in one, is valid only if every value
        // is the same.
        for item in value.to_str().ok()?.split(',') {
            let item = item.trim();
            if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n = item.parse::<u64>().ok()?;
            if size.is_some_and(|s| s != n) {
                return None;
            }
            size = Some(n);
        }
    }
    size
}

#[cfg(test)]
pub(crate) mod test_support {
    use wirefilter_engine::{ExecutionContext, Scheme};

    use crate::waf::fields::{FieldWriter, UsedFields};

    /// A context with whatever `populate` writes, and its scheme.
    pub fn populated(
        populate: impl FnOnce(&mut FieldWriter<'_>),
    ) -> (Scheme, ExecutionContext<'static>) {
        let scheme = crate::waf::scheme::build(&[]);
        let mut ctx = crate::waf::scheme::new_context(&scheme);
        populate(&mut FieldWriter {
            ctx: &mut ctx,
            scheme: &scheme,
            used: &UsedFields::all(),
        });
        (scheme, ctx)
    }

    /// Evaluate a boolean expression against a populated context.
    pub fn check((scheme, ctx): &(Scheme, ExecutionContext<'static>), expr: &str) -> bool {
        scheme
            .parse(expr)
            .expect("expression should parse")
            .compile()
            .execute(ctx)
            .expect("filter should execute")
    }
}
