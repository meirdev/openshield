use regex::bytes::Regex;
use wirefilter_engine::{
    BytesExpr, ExpectedType, FunctionArgs, FunctionDefinition, FunctionDefinitionContext,
    FunctionParam, FunctionParamError, GetType, LhsValue, LiteralValue, Map, ParserSettings, Type,
    TypeMismatchError,
};

#[derive(Debug)]
pub struct LenFunction;

impl FunctionDefinition for LenFunction {
    fn check_param(
        &self,
        _: &ParserSettings,
        _params: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        next_param: &FunctionParam<'_>,
        _: Option<&mut FunctionDefinitionContext>,
    ) -> Result<(), FunctionParamError> {
        next_param.expect_val_type(
            [ExpectedType::Type(Type::Bytes), ExpectedType::Array]
                .iter()
                .cloned(),
        )
    }

    fn return_type(
        &self,
        _: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<&FunctionDefinitionContext>,
    ) -> Type {
        Type::Int
    }

    fn arg_count(&self) -> (usize, Option<usize>) {
        (1, Some(0))
    }

    fn compile(
        &self,
        _: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<FunctionDefinitionContext>,
    ) -> Box<dyn for<'i, 'a> Fn(FunctionArgs<'i, 'a>) -> Option<LhsValue<'a>> + Sync + Send + 'static>
    {
        Box::new(|args| match args.next()?.ok()? {
            LhsValue::Bytes(b) => Some(LhsValue::Int(b.len() as i64)),
            LhsValue::Array(a) => Some(LhsValue::Int(a.len() as i64)),
            _ => None,
        })
    }
}

/// `has_key(map, key)`: whether `key` is present in the map. The key may be
/// a literal or a string expression.
#[derive(Debug)]
pub struct HasKeyFunction;

impl FunctionDefinition for HasKeyFunction {
    fn check_param(
        &self,
        _: &ParserSettings,
        params: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        next_param: &FunctionParam<'_>,
        _: Option<&mut FunctionDefinitionContext>,
    ) -> Result<(), FunctionParamError> {
        match params.len() {
            0 => next_param.expect_val_type([ExpectedType::Map].into_iter()),
            _ => next_param.expect_val_type([ExpectedType::Type(Type::Bytes)].into_iter()),
        }
    }

    fn return_type(
        &self,
        _: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<&FunctionDefinitionContext>,
    ) -> Type {
        Type::Bool
    }

    fn arg_count(&self) -> (usize, Option<usize>) {
        (2, Some(0))
    }

    fn compile(
        &self,
        _: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<FunctionDefinitionContext>,
    ) -> Box<dyn for<'i, 'a> Fn(FunctionArgs<'i, 'a>) -> Option<LhsValue<'a>> + Sync + Send + 'static>
    {
        Box::new(|args| {
            let LhsValue::Map(map) = args.next()?.ok()? else {
                return None;
            };
            let LhsValue::Bytes(key) = args.next()?.ok()? else {
                return None;
            };
            Some(LhsValue::Bool(map.get(&key).is_some()))
        })
    }
}

/// `has_value(collection, value)`: whether `value` occurs in the map or
/// array, looking through nested arrays (a header map holds an array of
/// values per name). `value` must have the collection's element type; it
/// may be a literal or an expression.
#[derive(Debug)]
pub struct HasValueFunction;

/// The innermost element type of a map or array type.
fn element_type(mut ty: Type) -> Type {
    while let Some(inner) = ty.next() {
        ty = inner;
    }
    ty
}

fn contains(value: &LhsValue<'_>, needle: &LhsValue<'_>) -> bool {
    match value {
        LhsValue::Array(array) => array.iter().any(|v| contains(v, needle)),
        LhsValue::Map(map) => map.iter().any(|(_, v)| contains(v, needle)),
        other => other == needle,
    }
}

impl FunctionDefinition for HasValueFunction {
    fn check_param(
        &self,
        _: &ParserSettings,
        params: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        next_param: &FunctionParam<'_>,
        _: Option<&mut FunctionDefinitionContext>,
    ) -> Result<(), FunctionParamError> {
        match params.next() {
            None => {
                next_param.expect_val_type([ExpectedType::Map, ExpectedType::Array].into_iter())
            }
            Some(collection) => next_param.expect_val_type(
                [ExpectedType::Type(element_type(collection.get_type()))].into_iter(),
            ),
        }
    }

    fn return_type(
        &self,
        _: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<&FunctionDefinitionContext>,
    ) -> Type {
        Type::Bool
    }

    fn arg_count(&self) -> (usize, Option<usize>) {
        (2, Some(0))
    }

    fn compile(
        &self,
        _: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<FunctionDefinitionContext>,
    ) -> Box<dyn for<'i, 'a> Fn(FunctionArgs<'i, 'a>) -> Option<LhsValue<'a>> + Sync + Send + 'static>
    {
        Box::new(|args| {
            let collection = args.next()?.ok()?;
            let needle = args.next()?.ok()?;
            Some(LhsValue::Bool(contains(&collection, &needle)))
        })
    }
}

#[derive(Debug)]
pub struct ExceptFunction {
    patterns: bool,
}

impl ExceptFunction {
    pub fn exact() -> Self {
        Self { patterns: false }
    }

    pub fn matching() -> Self {
        Self { patterns: true }
    }
}

#[derive(Clone)]
enum KeyMatcher {
    Exact(Vec<u8>),
    Pattern(Regex),
}

impl KeyMatcher {
    fn parse(literal: &[u8], pattern: bool) -> Result<Self, String> {
        if pattern {
            let pattern =
                std::str::from_utf8(literal).map_err(|_| "key pattern is not UTF-8".to_string())?;
            Regex::new(pattern)
                .map(Self::Pattern)
                .map_err(|e| format!("invalid key pattern {pattern:?}: {e}"))
        } else {
            Ok(Self::Exact(literal.to_vec()))
        }
    }

    fn matches(&self, key: &[u8]) -> bool {
        match self {
            Self::Exact(k) => k == key,
            Self::Pattern(re) => re.is_match(key),
        }
    }
}

impl FunctionDefinition for ExceptFunction {
    fn check_param(
        &self,
        _: &ParserSettings,
        params: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        next_param: &FunctionParam<'_>,
        _: Option<&mut FunctionDefinitionContext>,
    ) -> Result<(), FunctionParamError> {
        match params.len() {
            0 => next_param.expect_val_type([ExpectedType::Map].into_iter()),
            _ => next_param.expect_const_value::<&BytesExpr, _>(|key| {
                KeyMatcher::parse(key, self.patterns).map(|_| ())
            }),
        }
    }

    fn return_type(
        &self,
        params: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<&FunctionDefinitionContext>,
    ) -> Type {
        params
            .next()
            .map(|p| p.get_type())
            .unwrap_or(Type::Map(Type::Array(Type::Bytes.into()).into()))
    }

    fn arg_count(&self) -> (usize, Option<usize>) {
        (2, None)
    }

    fn compile(
        &self,
        params: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<FunctionDefinitionContext>,
    ) -> Box<dyn for<'i, 'a> Fn(FunctionArgs<'i, 'a>) -> Option<LhsValue<'a>> + Sync + Send + 'static>
    {
        let _map = params.next();
        let patterns = self.patterns;
        let excluded: Vec<KeyMatcher> = params
            .filter_map(|p| match p {
                FunctionParam::Constant(LiteralValue::Bytes(b)) => {
                    KeyMatcher::parse(b, patterns).ok()
                }
                _ => None,
            })
            .collect();
        Box::new(move |args| {
            let LhsValue::Map(map) = args.next()?.ok()? else {
                return None;
            };
            let value_type = map.value_type();
            let kept = map
                .into_iter()
                .filter(|(key, _)| !excluded.iter().any(|m| m.matches(key)))
                .map(Ok::<_, TypeMismatchError>);
            Map::try_from_iter(value_type, kept).ok().map(LhsValue::Map)
        })
    }
}

#[derive(Debug)]
pub struct CoalesceFunction;

impl FunctionDefinition for CoalesceFunction {
    fn check_param(
        &self,
        _: &ParserSettings,
        params: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        next_param: &FunctionParam<'_>,
        _: Option<&mut FunctionDefinitionContext>,
    ) -> Result<(), FunctionParamError> {
        match params.next() {
            Some(first) => next_param.expect_val_type(std::iter::once(first.get_type().into())),
            None => Ok(()),
        }
    }

    fn return_type(
        &self,
        params: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<&FunctionDefinitionContext>,
    ) -> Type {
        params.next().unwrap().get_type()
    }

    fn arg_count(&self) -> (usize, Option<usize>) {
        (2, None)
    }

    fn compile(
        &self,
        _: &mut dyn ExactSizeIterator<Item = FunctionParam<'_>>,
        _: Option<FunctionDefinitionContext>,
    ) -> Box<dyn for<'i, 'a> Fn(FunctionArgs<'i, 'a>) -> Option<LhsValue<'a>> + Sync + Send + 'static>
    {
        // Arguments are evaluated as they are pulled, so those after the
        // first present one are never computed.
        Box::new(|args| args.flatten().next())
    }
}

pub fn starts_with_fn<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    let LhsValue::Bytes(input) = args.next()?.ok()? else {
        return None;
    };
    let LhsValue::Bytes(prefix) = args.next()?.ok()? else {
        return None;
    };
    Some(LhsValue::Bool(input.starts_with(&prefix)))
}

pub fn ends_with_fn<'a>(args: FunctionArgs<'_, 'a>) -> Option<LhsValue<'a>> {
    let LhsValue::Bytes(input) = args.next()?.ok()? else {
        return None;
    };
    let LhsValue::Bytes(suffix) = args.next()?.ok()? else {
        return None;
    };
    Some(LhsValue::Bool(input.ends_with(&suffix)))
}

#[cfg(test)]
mod tests {
    mod via_scheme {
        use crate::waf::functions::test_support::{eval_array, eval_bytes};

        #[test]
        fn len_returns_byte_count() {
            assert!(eval_bytes("len(http.host) == 5", "http.host", b"hello"));
        }

        #[test]
        fn len_counts_array_elements() {
            assert!(eval_array(
                "len(http.request.uri.args.values) == 3",
                "http.request.uri.args.values",
                &[b"a", b"b", b"c"]
            ));
        }
    }

    mod collections {
        use crate::waf::data::RequestData;
        use crate::waf::populate::request_fields;
        use crate::waf::populate::test_support::{check, context, empty_request, scheme};

        fn request() -> RequestData {
            let mut req = empty_request();
            req.path = "/".into();
            req.query = "X-My-Header=1&b=2".into();
            req.headers = vec![
                ("x-my-header".into(), "1".into()),
                ("accept".into(), "text/html".into()),
                ("accept".into(), "*/*".into()),
            ];
            req
        }

        fn eval(expr: &str) -> bool {
            let scheme = scheme();
            let mut ctx = context(&scheme);
            request_fields(&mut ctx, &scheme, &request());
            check(&scheme, &ctx, expr)
        }

        #[test]
        fn has_key_on_maps() {
            assert!(eval(r#"has_key(http.request.headers, "x-my-header")"#));
            assert!(eval(r#"has_key(http.request.headers, "accept")"#));
            assert!(!eval(r#"has_key(http.request.headers, "x-other")"#));
            // Header names are stored lowercased; the lookup is exact.
            assert!(!eval(r#"has_key(http.request.headers, "X-My-Header")"#));
            assert!(eval(r#"has_key(http.request.uri.args, "X-My-Header")"#));
        }

        #[test]
        fn has_key_with_a_dynamic_key() {
            assert!(eval(
                r#"has_key(http.request.headers, lower(http.request.uri.args.names[0]))"#
            ));
            assert!(!eval(
                r#"has_key(http.request.headers, http.request.uri.args.names[0])"#
            ));
        }

        #[test]
        fn coalesce_returns_the_first_present_argument() {
            assert!(eval(
                r#"coalesce(http.request.uri.args["missing"][0], "/") == "/""#
            ));
            assert!(eval(
                r#"coalesce(http.request.uri.args["b"][0], "/") == "2""#
            ));
            assert!(eval(
                r#"coalesce(http.request.headers["x-a"][0], http.request.uri.args["x"][0], http.request.headers["accept"][1]) == "*/*""#
            ));
            // Cloudflare's example: the path must equal `expected_path`,
            // or `/` when that argument is absent.
            assert!(eval(
                r#"http.request.uri.path eq coalesce(http.request.uri.args["expected_path"][0], "/")"#
            ));
            assert!(!eval(
                r#"http.request.uri.path eq coalesce(http.request.uri.args["b"][0], "/")"#
            ));
            // A function result that is missing falls through too.
            assert!(eval(
                r#"coalesce(lookup_json_integer(http.request.uri.query, "a"), 0) == 0"#
            ));
        }

        #[test]
        fn coalesce_is_missing_when_every_argument_is() {
            // Missing compares like a missing lookup: never equal, always
            // not-equal.
            let expr =
                r#"coalesce(http.request.headers["x-a"][0], http.request.headers["x-b"][0])"#;
            assert!(!eval(&format!(r#"{expr} == """#)));
            assert!(eval(&format!(r#"{expr} != """#)));
            assert!(eval(&format!(
                r#"coalesce({expr}, "default") == "default""#
            )));
        }

        #[test]
        fn coalesce_over_other_types() {
            assert!(eval(
                r#"coalesce(len(http.request.headers["x-a"][0]), 0) == 0"#
            ));
            assert!(eval(
                r#"len(coalesce(http.request.headers["x-a"], http.request.headers["accept"])) == 2"#
            ));
        }

        #[test]
        fn coalesce_needs_two_arguments_of_one_type() {
            let scheme = scheme();
            assert!(scheme.parse(r#"coalesce(http.host) == "a""#).is_err());
            assert!(scheme.parse(r#"coalesce(http.host, 1) == "a""#).is_err());
            assert!(
                scheme
                    .parse(
                        r#"len(coalesce(http.request.headers.names, http.request.uri.args)) == 1"#
                    )
                    .is_err()
            );
        }

        #[test]
        fn has_value_on_arrays() {
            assert!(eval(
                r#"has_value(http.request.headers.names, "x-my-header")"#
            ));
            assert!(eval(r#"has_value(http.request.headers.values, "*/*")"#));
            assert!(!eval(
                r#"has_value(http.request.headers.names, "X-My-Header")"#
            ));
            assert!(eval(r#"has_value(http.request.uri.args.values, "2")"#));
            assert!(eval(
                r#"has_value(http.request.headers.names, lower(http.request.uri.args.names[0]))"#
            ));
        }

        #[test]
        fn has_value_on_maps_looks_into_each_name_values() {
            assert!(eval(r#"has_value(http.request.headers, "text/html")"#));
            assert!(eval(r#"has_value(http.request.uri.args, "1")"#));
            assert!(!eval(r#"has_value(http.request.headers, "accept")"#));
        }

        #[test]
        fn value_must_match_the_element_type() {
            let scheme = scheme();
            assert!(
                scheme
                    .parse(r#"has_value(http.request.headers.names, 1)"#)
                    .is_err()
            );
            assert!(
                scheme
                    .parse(r#"has_key(http.request.headers.names, "x")"#)
                    .is_err()
            );
            assert!(scheme.parse(r#"has_key(http.request.headers, 1)"#).is_err());
        }

        #[test]
        fn except_drops_exact_keys() {
            assert!(eval(
                r#"has_key(except(http.request.headers, "accept"), "x-my-header")"#
            ));
            assert!(!eval(
                r#"has_key(except(http.request.headers, "accept"), "accept")"#
            ));
            assert!(!eval(
                r#"has_key(except(http.request.headers, "accept", "x-my-header"), "x-my-header")"#
            ));
            // The result is still a map: indexing and iteration work on it.
            assert!(eval(
                r#"except(http.request.headers, "accept")["x-my-header"][0] == "1""#
            ));
            assert!(eval(
                r#"all(except(http.request.headers, "accept")[*][*] == "1")"#
            ));
            assert!(!eval(r#"all(http.request.headers[*][*] == "1")"#));
        }

        #[test]
        fn except_matching_drops_keys_matching_a_pattern() {
            assert!(!eval(
                r#"has_key(except_matching(http.request.headers, "^x-"), "x-my-header")"#
            ));
            assert!(eval(
                r#"has_key(except_matching(http.request.headers, "^x-"), "accept")"#
            ));
            assert!(eval(
                r#"has_key(except_matching(http.request.headers, "^X-"), "x-my-header")"#
            ));
            assert!(!eval(
                r#"has_key(except_matching(http.request.headers, "(?i)^X-"), "x-my-header")"#
            ));
            assert!(!eval(
                r#"has_key(except_matching(http.request.headers, "^x-", "^acc"), "accept")"#
            ));
            // Exact and pattern exclusions nest, since both return the map.
            assert!(!eval(
                r#"has_key(except(except_matching(http.request.headers, "^x-"), "accept"), "accept")"#
            ));
            // `except` never treats a key as a pattern.
            assert!(eval(
                r#"has_key(except(http.request.headers, "/^x-/"), "x-my-header")"#
            ));
        }

        #[test]
        fn except_in_a_byte_range_rule() {
            // Every value is printable ASCII, so the range check passes.
            assert!(eval(
                r#"all(except(http.request.headers, "accept")[*][*] matches "^[\x20-\x7e]*$")"#
            ));
            // Only "accept" carries non-digits; excluding it leaves "1".
            assert!(eval(
                r#"all(except(http.request.headers, "accept")[*][*] matches "^[0-9]*$")"#
            ));
            assert!(!eval(
                r#"all(http.request.headers[*][*] matches "^[0-9]*$")"#
            ));
        }

        #[test]
        fn except_rejects_bad_arguments() {
            let scheme = scheme();
            assert!(
                scheme
                    .parse(r#"has_key(except(http.request.headers), "a")"#)
                    .is_err()
            );
            assert!(
                scheme
                    .parse(r#"has_key(except(http.request.headers.names, "a"), "a")"#)
                    .is_err()
            );
            assert!(
                scheme
                    .parse(r#"has_key(except(http.request.headers, http.host), "a")"#)
                    .is_err()
            );
            let err = scheme
                .parse(r#"has_key(except_matching(http.request.headers, "["), "a")"#)
                .unwrap_err()
                .to_string();
            assert!(err.contains("invalid key pattern"), "{err}");
        }
    }
}
