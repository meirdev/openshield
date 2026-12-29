use serde_json::{Map, Value};
use wirefilter_engine::{
    ExecutionContext, Field, FilterAst, FilterValueAst, LhsValue, Scheme, Visitor,
};

use super::scheme::CONSTANTS;

#[derive(Default)]
struct FieldCollector {
    fields: Vec<String>,
}

impl<'a> Visitor<'a> for FieldCollector {
    fn visit_field(&mut self, f: &'a Field) {
        let name = f.name();
        if CONSTANTS.iter().any(|(c, _)| *c == name) {
            return;
        }
        if !self.fields.iter().any(|x| x == name) {
            self.fields.push(name.to_string());
        }
    }
}

pub fn referenced_fields(ast: &FilterAst) -> Vec<String> {
    let mut collector = FieldCollector::default();
    ast.walk(&mut collector);
    collector.fields
}

/// [`referenced_fields`] for an expression that yields a value.
pub fn value_fields(ast: &FilterValueAst) -> Vec<String> {
    let mut collector = FieldCollector::default();
    ast.walk(&mut collector);
    collector.fields
}

pub fn capture(
    scheme: &Scheme,
    ctx: &ExecutionContext<'_>,
    field_names: &[String],
) -> Map<String, Value> {
    let mut out = Map::new();
    for name in field_names {
        let Ok(field) = scheme.get_field(name) else {
            continue;
        };
        let Some(value) = ctx.get_field_value(field) else {
            continue;
        };
        out.insert(name.clone(), to_json(value));
    }
    out
}

/// `value` as readable JSON: bytes that are not UTF-8 are replaced rather
/// than written as lists of numbers.
pub fn to_json(value: &LhsValue<'_>) -> Value {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    match value {
        LhsValue::Ip(ip) => Value::String(ip.to_string()),
        LhsValue::Bytes(bytes) => Value::String(text(bytes)),
        LhsValue::Int(n) => Value::from(*n),
        LhsValue::Bool(b) => Value::Bool(*b),
        LhsValue::Array(items) => items.iter().map(to_json).collect(),
        LhsValue::Map(map) => map
            .iter()
            .map(|(name, value)| (text(name), to_json(value)))
            .collect(),
    }
}
