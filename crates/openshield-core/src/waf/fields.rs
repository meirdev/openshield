//! Setting field values on a request's execution context.

use std::collections::{HashMap, HashSet};

use wirefilter_engine::{
    Bytes as WfBytes, ExecutionContext, LhsValue, Scheme, TypedArray, TypedMap,
};

/// The fields the configuration reads. Filling a field costs a copy of its
/// value, so the ones nothing reads are left unset.
#[derive(Debug, Clone, Default)]
pub struct UsedFields {
    all: bool,
    names: HashSet<String>,
}

impl UsedFields {
    /// Treat every field as used.
    pub fn all() -> Self {
        Self {
            all: true,
            names: HashSet::new(),
        }
    }

    pub fn extend(&mut self, names: impl IntoIterator<Item = String>) {
        self.names.extend(names);
    }

    pub fn contains(&self, name: &str) -> bool {
        self.all || self.names.contains(name)
    }

    /// Whether any field whose name starts with `prefix` is used.
    pub fn any_under(&self, prefix: &str) -> bool {
        self.all || self.names.iter().any(|n| n.starts_with(prefix))
    }
}

/// Writes field values, skipping fields the configuration does not use.
pub struct FieldWriter<'a> {
    pub ctx: &'a mut ExecutionContext<'static>,
    pub scheme: &'a Scheme,
    pub used: &'a UsedFields,
}

impl FieldWriter<'_> {
    /// Set `name` to `value()`, which only runs if the field is used.
    pub fn set<V: Into<LhsValue<'static>>>(&mut self, name: &str, value: impl FnOnce() -> V) {
        if self.used.contains(name) {
            self.always(name, value());
        }
    }

    /// Set `name` even if no expression names it: for fields read by
    /// compiled functions.
    pub fn always(&mut self, name: &str, value: impl Into<LhsValue<'static>>) {
        let set = self.ctx.set_field_value_from_name(name, value);
        debug_assert!(set.is_ok(), "field '{name}': {set:?}");
    }

    pub fn bytes(&mut self, name: &str, value: impl AsRef<[u8]>) {
        self.set(name, || LhsValue::Bytes(value.as_ref().to_vec().into()));
    }

    pub fn int(&mut self, name: &str, value: i64) {
        self.set(name, || LhsValue::Int(value));
    }

    pub fn bool(&mut self, name: &str, value: bool) {
        self.set(name, || LhsValue::Bool(value));
    }

    /// Set the three fields describing name-value pairs: `map`, name to
    /// list of values; `names`, without repetition; and `values`.
    pub fn pairs<K: AsRef<[u8]>, V: AsRef<[u8]>>(
        &mut self,
        [map, names, values]: [&str; 3],
        pairs: &[(K, V)],
    ) {
        self.set(map, || {
            map_of_arrays(pairs.iter().map(|(name, value)| (name, value)))
        });
        self.set(names, || {
            let mut seen = HashSet::new();
            array(
                pairs
                    .iter()
                    .map(|(name, _)| name.as_ref().to_vec())
                    .filter(|name| seen.insert(name.clone())),
            )
        });
        self.set(values, || {
            array(pairs.iter().map(|(_, value)| value.as_ref().to_vec()))
        });
    }
}

pub fn array(
    items: impl IntoIterator<Item = impl Into<Vec<u8>>>,
) -> TypedArray<'static, WfBytes<'static>> {
    TypedArray::from_iter(items.into_iter().map(|item| WfBytes::from(item.into())))
}

pub fn map_of_arrays<K: AsRef<[u8]>, V: AsRef<[u8]>>(
    pairs: impl IntoIterator<Item = (K, V)>,
) -> TypedMap<'static, TypedArray<'static, WfBytes<'static>>> {
    let mut groups: HashMap<Vec<u8>, Vec<Vec<u8>>> = HashMap::new();
    for (name, value) in pairs {
        let value = value.as_ref().to_vec();
        match groups.get_mut(name.as_ref()) {
            Some(values) => values.push(value),
            None => {
                groups.insert(name.as_ref().to_vec(), vec![value]);
            }
        }
    }
    let mut map = TypedMap::new();
    for (name, values) in groups {
        map.insert(WfBytes::from(name), array(values));
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waf::scheme;

    #[test]
    fn unused_fields_are_not_built() {
        let scheme = scheme::build(&[]);
        let mut ctx = scheme::new_context(&scheme);
        let mut used = UsedFields::default();
        used.extend(["http.host".to_string()]);
        let mut fields = FieldWriter {
            ctx: &mut ctx,
            scheme: &scheme,
            used: &used,
        };
        fields.bytes("http.host", "h");
        fields.set("http.cookie", || -> LhsValue<'static> {
            unreachable!("not used")
        });

        let get = |name| ctx.get_field_value(scheme.get_field(name).unwrap());
        assert!(get("http.host").is_some());
        assert!(get("http.cookie").is_none());
    }

    #[test]
    fn prefixes_match_field_groups() {
        let mut used = UsedFields::default();
        used.extend(["ip.src".to_string(), "http.host".to_string()]);
        assert!(!used.any_under("ip.src."));
        used.extend(["ip.src.country".to_string()]);
        assert!(used.any_under("ip.src."));
        assert!(UsedFields::all().any_under("anything"));
    }
}
