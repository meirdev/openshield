use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wirefilter_engine::{LhsValue, ListDefinition, ListMatcher, Type};

#[derive(Debug)]
pub struct AsnListDefinition;

impl ListDefinition for AsnListDefinition {
    fn deserialize_matcher<'de>(
        &self,
        _ty: Type,
        deserializer: &mut dyn erased_serde::Deserializer<'de>,
    ) -> Result<Box<dyn ListMatcher>, erased_serde::Error> {
        let matcher = erased_serde::deserialize::<AsnListMatcher>(deserializer)?;
        Ok(Box::new(matcher))
    }

    fn new_matcher(&self) -> Box<dyn ListMatcher> {
        Box::new(AsnListMatcher::default())
    }
}

/// Autonomous system number lists by name, matched against integer fields
/// such as `ip.src.asnum`. Shared behind an `Arc` like the IP lists.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AsnListMatcher {
    lists: Arc<BTreeMap<String, BTreeSet<u32>>>,
}

impl AsnListMatcher {
    pub fn new(lists: BTreeMap<String, BTreeSet<u32>>) -> Self {
        Self {
            lists: Arc::new(lists),
        }
    }
}

impl Serialize for AsnListMatcher {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.lists.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AsnListMatcher {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::new(BTreeMap::deserialize(deserializer)?))
    }
}

impl ListMatcher for AsnListMatcher {
    fn match_value(&self, list_name: &str, val: &LhsValue<'_>) -> bool {
        let LhsValue::Int(n) = *val else {
            return false;
        };
        let Ok(asn) = u32::try_from(n) else {
            return false;
        };
        self.lists
            .get(list_name)
            .is_some_and(|set| set.contains(&asn))
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}
