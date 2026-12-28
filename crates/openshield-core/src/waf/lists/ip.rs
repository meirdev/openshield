use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use ip_network::IpNetwork;
use ip_network_table::IpNetworkTable;
use serde::{Deserialize, Serialize};
use wirefilter_engine::{LhsValue, ListDefinition, ListMatcher, Type};

/// Parse a list item: a CIDR, or a bare address meaning just that address.
pub fn parse_network(s: &str) -> Result<IpNetwork, String> {
    let parsed = match s.parse::<IpAddr>() {
        Ok(addr) => {
            let prefix = if addr.is_ipv4() { 32 } else { 128 };
            IpNetwork::new(addr, prefix).map_err(|e| e.to_string())
        }
        Err(_) => s.parse::<IpNetwork>().map_err(|e| e.to_string()),
    };
    parsed.map_err(|e| format!("invalid IP or CIDR '{s}': {e}"))
}

#[derive(Debug)]
pub struct IpListDefinition;

impl ListDefinition for IpListDefinition {
    fn deserialize_matcher<'de>(
        &self,
        _ty: Type,
        deserializer: &mut dyn erased_serde::Deserializer<'de>,
    ) -> Result<Box<dyn ListMatcher>, erased_serde::Error> {
        let matcher = erased_serde::deserialize::<IpListMatcher>(deserializer)?;
        Ok(Box::new(matcher))
    }

    fn new_matcher(&self) -> Box<dyn ListMatcher> {
        Box::new(IpListMatcher::default())
    }
}

/// IP lists by name. The tables sit behind an `Arc`, so installing the
/// matcher in a request's context does not copy them.
#[derive(Clone, Default)]
pub struct IpListMatcher {
    /// The networks as configured, for comparison and serialization.
    spec: Arc<BTreeMap<String, BTreeSet<IpNetwork>>>,
    tables: Arc<BTreeMap<String, IpNetworkTable<()>>>,
}

impl IpListMatcher {
    pub fn new(lists: BTreeMap<String, BTreeSet<IpNetwork>>) -> Self {
        let tables = lists
            .iter()
            .map(|(name, networks)| {
                let mut table = IpNetworkTable::new();
                for network in networks {
                    table.insert(*network, ());
                }
                (name.clone(), table)
            })
            .collect();
        Self {
            spec: Arc::new(lists),
            tables: Arc::new(tables),
        }
    }
}

impl std::fmt::Debug for IpListMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpListMatcher")
            .field("lists", &self.spec)
            .finish()
    }
}

impl PartialEq for IpListMatcher {
    fn eq(&self, other: &Self) -> bool {
        self.spec == other.spec
    }
}

impl Serialize for IpListMatcher {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let as_strings: BTreeMap<&str, Vec<String>> = self
            .spec
            .iter()
            .map(|(name, networks)| {
                (
                    name.as_str(),
                    networks.iter().map(|n| n.to_string()).collect(),
                )
            })
            .collect();
        as_strings.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for IpListMatcher {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = BTreeMap::<String, Vec<String>>::deserialize(deserializer)?;
        let lists = raw
            .into_iter()
            .map(|(name, items)| {
                let networks = items
                    .iter()
                    .map(|s| parse_network(s))
                    .collect::<Result<_, _>>()?;
                Ok((name, networks))
            })
            .collect::<Result<_, String>>()
            .map_err(serde::de::Error::custom)?;
        Ok(Self::new(lists))
    }
}

impl ListMatcher for IpListMatcher {
    fn match_value(&self, list_name: &str, val: &LhsValue<'_>) -> bool {
        let Some(table) = self.tables.get(list_name) else {
            return false;
        };
        let LhsValue::Ip(ip) = *val else {
            return false;
        };
        table.longest_match(ip).is_some()
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::parse_network;

    #[test]
    fn items_are_addresses_or_cidrs() {
        assert_eq!(
            parse_network("198.51.100.7").unwrap().to_string(),
            "198.51.100.7/32"
        );
        assert_eq!(
            parse_network("2001:db8::1").unwrap().to_string(),
            "2001:db8::1/128"
        );
        assert_eq!(
            parse_network("203.0.113.0/24").unwrap().to_string(),
            "203.0.113.0/24"
        );
        assert!(parse_network("10.0.0.1/8").is_err(), "host bits set");
        assert!(parse_network("not-an-ip").is_err());
    }
}
