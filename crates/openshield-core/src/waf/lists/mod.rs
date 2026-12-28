mod asn;
mod ip;

use std::collections::BTreeMap;

use log::info;
use wirefilter_engine::{ExecutionContext, Scheme, Type};

pub use self::asn::{AsnListDefinition, AsnListMatcher};
pub use self::ip::{IpListDefinition, IpListMatcher, parse_network};
use crate::config::{ListConfig, ListItems};

/// The configured lists, compiled once and shared by every request.
#[derive(Debug, Clone, Default)]
pub struct Lists {
    ip: IpListMatcher,
    asn: AsnListMatcher,
}

impl Lists {
    pub fn from_config(lists: &[ListConfig]) -> Result<Self, String> {
        let mut ip = BTreeMap::new();
        let mut asn = BTreeMap::new();
        for list in lists {
            match &list.items {
                ListItems::Ip(items) => {
                    let networks = items
                        .iter()
                        .map(|item| parse_network(&item.ip))
                        .collect::<Result<_, _>>()
                        .map_err(|e| format!("list '{}': {e}", list.name))?;
                    info!("IP list '{}': {} entries", list.name, items.len());
                    ip.insert(list.name.clone(), networks);
                }
                ListItems::Asn(items) => {
                    info!("ASN list '{}': {} entries", list.name, items.len());
                    asn.insert(list.name.clone(), items.iter().map(|i| i.asn).collect());
                }
            }
        }
        Ok(Self {
            ip: IpListMatcher::new(ip),
            asn: AsnListMatcher::new(asn),
        })
    }

    /// Make the lists available to `ctx`. The matchers share their data
    /// behind an `Arc`, so this is cheap enough to do per request.
    pub fn install(&self, ctx: &mut ExecutionContext<'_>, scheme: &Scheme) {
        if let Some(list_ref) = scheme.get_list(&Type::Ip) {
            *ctx.get_list_matcher_mut(list_ref)
                .as_any_mut()
                .downcast_mut::<IpListMatcher>()
                .unwrap() = self.ip.clone();
        }
        if let Some(list_ref) = scheme.get_list(&Type::Int) {
            *ctx.get_list_matcher_mut(list_ref)
                .as_any_mut()
                .downcast_mut::<AsnListMatcher>()
                .unwrap() = self.asn.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waf::scheme;

    fn lists(yaml: &str) -> Lists {
        let cfg: Vec<ListConfig> = serde_saphyr::from_str(yaml).unwrap();
        Lists::from_config(&cfg).unwrap()
    }

    /// Compiles `expr` against the real scheme, installs `lists` the way a
    /// transaction does, sets the client address and its ASN, and returns
    /// the filter result.
    fn eval(lists: &Lists, ip: &str, asn: i64, expr: &str) -> bool {
        let sch = scheme::build(&[]);
        let mut ctx = scheme::new_context(&sch);
        lists.install(&mut ctx, &sch);
        let ip: std::net::IpAddr = ip.parse().unwrap();
        ctx.set_field_value(sch.get_field("ip.src").unwrap(), ip)
            .unwrap();
        ctx.set_field_value(sch.get_field("ip.src.asnum").unwrap(), asn)
            .unwrap();
        sch.parse(expr).unwrap().compile().execute(&ctx).unwrap()
    }

    const LISTS: &str = r#"
- name: office
  kind: ip
  items:
    - { ip: 203.0.113.0/24, comment: HQ }
    - { ip: 198.51.100.7 }
    - { ip: "2001:db8::/32" }
- name: hosting
  kind: asn
  items:
    - { asn: 64496, comment: example hosting }
    - { asn: 64511 }
"#;

    #[test]
    fn ip_lists_match_addresses_and_cidrs() {
        let l = lists(LISTS);
        assert!(eval(&l, "203.0.113.9", 0, "ip.src in $office"));
        assert!(eval(&l, "198.51.100.7", 0, "ip.src in $office"));
        assert!(!eval(&l, "198.51.100.8", 0, "ip.src in $office"));
        assert!(eval(&l, "2001:db8::5", 0, "ip.src in $office"));
    }

    #[test]
    fn asn_lists_match_the_client_asn() {
        let l = lists(LISTS);
        assert!(eval(&l, "192.0.2.1", 64496, "ip.src.asnum in $hosting"));
        assert!(eval(&l, "192.0.2.1", 64511, "ip.src.asnum in $hosting"));
        assert!(!eval(&l, "192.0.2.1", 64497, "ip.src.asnum in $hosting"));
    }

    #[test]
    fn invalid_ip_item_is_an_error() {
        let cfg: Vec<ListConfig> =
            serde_saphyr::from_str("- {name: bad, kind: ip, items: [{ip: 10.0.0.1/8}]}").unwrap();
        let err = Lists::from_config(&cfg).unwrap_err();
        assert!(
            err.starts_with("list 'bad': invalid IP or CIDR '10.0.0.1/8'"),
            "{err}"
        );
    }
}
