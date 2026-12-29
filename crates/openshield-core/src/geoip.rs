use std::net::IpAddr;

use maxminddb::{Reader, geoip2};

/// Where a client is and which network it is on: the `ip.src.*` fields.
#[derive(Debug, Clone, Default)]
pub struct Geo {
    pub asn: Option<u32>,
    pub is_in_european_union: bool,
    pub city: Option<String>,
    pub continent: Option<String>,
    pub country: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub metro_code: Option<u16>,
    pub postal_code: Option<String>,
    pub region: Option<String>,
    pub region_code: Option<String>,
    pub timezone: Option<String>,
}

pub struct GeoIp {
    city_reader: Reader<Vec<u8>>,
    asn_reader: Reader<Vec<u8>>,
}

impl GeoIp {
    pub fn open(
        city_path: impl AsRef<std::path::Path>,
        asn_path: impl AsRef<std::path::Path>,
    ) -> Result<Self, maxminddb::MaxMindDbError> {
        let city_reader = Reader::open_readfile(city_path)?;
        let asn_reader = Reader::open_readfile(asn_path)?;

        Ok(Self {
            city_reader,
            asn_reader,
        })
    }

    pub fn lookup(&self, ip: IpAddr) -> Geo {
        let mut geo = Geo::default();

        if let Ok(lookup) = self.asn_reader.lookup(ip)
            && let Ok(Some(asn)) = lookup.decode::<geoip2::Asn>()
        {
            geo.asn = asn.autonomous_system_number;
        }

        if let Ok(lookup) = self.city_reader.lookup(ip)
            && let Ok(Some(city)) = lookup.decode::<geoip2::City>()
        {
            geo.city = city.city.names.english.map(String::from);
            geo.continent = city.continent.code.map(String::from);
            geo.country = city.country.iso_code.map(String::from);
            geo.is_in_european_union =
                is_in_european_union(city.country.iso_code, city.country.is_in_european_union);
            geo.lat = city.location.latitude;
            geo.lon = city.location.longitude;
            geo.metro_code = city.location.metro_code;
            geo.timezone = city.location.time_zone.map(String::from);
            geo.postal_code = city.postal.code.map(String::from);

            if let Some(first) = city.subdivisions.first() {
                geo.region = first.names.english.map(String::from);
                geo.region_code = first.iso_code.map(String::from);
            }
        }

        geo
    }
}

/// Country and territory codes that count as the European Union
pub const EU_COUNTRY_CODES: &[&str] = &[
    "AT", "AX", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GF", "GP", "GR", "HR",
    "HU", "IE", "IT", "LT", "LU", "LV", "MF", "MQ", "MT", "NL", "PL", "PT", "RE", "RO", "SE", "SI",
    "SK", "YT",
];

pub fn is_in_european_union(iso_code: Option<&str>, maxmind_flag: Option<bool>) -> bool {
    maxmind_flag.unwrap_or(false) || iso_code.is_some_and(|code| EU_COUNTRY_CODES.contains(&code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_states_and_outermost_regions_are_eu() {
        assert!(is_in_european_union(Some("DE"), Some(true)));
        assert!(is_in_european_union(Some("DE"), None));
        assert!(is_in_european_union(Some("RE"), Some(false)));
        assert!(is_in_european_union(Some("YT"), None));
    }

    #[test]
    fn others_are_not() {
        assert!(!is_in_european_union(Some("GB"), Some(false)));
        assert!(!is_in_european_union(Some("CH"), None));
        assert!(!is_in_european_union(Some("US"), None));
        assert!(!is_in_european_union(None, None));
    }

    #[test]
    fn maxmind_flag_wins_even_for_unlisted_codes() {
        assert!(is_in_european_union(Some("XX"), Some(true)));
    }
}
