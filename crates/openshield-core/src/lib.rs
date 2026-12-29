//! OpenShield WAF engine.
//!
//! Server-agnostic core: configuration, rule compilation and per-phase
//! evaluation. A host (such as `openshield-pingora`) builds a [`Waf`] from
//! the config, starts a [`Transaction`] per request, passes it the request
//! and response as they arrive, and acts on the verdicts it returns.
//! Requests and responses are described with the types of the [`http`]
//! crate.

mod compiler;
pub mod config;
mod firewall;
pub mod geoip;
pub mod logging;
mod request;
mod transaction;
// The engine's internals, public only for the benchmarks.
#[doc(hidden)]
pub mod waf;

pub use bytes::Bytes;
pub use firewall::{BodySettings, Waf, WafBuilder};
pub use http;
pub use request::Connection;
pub use transaction::{BodyVerdict, Intervention, Transaction, TransactionSummary, Verdict};
pub use waf::lists::parse_network;
pub use waf::ratelimit::{Limits, MemoryStore, RateLimitKey, RateLimitStore};
