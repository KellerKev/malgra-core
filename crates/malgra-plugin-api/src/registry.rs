//! Provider registry + routing context. Mirrors wolfgang's `ProviderRegistration`/`ProviderRegistry`
//! (name + `matches` predicate + priority + `available` guard + a default), but resolved at build time:
//! each provider crate exposes a `register(&mut ProviderRegistry)` the binary calls, with the optional
//! out-of-tree providers behind cargo features.

use crate::{BackendProvider, ProviderConfig};
use serde_json::Value;

/// Inputs used to pick a provider for a given backend configuration / request.
pub struct RouteContext<'a> {
    /// The configured backend `type` string, e.g. `"openai"` / `"anthropic"`.
    pub config_type: &'a str,
    /// The raw client request (for capability probes, if a provider needs them).
    pub request: &'a Value,
    /// True when the operator overrode the base_url to a generic endpoint.
    pub is_custom: bool,
}

/// A single provider's registration. `factory` builds the provider from its config table.
pub struct ProviderRegistration {
    pub name: &'static str,
    pub factory: Box<dyn Fn(&ProviderConfig) -> Box<dyn BackendProvider> + Send + Sync>,
    pub matches: Box<dyn Fn(&RouteContext) -> bool + Send + Sync>,
    pub priority: i32,
    pub available: Box<dyn Fn() -> bool + Send + Sync>,
    pub is_default: bool,
}

/// Holds all compiled-in provider registrations and selects one per route.
#[derive(Default)]
pub struct ProviderRegistry {
    regs: Vec<ProviderRegistration>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, reg: ProviderRegistration) {
        self.regs.push(reg);
    }

    /// The highest-priority available registration whose `matches` predicate holds; else the default.
    pub fn select(&self, ctx: &RouteContext) -> Option<&ProviderRegistration> {
        self.regs
            .iter()
            .filter(|r| (r.available)() && (r.matches)(ctx))
            .max_by_key(|r| r.priority)
            .or_else(|| self.regs.iter().find(|r| r.is_default))
    }

    /// Whether any registration claims the given config `type` (used for clean startup errors).
    pub fn has_type(&self, config_type: &str) -> bool {
        let probe = Value::Null;
        let ctx = RouteContext { config_type, request: &probe, is_custom: false };
        self.regs.iter().any(|r| (r.available)() && (r.matches)(&ctx))
    }
}
