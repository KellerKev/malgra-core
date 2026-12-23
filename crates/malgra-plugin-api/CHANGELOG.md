# Changelog — malgra-plugin-api

All notable changes to the plugin API are documented here. From `1.0.0` this crate follows
[semantic versioning](https://semver.org): a breaking change to any public trait or type bumps the major.

## 1.0.0

First stable release of the plugin contract.

- `BackendProvider` — inference provider trait (`name`, `upstream_dialect`, `map_model`, `default_model`,
  `base_url`, `upstream_headers`, `build_request`, `parse_response`, `stream_translator`).
- `FrontendAdapter` — client-dialect adapter (`routes`, `to_pivot`, `from_pivot`, `stream_translator`,
  `policy_block`).
- `SseTranslator` — per-stream SSE frame translator (`push`, `finish`).
- `Guardrail` + `Verdict` — forward-looking pre/post hook surface (not yet wired into the hot path).
- Types: `Dialect`, `PivotRequest`, `UpstreamRequest`, `ProviderConfig`, `BackendSpec`, `ExternalProvider`.
- `registry`: `ProviderRegistry`, `ProviderRegistration`, `RouteContext`.

The pivot format is the OpenAI chat-completions JSON (`serde_json::Value`).
