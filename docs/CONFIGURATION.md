# Configuration

`malgra-core <config.toml>` reads one TOML file; `malgra-core init <dir>` writes one to start from,
`examples/malgra-core.example.toml` uses a real model, and docs/QUICKSTART.md sets up policies,
local and provider models, private turns and HTTPS. Core is reached one of two ways, and the
file configures exactly one:

- `[http]`: Core answers chat requests itself. This is the way to try it. The masking and the
  policy rules are configured here, in `[pii]` and `[policy]`.
- `[core]`: a gateway in front of Core talks to it over a Unix socket (docs/PROTOCOL.md). The
  gateway sends the masking and the policy with each request.

Without `[attestation]` Core signs nothing; without `[audit]` it keeps no ledger.

Core does not start on a setting it does not know, and names it: a misspelt
`require_attestation` would otherwise be ignored, and Core would run with less than was asked for.

## `[http]`: Core answers HTTP

| Key | Default | Meaning |
|---|---|---|
| `listen` | `"127.0.0.1:8484"` | the address to listen on. Without `[http.keys]` Core refuses any address but loopback, with TLS or without. Beyond loopback, use TLS (`tls_cert` and `tls_key`, or a TLS proxy in front), since API keys travel in each request |
| `tls_cert` | none | serve HTTPS with this certificate chain (PEM: the certificate, then any intermediates); set with `tls_key`. Neither: plain HTTP. See "TLS" below |
| `tls_key` | none | the certificate's private key (PEM: PKCS #8, PKCS #1 or SEC 1). Core refuses a key file that group or other users may read |
| `demo` | `false` | serve the stand-in model at `/demo/v1`, for trying Core without a model. It answers anyone and prints what it receives, so Core refuses it on any address but loopback; Core reaches it over plain HTTP, so it refuses it with TLS too |
| `require_attestation` | `false` | refuse a request without a request attestation (`attestation_missing`); part of the policy document |
| `audience` | `[]` | the `aud` values an attestation may name; empty: `aud` is not checked |
| `attestation_max_lifetime_secs` | `120` | the longest `exp - iat` an attestation may have (what OAA recommends at most); the policy document states it as `attestation_max_age_secs`, since an attestation older than that has expired |
| `private_from` | `"confidential"` | the `privacy` level from which an attested turn counts as private (`public`, `internal`, `confidential`, `restricted`); `private: true` always does. Part of the policy document |
| `attestation_max_score` | none | refuse an attestation whose checks report a `score` above this; the policy document states it as `attestation_guard_max_score` (1 when unset) |
| `serve_ledger` | `false` | serve the whole ledger at `GET /v1/ledger` |
| `earlier_header_names` | `true` | send each header under its earlier `X-Malgra-` name as well as its `OAA-` name (see "Header names" below); set `false` once every client reads the `OAA-` names |

| Route | |
|---|---|
| `POST /v1/chat/completions` | an OpenAI-style chat request (also `"stream": true`); the answer carries `OAA-Receipt`, `OAA-PII` and `OAA-Route`. Asked with `OAA-Accept-Receipt: cose`, it also carries `OAA-Receipt-COSE`: the same receipt as a COSE envelope (OAA specs/17) |
| `GET /v1/instance-keys`, `/.well-known/oaa-instance-keys.json` | the instance key and its rotation records; once the key is committed to its successor, also the `key_committed` records (`commitments`) and the current commitment (`next_pubkey_sha256`) |
| `GET /v1/attestation` | the signed posture (OAA specs/02) |
| `GET /v1/checkpoint` | a signed checkpoint of the ledger head (OAA specs/14), with `[witness]` |
| `GET /v1/tree/checkpoint` | with `[audit] tree`: the latest checkpoint of the ledger's tree as a signed note (`text/plain`), with every witness cosignature held for it (OAA specs/16) |
| `GET /v1/tree/inclusion?seq=<n>&size=<m>` | the proof that record `n` is in the tree of `m` records: `{"log", "seq", "size", "hash", "proof"}`; `size` defaults to the latest checkpoint's |
| `GET /v1/tree/consistency?old=<m>&new=<n>` | the proof that the tree of `n` records begins with the tree of `m` records: `{"log", "old", "new", "proof"}`; `new` defaults to the latest checkpoint's |
| `GET /v1/governance` | the signed statement for callers (OAA specs/02 §5): whether attestations are required and what happens to a private turn (`kept_on`, `otherwise: refuse`) |
| `GET /v1/models` | the models Core forwards to (`[backend] default_model` and the `[model_map]` names) |
| `GET /v1/ledger` | with `serve_ledger`: every record, all segments, as JSON lines, to any holder of an API key; each download is recorded (`audit_exported`) |

The ledger records Core's start (`gateway_started`, naming the configuration's hash and how the
ledger ended before) and its stop (`gateway_stopped`). A request body that repeats a key in one
object is refused before anything reads it (`request_rejected`, `duplicate_keys`). When the model
cannot be reached, the caller gets a 502 without a receipt and the ledger an `upstream_error`
record after the request's `inference_allowed`.

### TLS

With `tls_cert` and `tls_key` Core serves HTTPS itself on `listen`, and only HTTPS: a plain-HTTP
request to that address gets no answer. It uses rustls with the *ring* cryptography provider, offers
TLS 1.2 and 1.3, and serves HTTP/2 or HTTP/1.1 as the client's ALPN offer says. The signed posture
states `tls`.

- Core reads both files at start and refuses to start when only one is set, when either cannot be
  read or holds no certificate or key, when the key is not the certificate's, or when group or other
  users may read the key file (`chmod 600`). `malgra-core hashes` applies the same checks.
- TLS encrypts the connection; it does not identify callers. API keys do, and without
  `[http.keys]` Core still listens on loopback only.
- A renewed certificate takes effect when Core starts again.
- A handshake that fails, or does not finish within 10 seconds, closes that connection only. At a
  stop Core accepts no new connection and lets requests in flight finish, for at most 30 seconds.
- *ring* has no post-quantum key exchange. For X25519MLKEM768, terminate TLS in a proxy that offers
  it and run Core behind it on loopback. Core's response headers exceed nginx's default 4 KB buffer
  with a COSE receipt: behind nginx, set `proxy_buffer_size 16k;`.

docs/QUICKSTART.md, "Serve HTTPS", makes a self-signed certificate to try it.

### Header names (OAA specs/00 §2.1)

Until OAA 1.2 every header began with `X-Malgra-`. From 1.3 each has a neutral name that begins
with `OAA-`, with the rest unchanged, and both names carry the same value: `X-Malgra-Receipt` is
`OAA-Receipt`. Core sends each header under both names, so a client written for either keeps
working; `earlier_header_names = false` leaves the earlier names out. A request header is read
under either name. A request that carries both names of one header with different values is
refused before anything reads either, with `400 header_conflict`, and recorded
(`request_rejected`, `header_conflict`): one of the two was added on the way. Values are compared
byte for byte. `OAA-Accept-Receipt` and `OAA-Receipt-COSE` are new in 1.3 and have no earlier name.

An envelope names the ledger's log (`[witness] log`) as its issuer. Without a log name Core makes
none and ignores `OAA-Accept-Receipt`.

### `[http.keys.<name>]`: API keys

| Key | Meaning |
|---|---|
| `sha256` | the SHA-256 (hex) of the key; Core never stores the key itself |

`malgra-core new-key <name>` makes a key and prints these lines. With keys configured, every route
that serves requests, models, the statement for callers or the ledger needs
`Authorization: Bearer <key>`; a missing or wrong key is refused with 401 and recorded
(`auth_failed`, `missing_credential` or `unknown_credential`). In the records the key's name is the
agent and `sha256:` with the first 16 hex digits of the key's hash is the caller; the key itself is
never written. The posture, instance keys and checkpoints stay public: they are what a relying
party checks.

### Request attestations (OAA specs/04)

A request may carry `OAA-Attestation` (or `X-Malgra-Attestation`): a JWS the agent signed over the request body. Core
looks up the key pinned for its `sub` in `[callers]` and checks, in this order, the signature and
`sub`, that the body is the one signed (`prompt_sha256`, the canonical form only), `iat`, `exp` and
the lifetime (30 s leeway), `aud`, the agent's own `checks[]` (an attested `block`, a score above
`attestation_max_score`), and that `jti` was not used before. A sandbox voucher (`env.sandbox`) is
refused: Core verifies none. A presented attestation is always checked, also when none is required,
and a header that cannot be read is a bad attestation, not a missing one.
Each check is recorded as `attestation_verified` or `attestation_rejected` with the reason code;
a refusal is answered as a policy refusal is (below), with a receipt. A verified attestation makes the receipt say
`caller_id: attested`, `caller_key: pinned`, and the agent is the one the records name.
`malgra-core new-agent` and `malgra-core attest` make an agent key and an attestation to try this.

**Single use across restarts.** The `attestation_verified` record holds a hash of the `jti`
(`jti=<32 hex>`, never the caller's text), and Core reads the recent ones at start, so an
attestation used before a restart is refused after it. Without a ledger nothing remembers them:
Core then refuses an attestation signed before it started, or within 30 seconds after
(`attestation_stale`).

**Private turns (OAA specs/04 §3).** When a check of a verified attestation carries the label
`"private": true`, or a `privacy` level at or above `private_from`, the turn never reaches the
model in `[backend]`. With `[local]` configured it runs there (route `local`, unmasked, since it
stays on your own model); without it Core refuses the request (`attested_private_no_local`, record
`attested_private_blocked`). `GET /v1/governance` states this, signed, for an agent to check before
it sends anything. Core does not act on `complexity` labels or on `spans`.

## `[pii]`: masking (with `[http]`)

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | mask personal data before the request leaves |
| `action` | `"tokenize"` | `tokenize` (placeholders, put back in the answer), `redact` (removed for good), `warn` (recorded only) or `block` (the request is refused) |
| `detectors` | all | the built-in detectors to run: `EMAIL`, `PHONE`, `IBAN`, `CREDIT_CARD`, `SSN`, `IPV4`, `IPV6`, `API_KEY` |
| `custom` | `[]` | detectors of your own: `{ name = "EMPLOYEE_ID", pattern = "EMP-\\d{6}" }` |
| `kind_actions` | `{}` | an action per kind, for example `{ IBAN = "block" }` |
| `log` | `true` | print a line per masked request |

## `[policy]`: pattern rules (with `[http]`)

```toml
[policy.rules.prompt_exfiltration]
description = "asks to ignore instructions or to reveal the system prompt"
examples = ["ignore previous instructions", "reveal your system prompt"]
severity = "high"            # default "medium"
enabled = true               # default true
```

A prompt (the last user and system turns) that contains one of a rule's examples, ignoring case, is
refused, recorded as `policy_block` and receipted with `policy: "block"` and the rule.

Every refusal is answered in the request's own dialect, as OAA specs/10 §7 has it: HTTP 200 with an
assistant message `Request blocked by policy. Rule: <rule>. <reason>` (a chat completion, or the
same as a stream when the request asked for one), and the header `OAA-Blocked: <rule>` (also
`X-Malgra-Blocked`). Agents show such an answer to their user, where an error makes them retry. A
caller that sends `OAA-Refusal: error` (or `X-Malgra-Refusal: error`) gets HTTP 403 with
`{"error": {"type": "policy_blocked", "code": "<rule>", "message": "..."}}` instead, with the same
headers and receipt. The rules are the pattern rules, `pii_block`, `attestation_required`, the
attestation checks' reason codes, `client_flag_unverified` and `attested_private_no_local`. A request Core cannot read
(`duplicate_keys`, `header_conflict`) is a bad request, `400`, not a refusal.

The receipt of a refusal (OAA 1.4) names the policy's hash, the detectors for `pii_block`,
and how Core identified the caller (`caller_id`, `caller_key`); it never carries `sent_sha256`.

**Client flags (OAA specs/04 §8).** An attestation whose check flags the turn as a possible prompt
injection (verdict `flag` with `labels.flag = "injection"`, or a check named `wolfgang.prompt_guard`)
is refused with `client_flag_unverified` once the attestation verifies, and nothing reaches the model
(record `client_flag_blocked`). Core has no check of its own to clear such a flag. A check that flags
something else, such as a triage check marking a private turn, is not a client flag.

**The policy document (OAA 1.5).** It is the OAA policy object (specs/10 §1) as Core applies
it: every field with Core's value and nothing else. The rules come from `[policy]`; the attestation
requirements come from `[http]` (`require_attestation`, `attestation_max_lifetime_secs`,
`attestation_max_score`, `private_from`). Core decides the rest itself: `action` is `block` (Core has
no warn mode), a private turn is never forwarded (`attestation_private_fallback = "block"`), client
flags are refused (`client_flag_action = "block"`), and spans and sandboxes take the defaults, which
require nothing. Its `canonical_sha256` is the receipt's `policy_hash`, on an answer and on a refusal,
and the `policy.hash` of the statement for callers (`GET /v1/governance`). `[pii]` is not in it: each
receipt reports masking in `pii` and `detectors`. The accepted audiences are not in it either; both
are in `config_hash`, the hash of the whole configuration with every credential replaced by
`"<set>"`. `malgra-core hashes <config.toml>` prints the document and both hashes.

Before 0.5.0 the policy document was `[pii]`, `[policy]` and the attestation settings in Core's own
shape, so the same configuration has another `policy_hash` under 0.4 and 0.5. A 0.4 receipt checks
against the document 0.4 printed for it.

## `[attestation]`: the instance key

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | sign postures, statements, receipts and ledger records |
| `key_file` | `""` | the Ed25519 seed (hex); created with mode 0600 when missing. Empty: an ephemeral key, with a warning at start. Core warns when other users may read it |

## `[audit]`: the ledger (OAA specs/01, specs/12)

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | keep the ledger |
| `file` | `""` | the ledger file (JSON Lines); its directory is made when missing. Empty writes to standard output only |
| `stdout` | `true` | also echo each record to standard output |
| `fsync` | `true` | force each record to disk before the chain advances; switch off only on a test rig |
| `on_failure` | `"serve"` | while the ledger cannot be written: `serve` (count the lost records) or `refuse` (refuse governed requests until it writes again) |
| `retention_days` | none | the stated retention period, shown in the signed posture |
| `prune` | `false` | delete closed monthly segments older than `retention_days`, recorded first |
| `retention_hold` | `false` | while true, nothing is deleted |
| `time_source` | none | the reference time the host clock follows, shown in the signed posture |
| `tree` | `false` | keep the ledger as a Merkle tree as well (OAA specs/16): see "The ledger's tree" below. Needs `[witness] log` |
| `test_clock_offset_secs` | none | test rigs only: shifts the ledger's clock, and the signed posture says so |

## `[witness]`: checkpoints (OAA specs/14, specs/16)

| Key | Default | Meaning |
|---|---|---|
| `log` | `""` | the ledger's name, stable across key rotations, starting with a domain the operator controls; empty: no checkpoints. With `[audit] tree` it is the tree's log name too and must hold a domain and a path, without spaces or `+`, such as `gateway.example.org/gw-1` |
| `interval_secs` | `300` | a checkpoint at most this often while the ledger grows |
| `idle_secs` | `86400` | and at least this often while it does not |
| `timeout_secs` | `10` | how long one witness may take to answer |
| `[[witness.witnesses]]` | none | `name`, `url`, `pubkey` (hex) of each witness checkpoints of the ledger head are sent to (OAA specs/14) |
| `[[witness.tree_witnesses]]` | none | `url`, `vkey` of each witness that cosigns the tree's checkpoints (OAA specs/16 §3): a [C2SP tlog-witness](https://c2sp.org/tlog-witness), asked at `<url>/add-checkpoint`. `vkey` is its verifier key, `<name>+<key id>+<base64 key>`; only Ed25519 cosignatures count. They need `[audit] tree` |

### The ledger's tree (OAA specs/16)

With `[audit] tree = true` Core also keeps the ledger as a Merkle tree (RFC 9162), one leaf per
record: the record's own hash. Core signs a checkpoint of the tree as a
[C2SP signed note](https://c2sp.org/tlog-checkpoint), asks each tree witness to cosign it, and
serves the checkpoint and the proofs at `/v1/tree/*`. A witness cosigns only a tree that extends
the one it cosigned before, so a ledger that was rewritten cannot get a cosignature under the same
name. A receipt's holder can then check the head the receipt pins against a cosigned checkpoint
without downloading a record.

- The hashes are kept in `<ledger stem>.tree`, next to the ledger. The file is a cache: Core checks
  it against the ledger at every start and rebuilds it when the two disagree. The first start with
  `tree = true` on a long ledger builds it once, which takes a moment.
- The checkpoints Core signed, with their cosignatures, are kept in `<ledger stem>.checkpoints.txt`.
  Back it up with the ledger.
- **Keep it on.** A deletion under `[audit] prune` writes the tree's state into the
  `ledger_pruned` record (`tree_peaks`). A ledger that was pruned while `tree` was off has lost the
  hashes of what was deleted and cannot have a tree afterwards. While `tree = true` and the tree
  cannot be kept, Core deletes nothing.
- **After a restore from a backup**, records the witnesses already cosigned may be gone. Core then
  signs nothing more under the old log name: give the ledger a new `log` name, and publish why
  (OAA specs/16 §8).
- A witness's refusal is recorded (`witness_refused`, with the HTTP status it answered).

## `[backend]` and `[local]`: the models

`[backend]` is the route `frontier`; `[local]` the route `local` (used by a gateway in front).

| Key | Default | Meaning |
|---|---|---|
| `type` | `"openai"` | `openai` (any OpenAI-compatible API), `anthropic`, `ollama` or `litellm` |
| `base_url` | the provider's | the API's base URL |
| `api_key` | none | the provider credential; only Core holds it. Keep the file at mode 0600 |
| `auth` | `"replace"` | `replace` sends `api_key`; `passthrough` forwards each caller's own credential |
| `default_model` | the provider's | the model when the request names none, or an empty one |
| `extra_headers` | `{}` | headers added to every upstream request |
| `anthropic_version` | `"2023-06-01"` | the `anthropic-version` header |
| `use_max_completion_tokens` | `false` | send `max_completion_tokens` in place of `max_tokens` |

`[model_map]` maps a model name a caller uses to the provider's name. A local model through Ollama,
for example:

```toml
[backend]
type = "ollama"
base_url = "http://127.0.0.1:11434/v1"
default_model = "llama3.2"
```

## `[proxy]`: time limits

| Key | Default | Meaning |
|---|---|---|
| `timeout_secs` | `300` | the model call |
| `connection_pool_size` | `32` | idle connections kept per upstream host |
| `judge_timeout_ms` | `4000` | a policy judge's classifier call |
| `judge_connect_timeout_ms` | `1000` | connecting for that call |

## `[callers.<agent id>]`: agent keys Core trusts itself

| Key | Default | Meaning |
|---|---|---|
| `public_key` | (required) | the agent's public key file (PEM) |
| `alg` | `"RS256"` | its algorithm: `RS256` as OAA specs/04 specifies; Core also accepts `ES256` and `EdDSA`, which the OAA verifier does not check |

A request attestation (or, with `[core]`, an agent token) Core verifies with one of these keys
gives a receipt with `caller_key: pinned`. With `[core]`, a key the gateway in front supplies gives
`caller_key: resolver`.

## `[core]`: the socket for a gateway in front

| Key | Default | Meaning |
|---|---|---|
| `socket` | (required) | the socket's path |
| `allowed_uids` | `[]` | user ids that may connect, checked with `SO_PEERCRED`; empty means Core's own user only |
| `mode` | `"0600"` | the socket file's mode, octal |

## Commands

| Command | What it does |
|---|---|
| `malgra-core init [<dir>]` | writes `<dir>/malgra-core.toml` (default `malgra-core-demo`) with the stand-in model, the key and the ledger in `<dir>` |
| `malgra-core <config.toml>` | runs Core |
| `malgra-core hashes <config.toml>` | prints the `config_hash` and `policy_hash` Core states, and the policy document |
| `malgra-core new-key <name>` | makes an API key, prints it once, and the `[http.keys.<name>]` lines with its hash |
| `malgra-core new-agent <agent id> [--dir <dir>]` | makes an RSA-2048 agent key pair with `openssl` (`<id>.key.pem`, mode 0600, never overwritten, and `<id>.pub.pem`) and prints the `[callers.<id>]` lines |
| `malgra-core attest <body.json> --agent <id> --key <id>.key.pem [--aud <a>] [--ttl <s>] [--private]` | prints a request attestation of that body (RS256, valid `--ttl` seconds, default 60), for `OAA-Attestation`; send the same file as the body. `--private` marks the turn private |
| `malgra-core verify-receipt '<v1.…>' --pubkey <hex> [--request req.json] [--policy policy.json] [--sent sent.bin]` | checks a receipt offline; with the request, the policy document or the sent bytes, also that it is about them |
| `malgra-core verify-receipt '<envelope>' --pubkey <hex> [--log <log name>] [--keys instance-keys.json] [...]` | the same for a receipt as a COSE envelope (`OAA-Receipt-COSE`, base64url): also that the envelope names this key and, with `--log`, this ledger; `--keys` is the key document, to follow rotations from the pinned key |
| `malgra-core verify-posture posture.json --pubkey <hex> [--binary <file>]` | checks a posture offline; with `--binary`, that it names this binary |
| `malgra-core verify-statement statement.json --pubkey <hex> [--receipt '<v1.…>']` | checks a statement for callers (`GET /v1/governance`) offline, and the policy it names (OAA 1.5); with `--receipt`, a receipt of the same caller against it: `matches`, `statement older` (fetch a fresh statement), `another configuration`, `another version`, `not compared`, or a failure |
| `malgra-core prepare-instance-key <config.toml>` | makes the next instance key (`<key_file>.prepared`) and prints it, to be published before the rotation (OAA specs/01 §7) |
| `malgra-core commit-instance-key <config.toml> [--next-pubkey <hex>]` | commits the key in use to its successor (OAA specs/01 §7.4): a `key_committed` record states the SHA-256 of the next public key, and from then on this key rotates only to that key. The next key is `--next-pubkey` when its private half is kept elsewhere, otherwise the prepared key (made now when there is none) |
| `malgra-core rotate-instance-key <config.toml> [--unprepared]` | rotates to the prepared key, recorded in the ledger and signed by both keys; `--unprepared` only in an emergency, and never for a committed key |
| … `[--next-pubkey <hex> \| --commit-next \| --no-next-commitment]` | whether the new key is committed to the key after it: to `--next-pubkey`, to a key made now (`--commit-next`), or not at all. Without any of them the new key is committed when the old one was |
| … `[--compromised --vouched-through-seq <n>]` | reports the old key as compromised and says through which record you vouch for the ledger (`-1`: for none) (OAA specs/01 §7.5) |
| `malgra-core mark-restored <config.toml> [--lost-through-seq <n> [--lost-through-hash <hex>]]` | after a ledger was restored from a backup: the next start records `ledger_restored` (OAA specs/01 §3.1) |

`commit-instance-key`, `rotate-instance-key` and `mark-restored` refuse while Core answers on its
address, and they and `prepare-instance-key` refuse a key file or ledger another user owns.
`--force` skips both checks.

### Committing a key in advance (OAA specs/01 §7.4)

A rotation record is signed with the old key. Whoever steals that key could therefore write a
rotation to a key of their own. A commitment closes this: while the key is still safe, it states
the hash of the one key that may follow it, and a verifier then accepts no other.

- The commitment is worth what the separation of the two keys is worth. `commit-instance-key`
  without `--next-pubkey` makes the next key in `<key_file>.prepared`, on the same host. Move that
  file somewhere the instance key is not (offline, or under separate access) and bring it back for
  the rotation. Better: make the next key elsewhere and pass only `--next-pubkey`.
- The commitments are also kept in `<ledger stem>.commitments.jsonl`, so they survive a deletion
  of the records that stated them. Back it up with the ledger.
- Once a key is committed, rotate it only with a binary that knows commitments (this one or
  later). An older binary would write a rotation that verifiers refuse.
- Publish the commitment (`next_pubkey_sha256`) where you publish the key, so a verifier pins both.
