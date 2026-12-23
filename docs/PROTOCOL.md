# The socket protocol

With `[core]` in its configuration, Malgra Core serves a gateway in front of it (the front) over a
Unix socket, instead of answering HTTP itself: the front authenticates callers and chooses the
policy, Core holds the keys, masks, forwards and signs. This is how a gateway can keep the code that
holds its signing key in a separate process. Core checks the peer's user id (`SO_PEERCRED`)
before it reads anything: only its own user, or a user id listed in `[core] allowed_uids`, may
connect. A connection carries one request after another.

The Rust types in `crates/malgra-core/src/server.rs`, `upstream.rs` and `caller.rs` are the
normative definitions of the documents below; `crates/malgra-core/src/client.rs` is a complete
client.

## 1. Frames

Every message is a frame: one kind byte, a 4-byte big-endian length, then the payload.

| Kind | Payload |
|---|---|
| `J` | a JSON document |
| `B` | bytes of a response body |
| `E` | the end of a response body (empty) |
| `X` | an error: JSON `{"kind", "rule", "message"}` |

A frame larger than 64 MiB is refused by either side, as is an unknown kind.

A request is one `J` frame `{"op": "<name>", ...}`. The answer is one `J` frame with the result or one
`X` frame. `forward` is the exception (§3).

## 2. Operations

| Operation | Arguments | Result |
|---|---|---|
| `hello` | | `{"core": <version>, "backend": <provider of the route frontier>, "local": <provider of the route local, or null>, "pubkey": <instance key, hex>, "ledger": ..., "witness": ..., "tree": <log name of the ledger's tree, or null>, "log": <log name Core's COSE envelopes name, or null>}` |
| `sign_document` | `field`, `body` | the body signed with the instance key, under `field` |
| `sign_message` | `msg` (base64) | the hex signature of the message |
| `receipt` | `claims` | a signed receipt (`v1.<body>.<sig>`) |
| `ledger.record` | `entry`, `signed` | `true`, or with `signed` the written record |
| `ledger.head` | | `{"next": <seq>, "hash": <hex>}` |
| `ledger.tenant_head` | `tenant` | `{"tseq", "hash"}` or `null` |
| `ledger.take_req_records` | `req`, `upto` | how many of the request's records are written up to `upto` (the receipt's `records`, OAA specs/14 §1); the request is then forgotten |
| `ledger.first_seq`, `ledger.rotations` | | the ledger's first sequence number; its key rotations |
| `ledger.healthy`, `ledger.ensure_writable`, `ledger.sync` | | whether the ledger can be written; flush it |
| `ledger.commitments`, `ledger.commitment` | | the `key_committed` records; the commitment the key in use is under (OAA specs/01 §7.4) |
| `witness.status`, `witness.checkpoint` | | the witness state; the current signed checkpoint |
| `tree.checkpoint`, `tree.status` | | the latest checkpoint of the ledger's tree as a signed note, with its cosignatures; the tree witnesses' state (OAA specs/16) |
| `tree.inclusion` | `seq`, `size` (optional) | `{"log", "seq", "size", "hash", "proof"}` |
| `tree.consistency` | `old`, `new` (optional) | `{"log", "old", "new", "proof"}` |
| `cose.receipt` | `receipt` (`v1.<body>.<sig>`) | the COSE envelope of that receipt, base64url (OAA specs/17) |
| `forward` | `spec` | see §3 |

### What Core refuses

These checks are what makes the separation worth having. They follow OAA specs/15 (the signer apart from the gateway), with what OAA 1.3 adds to it.

- `sign_document` signs only a posture attestation or a governance statement, and refuses any body
  carrying a field that would let it pass as a receipt, a ledger record or a witness document.
  For a posture, Core sets `build` itself; a `build` the front sent is kept as `front_build`.
- `sign_message` signs only messages that start with a listed prefix: a customer guard request
  (`oaa-guard-request-v1`), an encrypted channel handshake (`oaa-channel-2`, `oaa-channel-3`, a PEM
  public key) and an SMCP 4.0 handshake (`smcp-4 server`, `smcp-4 client`), each followed by a line
  feed where the protocol has one. A 64-hex string is never accepted.
- `sign_document` also refuses a statement of the kind `key_possession` and any body with the
  fields `old_pubkey`, `new_pubkey` or `next_pubkey_sha256`: what a rotation or a commitment
  states is signed only by the commands that make one.
- `ledger.record` refuses the actions only Core writes: `key_rotated`, `key_committed`,
  `ledger_pruned`, `tenant_pruned`, `ledger_restored`, `ledger_recovered`, `witness_refused`,
  `inference_allowed`, `core_started` and `core_stopped`.
- The `tree.*` operations take no note, no root and nothing else to sign. A checkpoint is of
  Core's own tree, signed when Core's own round is due, and the front only reads it. The text of
  a checkpoint is not a message `sign_message` accepts.
- `cose.receipt` takes a receipt, never bytes to sign. Core checks that the receipt carries its
  own signature and wraps exactly that body, with its own log name as issuer; anything else is
  refused. A COSE `Sig_structure` is not a message `sign_message` accepts.
- `receipt` takes the observations (`caller_id`, `caller_key`, `policy_hash`, `detectors`,
  `sent_sha256`) only from the ticket of a forward Core made, once; whatever the front put in their
  place is discarded. For a refusal (OAA 1.4) the claims may carry `refusal_policy`, the
  policy document the front refused under: Core hashes it into `policy_hash`. A hash is not taken.

## 3. Forward

`{"op": "forward", "spec": <WireForward>}` asks Core to send a request to a model.

| Field | Meaning |
|---|---|
| `route` | `frontier` (the `[backend]`) or `local` (the `[local]` backend) |
| `method` | the HTTP method |
| `payload` | `{"kind": "build", "pivot", "streaming", "model", "path"}` (an OpenAI-chat-shaped request the provider translates), `{"kind": "json", "path", "body"}` (sent as it is) or `{"kind": "raw", "path", "body"}` (base64 bytes) |
| `budget` | `inference` or `judge`: which timeout applies |
| `headers`, `inbound_cred` | headers to pass on; the caller's own credential, used only with `auth = "passthrough"` |
| `mask` | the masking the policy asks for: the personal-data configuration, a label and the values the front's own checks found |
| `stamp` | what the ledger records carry: agent, profile, tenant, caller, request id, which records the profile writes |
| `pass` | `none`, `inference` or `not_scanned`: what kind of request this is for the ledger |
| `policy` | the policy document; Core hashes it into the receipt |
| `caller` | the evidence about the caller: the request attestation and the body as received, the key the front checked it with, an agent token and its issuer's key. Core checks these itself. |

Core answers with a `J` frame, the head:

```json
{"status": 200, "headers": [["content-type", "application/json"]], "pii": "...",
 "vault": [["<placeholder>", "<value>"]], "model": "...", "facts": {"ticket": 17, "...": "..."}}
```

then the response body as `B` frames, then `E`. An `X` frame in place of the head means nothing was
sent upstream (`blocked`, `build`, `send`, or `refused` with the policy rule). A `blocked` or
`refused` frame carries `ticket` as well: Core's handle on what it observed of the request it
refused (the policy hash, for `blocked` the detectors, how it identified the caller), which the
front passes back in the refusal's `receipt` claims like a forward's; an `X` frame after
`B` frames means the upstream failed midway. `vault` maps the placeholders in a masked request back
to the values, so the front can restore them in the answer it returns. `facts.ticket` is the handle
the front passes back in `receipt` claims to have the receipt signed.

## 4. Errors

| `kind` | Meaning |
|---|---|
| `protocol` | a frame Core could not read; the connection is closed |
| `refused` | Core will not do this (a refusal of §2, or a policy rule) |
| `build`, `blocked`, `send` | a forward that could not be built, was blocked by masking, or could not be sent |
