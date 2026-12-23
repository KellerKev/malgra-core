# Quick start: policies, models and HTTPS

The README's walkthrough runs Core with a stand-in model on one machine. This guide puts Core in
front of real work. It covers rules that refuse what must not reach a model, the model you actually
use (on your own hardware or at a provider), private turns that never leave your own model, and
HTTPS for callers on other machines.

Start from a configuration of your own, and keep its mode at 0600, because it will hold provider
keys:

```bash
malgra-core init my-core          # writes my-core/malgra-core.toml, mode 0600
```

Two rules apply to every example below:

- **Set `demo = false` under `[http]`** as soon as a real model is configured. The stand-in model
  answers anyone on loopback and prints what it receives.
- **Check each change before you start Core.** `malgra-core hashes my-core/malgra-core.toml` reads
  the file as Core does at start and refuses it for the same reasons: an unknown or misspelt
  setting, a missing file, a TLS key that others can read. On success it prints the `config_hash`
  and the `policy_hash` that Core will state. Every configuration in this guide passes that check.

## 1. Policies: decide what may reach a model

A policy that exists only as a document cannot be checked. In Core the policy is part of the
configuration. Every receipt names the policy's hash, of an answer and of a refusal alike, and a
refusal's receipt also names the rule that refused it. A customer or an auditor who holds the
policy can therefore check that it, and no other, was applied.

Core applies two kinds of rule, both in the configuration:

- **`[pii]` masking.** Core finds personal data before the request leaves, replaces it with
  placeholders, and puts the values back in the answer. Per kind of data it can instead refuse the
  request outright. You can add detectors of your own as regular expressions. A streamed answer
  (`"stream": true`) gets its values back too, also when the model writes a placeholder in pieces.
  Smaller models sometimes drop a placeholder's brackets (`PII_EMAIL_1` for `[PII_EMAIL_1]`):
  Core restores that too, but only a placeholder it made for this request.
- **`[policy.rules.<name>]` pattern rules.** Core refuses a prompt that contains one of a rule's
  examples, ignoring case.

The following policy never lets an IBAN leave, masks an internal employee number as personal data,
and refuses two confidential matters by name:

```toml
[pii]
enabled = true
action = "tokenize"                                        # placeholders out, values back in the answer
kind_actions = { IBAN = "block" }                          # never sent at all: the request is refused
custom = [{ name = "EMPLOYEE_ID", pattern = "EMP-\\d{6}" }]

[policy.rules.prompt_exfiltration]
description = "asks to ignore instructions or to reveal the system prompt"
examples = ["ignore previous instructions", "reveal your system prompt"]
severity = "high"

[policy.rules.confidential_matters]
description = "names a matter that must not reach an outside model"
examples = ["project nightingale", "merger with"]
severity = "high"
```

Start Core and send a request that names one of the matters:

```bash
curl -s -D refused.txt http://127.0.0.1:8484/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"llama3.2","messages":[{"role":"user","content":"Draft the press note on Project Nightingale."}]}'
PUBKEY=$(curl -s http://127.0.0.1:8484/v1/instance-keys | python3 -c 'import sys,json; print(json.load(sys.stdin)["current"])')
RECEIPT=$(grep -i '^oaa-receipt:' refused.txt | cut -d' ' -f2 | tr -d '\r')
malgra-core verify-receipt "$RECEIPT" --pubkey "$PUBKEY"
```

The request is refused before anything reaches the model. The answer is an assistant message
that names the rule, with the header `OAA-Blocked: confidential_matters`; send
`OAA-Refusal: error` to get HTTP 403 instead. The receipt verifies and states `"policy": "block"`,
`"rule": "confidential_matters"`, `"route": "none"`, the policy's hash and `"caller_id"`. A request with
an IBAN in it is refused in the same way, with `"rule": "pii_block"`. In a request with
`EMP-123456` in it, the number reaches the model only as a placeholder, and the receipt says so
(`"pii": "tokenize; redactions=1; kinds=EMPLOYEE_ID; ..."`). Each decision is also a record in the
signed ledger.

`malgra-core hashes my-core/malgra-core.toml` prints the policy document and its hash
(`policy_hash`). Give both to whoever relies on the receipts: every receipt names that hash,
for an answer and for a refusal, so they can see from the receipts that the policy was not changed.
The statement for callers names the same hash, so an agent can check each receipt against it without
the document: `malgra-core verify-statement` does both checks. The policy document is the OAA policy
object: your rules, and the request-attestation settings of `[http]` (`require_attestation`,
`private_from` and the rest; see the README, "Use it with your agents"). How data is masked is not in
it; each receipt says that in `pii` and `detectors`.

Know what the rules are and what they are not:

- Pattern rules compare text. They catch what you name, in any letter case, and nothing they do not
  name. They are a floor, not a classifier: Core has no guard model that judges meaning.
- Masking removes what the detectors recognise. The receipt lists the detectors that ran, so a
  reader knows what was looked for.
- A refusal never reaches the model. Its receipt names the rule and the ledger record, so the
  refusal itself is evidence.

## 2. A model on your own hardware

When the model runs on hardware you control, a request does not leave your network. Core still
applies the policy, and it still signs a receipt and a ledger record for every request. The
evidence then shows that confidential work stayed on your own model.

**Ollama** serves its models with an OpenAI-compatible API on port 11434. Pull a model first
(`ollama pull llama3.2`):

```toml
[backend]
type = "ollama"
base_url = "http://127.0.0.1:11434/v1"
default_model = "llama3.2"
```

**vLLM** serves an OpenAI-compatible API on port 8000 (`vllm serve <model>`). Its model names are
the names it was started with:

```toml
[backend]
type = "openai"
base_url = "http://127.0.0.1:8000/v1"
default_model = "Qwen/Qwen2.5-7B-Instruct"
# api_key = "..."                 # only if vLLM was started with --api-key
```

**LM Studio** serves the loaded model with an OpenAI-compatible API on port 1234, once its local
server is running (`lms server start`, or the Developer tab):

```toml
[backend]
type = "openai"
base_url = "http://127.0.0.1:1234/v1"
default_model = "qwen2.5-7b-instruct"     # the model identifier LM Studio shows
```

Any other server with an OpenAI-compatible `/v1/chat/completions` (llama.cpp's `llama-server`,
LocalAI, a LiteLLM proxy with `type = "litellm"`) is configured the same way. When the model runs
on another machine, give `base_url` its address. Prefer `https://` there, because the prompts
travel in each request.

## 3. A model at a provider

When the model sits at a provider, the masking and the rules are what stand between your data and
the provider. The receipt then proves what was sent: `sent_sha256` is the hash of the exact bytes
Core sent to the provider, after masking.

**OpenAI** (and any provider with an OpenAI-compatible API):

```toml
[backend]
type = "openai"
base_url = "https://api.openai.com/v1"
api_key = "<your provider key>"
default_model = "<a model your account offers>"
# use_max_completion_tokens = true        # for models that refuse max_tokens
```

**Mistral**, as one OpenAI-compatible provider of many:

```toml
[backend]
type = "openai"
base_url = "https://api.mistral.ai/v1"
api_key = "<your provider key>"
default_model = "<a model your account offers>"
```

**Anthropic** has an API of its own. Core converts the chat request to it and the answer back:

```toml
[backend]
type = "anthropic"
api_key = "<your provider key>"
default_model = "<a model your account offers>"
```

Keep the provider key where only Core can read it:

- Core reads `api_key` from the configuration file only. Keep that file at mode 0600 (`init`
  writes it so); Core warns at start when other users may read a file that holds a key.
- Callers never see the key. They authenticate to Core with keys of their own (`[http.keys]`, see
  the README), so a caller's key can be withdrawn without changing the provider's.
- The key never enters the ledger, the receipts or the hashes: `config_hash` covers the
  configuration with every credential replaced by `"<set>"`.

`[model_map]` gives callers a stable name for a provider's model, so the provider's model can
change without any caller changing:

```toml
[model_map]
chat = "<the provider's model name>"      # callers ask for "model": "chat"
```

## 4. Private turns on your own model, everything else at a provider

Many organisations may send most work to a provider, but not everything: client matters,
patient data, unpublished results. Core can keep those turns on a model of your own and send the
rest to the provider. Before an agent sends anything, Core states in a signed statement which of
the two happens. Afterwards, the receipt says where each turn went.

```mermaid
flowchart LR
    A[Agent] -->|request, signed by the agent<br/>with its privacy label| C[Malgra Core]
    C -->|private: unmasked| L[Your model<br/>local]
    C -->|everything else: masked| P[Provider's model<br/>backend]
    C --> R[Receipt: route local or frontier]
```

```toml
[http]
listen = "127.0.0.1:8484"
demo = false
private_from = "confidential"     # from this privacy level up, a turn is private

[backend]                         # the provider: everything that is not private
type = "openai"
base_url = "https://api.mistral.ai/v1"
api_key = "<your provider key>"
default_model = "<a model your account offers>"

[local]                           # your own model: private turns, never sent elsewhere
type = "ollama"
base_url = "http://127.0.0.1:11434/v1"
default_model = "llama3.2"
```

A turn counts as private only when the agent says so in a request attestation that Core verified:
a check with `"private": true`, or a `privacy` level at or above `private_from`. The README section
"Use it with your agents" sets up an agent key, and `malgra-core attest --private` marks a request
as private. Such a request runs on `[local]`. The answer carries `OAA-Route: local`, and the
receipt states `"route": "local"`. Whatever model the request names, Core asks `[local]` for its
own `default_model`, and the receipt names that model. Without `[local]`, Core refuses private turns instead of sending
them to the provider.

## 5. Serve HTTPS

Callers send their API keys and their prompts in each request. Beyond loopback, both must travel
encrypted. Core can serve HTTPS itself: give it a certificate and its key.

```toml
[http]
listen = "0.0.0.0:8443"
demo = false
tls_cert = "/etc/malgra-core/tls/fullchain.pem"    # the certificate, then any intermediates
tls_key = "/etc/malgra-core/tls/privkey.pem"       # mode 0600, readable by Core's user only
# and the [http.keys.<name>] lines that `malgra-core new-key <name>` prints
```

- **Callers still need API keys.** TLS encrypts the connection; it does not say who is calling.
  Without `[http.keys]` Core refuses any address but loopback, with TLS or without.
- **Core checks the files at start.** It refuses to start when only one of the two is set, when a
  file cannot be read, when the key is not the certificate's key, or when group or other users can
  read the key file.
- **Core serves HTTPS only on that address.** A plain-HTTP request there gets no answer. The signed
  posture states `"tls": true`.
- **Not with the stand-in model.** Core reaches the stand-in over plain HTTP, so it refuses
  `demo = true` together with TLS.
- **A renewed certificate takes effect at the next start.** Restart Core after renewal. With an
  ACME client such as certbot, a deploy hook can copy the new files to where Core reads them, with
  the right owner and mode, and restart Core.

To try it on one machine, make a self-signed certificate:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
  -keyout my-core/tls.key -out my-core/tls.crt
chmod 600 my-core/tls.key
```

Under `[http]`, set `tls_cert` and `tls_key` to these two files and `demo = false`, and start
Core. With the address `init` wrote (`127.0.0.1:8484`), a client that trusts this certificate, and
no other, reaches it at:

```bash
curl -s --cacert my-core/tls.crt https://localhost:8484/v1/attestation
```

Core uses rustls with the *ring* cryptography provider. It offers TLS 1.2 and 1.3 and negotiates
HTTP/2 or HTTP/1.1. *ring* has no post-quantum key exchange. If you need one (X25519MLKEM768),
terminate TLS in a proxy that offers it, and run Core behind the proxy on loopback without
`tls_cert`. Core sends each evidence header under two names, so with a COSE receipt the response
headers exceed nginx's default 4 KB buffer. Behind nginx, set `proxy_buffer_size 16k;`.

`scripts/walkthrough.sh` runs this section's self-signed set-up on every commit. It checks that a
receipt served over HTTPS verifies, and that plain HTTP and a client that does not trust the
certificate get no answer.

## Where to go next

- [CONFIGURATION.md](CONFIGURATION.md): every setting, route and command.
- The README: agent keys and request attestations, witnesses for the ledger, and what the evidence
  proves and does not prove.
