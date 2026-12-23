//! **The gateway's side of Core's socket.** A gateway that runs without the instance key and the
//! provider keys holds a [`CoreClient`]: its [`InstanceKey`](crate::attest::InstanceKey) signs
//! through it ([`RemoteSigner`]), its ledger and witnessing are Core's ([`RemoteLedger`]), and
//! [`CoreClient::forward`] sends each model request through Core.
//!
//! Short operations use a small pool of blocking connections (the ledger and signing are called
//! from synchronous code); each forward has a connection of its own for as long as its answer
//! streams.

use crate::attest::RemoteSigner;
use crate::audit::{RemoteLedger, RemoteLedgerInfo};
use crate::pii::Vault;
use crate::proto;
use crate::server::{WireForward, WireHead, WireMask};
use crate::upstream::{BodyError, ForwardError, ForwardSpec, Forwarded, UpstreamResponse};
use crate::witness::WitnessConfig;
use base64::Engine;
use bytes::Bytes;
use futures::StreamExt;
use serde_json::{json, Value};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const OP_TIMEOUT: Duration = Duration::from_secs(30);
const POOL_MAX: usize = 16;

/// Where an exchange with Core failed.
enum Step {
    Write(std::io::Error),
    Read(std::io::Error),
}

impl Step {
    fn message(self) -> String {
        match self {
            Step::Write(e) => format!("to Core: {e}"),
            Step::Read(e) => format!("from Core: {e}"),
        }
    }
}

/// The peer is gone: nothing written reached it.
fn closed(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(e.kind(), BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected)
}

pub struct CoreClient {
    path: PathBuf,
    pool: Mutex<Vec<UnixStream>>,
    hello: Value,
}

impl CoreClient {
    /// Connect to Core at `path`, waiting up to `wait` for it to come up.
    pub fn connect(path: &str, wait: Duration) -> Result<Arc<CoreClient>, String> {
        let start = std::time::Instant::now();
        let mut c = CoreClient { path: PathBuf::from(path), pool: Mutex::new(vec![]), hello: Value::Null };
        loop {
            match c.call(&json!({"op": "hello"})) {
                Ok(h) => {
                    c.hello = h;
                    return Ok(Arc::new(c));
                }
                Err(e) if start.elapsed() >= wait => return Err(format!("Core at {path}: {e}")),
                Err(_) => std::thread::sleep(Duration::from_millis(250)),
            }
        }
    }

    /// Core's version.
    pub fn version(&self) -> Option<&str> {
        self.hello.get("core").and_then(|v| v.as_str())
    }
    /// The provider Core forwards the route `frontier` to (`None` from a Core that does not say).
    pub fn backend(&self) -> Option<&str> {
        self.hello.get("backend").and_then(|v| v.as_str())
    }
    /// The provider of the route `local`, when Core has one.
    pub fn local_backend(&self) -> Option<&str> {
        self.hello.get("local").and_then(|v| v.as_str())
    }
    /// The instance's public key (hex), when Core holds one.
    pub fn pubkey(&self) -> Option<&str> {
        self.hello.get("pubkey").and_then(|v| v.as_str())
    }
    /// Core's ledger, when it keeps one.
    pub fn ledger_info(&self) -> Option<RemoteLedgerInfo> {
        serde_json::from_value(self.hello.get("ledger").cloned().unwrap_or(Value::Null)).ok()
    }
    /// Core's `[witness]`, when it has one.
    pub fn witness_config(&self) -> Option<WitnessConfig> {
        serde_json::from_value(self.hello.get("witness").cloned().unwrap_or(Value::Null)).ok()
    }

    /// The log name of the tree Core's ledger keeps (OAA specs/16), when it keeps one.
    pub fn tree_log(&self) -> Option<&str> {
        self.hello.get("tree").and_then(|v| v.as_str())
    }
    /// The log name Core's COSE envelopes name as issuer (OAA specs/17). `None`: Core makes none.
    pub fn log_name(&self) -> Option<&str> {
        self.hello.get("log").and_then(|v| v.as_str())
    }

    /// A new connection. Once the front knows Core's instance key, each new connection checks that
    /// Core still holds it: after a rotation (Core restarted with a new key) the front would go on
    /// naming the old key in what it publishes, so it refuses every operation until it is restarted.
    fn fresh(&self) -> Result<UnixStream, String> {
        let mut s = UnixStream::connect(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        s.set_read_timeout(Some(OP_TIMEOUT)).ok();
        s.set_write_timeout(Some(OP_TIMEOUT)).ok();
        if let Some(known) = self.pubkey() {
            let (kind, body) = Self::exchange(&mut s, br#"{"op":"hello"}"#).map_err(Step::message)?;
            let hello = if kind == proto::JSON { serde_json::from_slice::<Value>(&body).ok() } else { None };
            let now = hello.as_ref().and_then(|h| h.get("pubkey")).and_then(|p| p.as_str());
            if now != Some(known) {
                eprintln!("🚨 [core] Core's instance key changed: restart this front");
                return Err(format!(
                    "Core's instance key is now {} and this front started with {known} (a key rotation): restart the front",
                    now.unwrap_or("none")
                ));
            }
        }
        Ok(s)
    }

    /// One operation: its result, or Core's refusal.
    ///
    /// A pooled connection Core has closed (Core restarted) fails on the write, before Core read
    /// anything: the operation is then sent once more on a fresh connection. Any other failure is
    /// not retried, as Core may have carried the operation out.
    pub fn call(&self, op: &Value) -> Result<Value, String> {
        let payload = serde_json::to_vec(op).map_err(|e| e.to_string())?;
        let pooled = self.pool.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let (s, frame) = match pooled {
            Some(mut s) => match Self::exchange(&mut s, &payload) {
                Ok(f) => (s, f),
                Err(Step::Write(e)) if closed(&e) => {
                    let mut s = self.fresh()?;
                    let f = Self::exchange(&mut s, &payload).map_err(Step::message)?;
                    (s, f)
                }
                Err(e) => return Err(e.message()),
            },
            None => {
                let mut s = self.fresh()?;
                let f = Self::exchange(&mut s, &payload).map_err(Step::message)?;
                (s, f)
            }
        };
        let (kind, body) = frame;
        let res = match kind {
            proto::JSON => serde_json::from_slice(&body).map_err(|e| format!("from Core: {e}")),
            proto::ERROR => {
                let e: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                Err(e.get("message").and_then(|m| m.as_str()).unwrap_or("refused").to_string())
            }
            _ => return Err("from Core: unexpected frame".into()),
        };
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.len() < POOL_MAX {
            pool.push(s);
        }
        res
    }

    fn exchange(s: &mut UnixStream, payload: &[u8]) -> Result<(u8, Vec<u8>), Step> {
        proto::write_frame(s, proto::JSON, payload).map_err(Step::Write)?;
        proto::read_frame(s).map_err(Step::Read)
    }

    /// A signed receipt for `claims` (see `receipt::sign`): Core adds what it observed itself.
    pub fn receipt(&self, claims: Value) -> Result<String, String> {
        self.call(&json!({"op": "receipt", "claims": claims}))?
            .as_str()
            .map(String::from)
            .ok_or_else(|| "Core returned no receipt".into())
    }

    /// Send one request to the model through Core.
    pub async fn forward(&self, spec: ForwardSpec) -> Result<Forwarded, ForwardError> {
        if spec.sign_outbound.is_some() {
            return Err(ForwardError::Build("signing the outbound request needs the gateway and Core in one process".into()));
        }
        let wire = WireForward {
            route: spec.route,
            method: spec.method.as_str().to_string(),
            payload: spec.payload,
            budget: spec.budget,
            headers: spec.headers,
            inbound_cred: spec.inbound_cred,
            mask: spec.mask.map(|m| WireMask { pii: m.gate.source.clone(), label: String::new(), extra: m.extra }),
            note_shape: spec.note_shape,
            notes: spec.notes,
            stamp: spec.stamp,
            pass: spec.pass,
            policy: spec.policy,
            caller: spec.caller,
        };
        let op = serde_json::to_vec(&json!({"op": "forward", "spec": wire})).map_err(|e| ForwardError::Build(e.to_string()))?;
        let mut s = tokio::net::UnixStream::connect(&self.path)
            .await
            .map_err(|e| ForwardError::Send(format!("Core at {}: {e}", self.path.display())))?;
        proto::write_frame_async(&mut s, proto::JSON, &op).await.map_err(|e| ForwardError::Send(format!("to Core: {e}")))?;
        let (kind, body) = match proto::read_frame_async(&mut s).await {
            Ok(Some(f)) => f,
            Ok(None) => return Err(ForwardError::Send("Core closed the connection".into())),
            Err(e) => return Err(ForwardError::Send(format!("from Core: {e}"))),
        };
        if kind == proto::ERROR {
            let e: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let m = e.get("message").and_then(|m| m.as_str()).unwrap_or("refused").to_string();
            // only the ticket crosses: what Core observed is Core's to state in the receipt
            let seen = || Box::new(crate::upstream::Observed { route: "none".into(), ticket: e.get("ticket").and_then(|t| t.as_u64()), ..Default::default() });
            return Err(match e.get("kind").and_then(|k| k.as_str()) {
                Some("blocked") => ForwardError::Blocked(m, seen()),
                Some("refused") => ForwardError::Refused(e.get("rule").and_then(|r| r.as_str()).unwrap_or("core").to_string(), m, seen()),
                Some("send") => ForwardError::Send(m),
                _ => ForwardError::Build(m),
            });
        }
        if kind != proto::JSON {
            return Err(ForwardError::Send("from Core: unexpected frame".into()));
        }
        let head: WireHead = serde_json::from_slice(&body).map_err(|e| ForwardError::Send(format!("from Core: {e}")))?;
        let mut headers = reqwest::header::HeaderMap::new();
        for (k, v) in &head.headers {
            if let (Ok(k), Ok(v)) = (reqwest::header::HeaderName::from_bytes(k.as_bytes()), reqwest::header::HeaderValue::from_str(v)) {
                headers.append(k, v);
            }
        }
        // the body: B frames up to E; an X frame or a connection that ends first is an error
        let stream = futures::stream::unfold(Some(s), |state| async move {
            let mut s = state?;
            match proto::read_frame_async(&mut s).await {
                Ok(Some((proto::BYTES, b))) => Some((Ok(Bytes::from(b)), Some(s))),
                Ok(Some((proto::END, _))) => None,
                Ok(Some((proto::ERROR, b))) => {
                    let e: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
                    let m = e.get("message").and_then(|m| m.as_str()).unwrap_or("upstream error").to_string();
                    Some((Err(BodyError(m)), None))
                }
                Ok(_) => Some((Err(BodyError("Core ended the answer early".into())), None)),
                Err(e) => Some((Err(BodyError(format!("from Core: {e}"))), None)),
            }
        })
        .boxed();
        let status = reqwest::StatusCode::from_u16(head.status).unwrap_or(reqwest::StatusCode::BAD_GATEWAY);
        Ok(Forwarded {
            response: UpstreamResponse::from_parts(status, headers, stream),
            pii: head.pii,
            vault: head.vault.map(|v| Arc::new(Vault::from_entries(v))),
            model: head.model,
            facts: head.facts,
        })
    }
}

impl RemoteSigner for CoreClient {
    fn sign_document(&self, field: &str, body: Value) -> Result<Value, String> {
        self.call(&json!({"op": "sign_document", "field": field, "body": body}))
    }
    fn sign_message(&self, msg: &[u8]) -> Result<String, String> {
        let m = base64::engine::general_purpose::STANDARD.encode(msg);
        self.call(&json!({"op": "sign_message", "msg": m}))?.as_str().map(String::from).ok_or_else(|| "no signature".into())
    }
    fn receipt(&self, claims: Value) -> Result<String, String> {
        CoreClient::receipt(self, claims)
    }
    fn cose_receipt(&self, receipt: &str) -> Result<String, String> {
        self.call(&json!({"op": "cose.receipt", "receipt": receipt}))?.as_str().map(String::from).ok_or_else(|| "Core returned no envelope".into())
    }
}

impl RemoteLedger for CoreClient {
    fn call(&self, op: Value) -> Result<Value, String> {
        CoreClient::call(self, &op)
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// Answers one operation per connection, then closes it, as a Core that restarted would have.
    fn one_answer_per_connection(path: &std::path::Path, answers: usize) -> std::thread::JoinHandle<usize> {
        let l = UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let mut seen = 0;
            for _ in 0..answers {
                let (mut c, _) = l.accept().unwrap();
                let (_, body) = proto::read_frame(&mut c).unwrap();
                let op: Value = serde_json::from_slice(&body).unwrap();
                seen += 1;
                let answer = json!({"op": op["op"], "n": seen});
                proto::write_frame(&mut c, proto::JSON, &serde_json::to_vec(&answer).unwrap()).unwrap();
            }
            seen
        })
    }

    #[test]
    fn a_pooled_connection_core_closed_is_replaced_once() {
        let dir = std::env::temp_dir().join(format!("core-client-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("core.sock");
        let _ = std::fs::remove_file(&path);
        let server = one_answer_per_connection(&path, 3);
        let c = CoreClient::connect(path.to_str().unwrap(), Duration::from_secs(5)).unwrap();
        std::thread::sleep(Duration::from_millis(100));      // the server has closed the pooled one
        assert_eq!(c.call(&json!({"op": "ledger.head"})).unwrap()["n"], 2);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(c.call(&json!({"op": "ledger.head"})).unwrap()["n"], 3);
        assert_eq!(server.join().unwrap(), 3, "each operation reached Core once");
        // Core gone for good: the error says so, nothing hangs
        assert!(c.call(&json!({"op": "ledger.head"})).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{serve, Core, CoreConfig};

    fn start(dir: &std::path::Path, key: &str) -> (std::thread::JoinHandle<()>, tokio::sync::oneshot::Sender<()>) {
        let toml = format!(
            "[core]\nsocket = \"{d}/s\"\n[attestation]\nenabled = true\nkey_file = \"{d}/{key}\"\n",
            d = dir.display()
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let h = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async move {
                let cfg: CoreConfig = toml::from_str(&toml).unwrap();
                let core = Core::from_config(&cfg).unwrap();
                tokio::select! { _ = serve(core, cfg.core.as_ref().unwrap()) => {}, _ = rx => {} }
            });
        });
        (h, tx)
    }

    /// OAA 1.4, with Core apart from the front (specs/15 §4): a refusal Core's masking makes
    /// comes back with a ticket for what Core observed, and the receipt the front asks for with it
    /// names the policy, the detectors that ran and how the caller was identified, as Core kept
    /// them. A ticket is good once.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_over_the_socket_names_what_core_observed() {
        use crate::upstream::{Budget, ForwardSpec, MaskSpec, Pass, Payload, Stamp};
        let d = std::env::temp_dir().join(format!("malgra-core-client-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&d).unwrap();
        let (h, stop) = start(&d, "k1");
        let sock = d.join("s");
        let c = tokio::task::spawn_blocking(move || CoreClient::connect(sock.to_str().unwrap(), Duration::from_secs(5)).unwrap()).await.unwrap();
        let pii: crate::pii::PiiConfig = toml::from_str("enabled = true\naction = \"tokenize\"\nkind_actions = { IBAN = \"block\" }").unwrap();
        let policy = json!({"pii": {"enabled": true, "kind_actions": {"IBAN": "block"}}});
        let body = json!({"model": "m", "messages": [{"role": "user", "content": "pay DE89370400440532013000"}]});
        let spec = ForwardSpec {
            route: "frontier".into(),
            method: reqwest::Method::POST,
            payload: Payload::Build { pivot: body, streaming: false, model: "m".into(), path: "/chat/completions".into() },
            budget: Budget::Inference,
            headers: vec![],
            inbound_cred: None,
            mask: crate::pii::PiiGate::from_config(&pii).map(|gate| MaskSpec { gate, extra: vec![] }),
            note_shape: None,
            notes: vec![],
            stamp: Stamp { agent: "front".into(), ..Default::default() },
            pass: Pass::Inference,
            sign_outbound: None,
            policy: Some(policy.clone()),
            caller: Default::default(),
        };
        let seen = match c.forward(spec).await {
            Err(ForwardError::Blocked(_, seen)) => seen,
            Err(e) => panic!("not a masking refusal: {e}"),
            Ok(_) => panic!("forwarded"),
        };
        assert!(seen.ticket.is_some() && seen.detectors.is_none() && seen.policy_hash.is_none(), "only the ticket crosses: {seen:?}");
        let claims = |observed: Value| json!({
            "ts": 0, "instance": null, "ver": "t", "agent": null, "config_hash": null, "head": null,
            "request_sha256": null, "req": null, "model": null, "pii_not_scanned": false,
            "outcome": {"kind": "refused", "rule": "pii_block", "sandbox": null, "profile": null, "tenant": null},
            "observed": observed,
        });
        let open = |r: String| -> Value {
            use base64::Engine;
            serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(r.split('.').nth(1).unwrap()).unwrap()).unwrap()
        };
        let wire = serde_json::to_value(&*seen).unwrap();
        let (c2, w2) = (c.clone(), wire.clone());
        let body = open(tokio::task::spawn_blocking(move || c2.receipt(claims(w2))).await.unwrap().unwrap());
        assert_eq!(body["policy_hash"], crate::policy::policy_hash(&policy), "{body}");
        assert!(body["detectors"].as_array().is_some_and(|d| !d.is_empty()), "{body}");
        assert_eq!(body["caller_id"], "asserted", "{body}");
        assert!(body.get("sent_sha256").is_none(), "{body}");
        let again = open(tokio::task::spawn_blocking(move || c.receipt(claims(wire))).await.unwrap().unwrap());
        assert!(again.get("policy_hash").is_none() && again.get("detectors").is_none(), "a ticket is good once: {again}");
        stop.send(()).unwrap();
        h.join().unwrap();
        std::fs::remove_dir_all(&d).ok();
    }

    /// A Core that restarts with the same key is reached again; one with another key is refused
    /// until the front restarts.
    #[test]
    fn a_new_instance_key_stops_the_front_until_it_restarts() {
        let d = std::env::temp_dir().join(format!("malgra-core-client-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&d).unwrap();
        let sock = d.join("s");
        let (h, stop) = start(&d, "k1");
        let c = CoreClient::connect(sock.to_str().unwrap(), Duration::from_secs(5)).unwrap();
        let k1 = c.pubkey().unwrap().to_string();
        assert!(c.call(&json!({"op": "hello"})).is_ok());
        stop.send(()).unwrap();
        h.join().unwrap();
        let (h, stop) = start(&d, "k1");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(c.call(&json!({"op": "hello"})).unwrap()["pubkey"], k1, "the same key: reached again");
        stop.send(()).unwrap();
        h.join().unwrap();
        let (h, stop) = start(&d, "k2");
        std::thread::sleep(Duration::from_millis(200));
        c.pool.lock().unwrap().clear();
        let e = c.call(&json!({"op": "hello"})).unwrap_err();
        assert!(e.contains("restart the front") && e.contains(&k1), "{e}");
        stop.send(()).unwrap();
        h.join().unwrap();
        std::fs::remove_dir_all(&d).ok();
    }
}
