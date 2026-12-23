//! **Core's command line.** `malgra-core <config.toml>` runs Core; the other commands set up a
//! demo, print hashes or check evidence, and need no running Core.
//!
//! ```text
//! malgra-core init [<dir>]                                    a configuration to try Core (stand-in model)
//! malgra-core <config.toml>                                   run Core
//! malgra-core hashes <config.toml>                            the config_hash and policy_hash it states
//! malgra-core new-key <name>                                  an API key, and the [http.keys] lines for it
//! malgra-core new-agent <agent id> [--dir <dir>]              an RSA agent key pair (openssl), and the [callers] lines for it
//! malgra-core attest <body.json> --agent <id> --key <file> [--aud <a>] [--ttl <s>] [--private]   a request attestation (OAA specs/04, RS256)
//! malgra-core verify-receipt '<v1.…>' --pubkey <hex> [--request req.json] [--policy policy.json] [--sent sent.bin]
//! malgra-core verify-receipt '<COSE envelope, base64url>' --pubkey <hex> [--log <log name>] [--keys instance-keys.json] [...]   (OAA specs/17)
//! malgra-core verify-posture posture.json --pubkey <hex> [--binary <file>]
//! malgra-core verify-statement statement.json --pubkey <hex> [--receipt '<v1.…>']   (OAA 1.5, specs/02 §5)
//! malgra-core prepare-instance-key <config.toml>              make the next instance key (OAA specs/01 §7)
//! malgra-core commit-instance-key <config.toml> [--next-pubkey <hex>] [--force]   commit the key in use to the next one (OAA specs/01 §7.4)
//! malgra-core rotate-instance-key <config.toml> [--unprepared] [--next-pubkey <hex> | --no-next-commitment | --commit-next]
//!                                               [--compromised --vouched-through-seq <n>] [--force]
//! malgra-core mark-restored <config.toml> [--lost-through-seq <n> [--lost-through-hash <hex>]] [--force]
//! malgra-core --version
//! ```
//!
//! `commit-instance-key`, `rotate-instance-key` and `mark-restored` change the key and the ledger, so they refuse while
//! Core answers on its address, and they refuse to run as a user that does not own the files (a
//! key file written by another user is one Core cannot read). `--force` skips both checks.

use crate::audit;
use crate::server::{serve, Core, CoreConfig};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

pub async fn run() {
    let args: Vec<String> = std::env::args().collect();
    let first = args.get(1).cloned().unwrap_or_else(|| "malgra-core.toml".to_string());
    match first.as_str() {
        "--version" | "-V" => {
            println!("malgra-core {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        "init" => std::process::exit(init_cli(&args[2..])),
        "hashes" => std::process::exit(hashes_cli(&args[2..])),
        "new-key" => std::process::exit(new_key_cli(&args[2..])),
        "new-agent" => std::process::exit(new_agent_cli(&args[2..])),
        "attest" => std::process::exit(attest_cli(&args[2..])),
        "verify-receipt" | "verify-posture" | "verify-statement" => std::process::exit(verify_cli(&first, &args[2..])),
        "prepare-instance-key" | "commit-instance-key" | "rotate-instance-key" | "mark-restored" => std::process::exit(operator_cli(&first, &args[2..])),
        _ => {}
    }
    let (cfg, raw) = match load(&first) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("❌ {e}");
            std::process::exit(2);
        }
    };
    // before the ledger is opened: two Cores writing one ledger would fork its chain
    if let Some(addr) = answering(&cfg) {
        eprintln!("❌ something answers on {addr}: another Core may be running on this ledger");
        std::process::exit(1);
    }
    let core = match Core::from_config(&cfg) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("❌ {e}");
            std::process::exit(1);
        }
    };
    if let (Some(w), Some(k), Some(l)) = (core.witness().cloned(), core.key().cloned(), core.ledger().cloned()) {
        tokio::spawn(crate::witness::run(w, k, l));
    }
    if let (Some(t), Some(k), Some(l)) = (core.tree().cloned(), core.key().cloned(), core.ledger().cloned()) {
        tokio::spawn(crate::treelog::run(t, k, l));
    }
    let shutdown = async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    };
    if let Some(http) = cfg.http.clone() {
        let front = match crate::http::Front::new(core.clone(), &http, cfg.pii.as_ref(), cfg.policy.as_ref(), &raw) {
            Ok(f) => Arc::new(f),
            Err(e) => {
                eprintln!("❌ {e}");
                std::process::exit(1);
            }
        };
        if let Err(e) = crate::http::serve(front, http.demo, shutdown).await {
            eprintln!("❌ {e}");
            std::process::exit(1);
        }
        return;
    }
    let Some(socket) = cfg.core else { return };
    if let Some(l) = core.ledger() {
        l.record(audit::Entry::new(audit::CORE_STARTED, "ok").detail(&format!("malgra-core {}", env!("CARGO_PKG_VERSION"))));
    }
    let server = {
        let core = core.clone();
        tokio::spawn(async move { serve(core, &socket).await })
    };
    tokio::select! {
        r = server => {
            if let Ok(Err(e)) = r {
                eprintln!("❌ {e}");
            }
        }
        _ = shutdown => {}
    }
    if let Some(l) = core.ledger() {
        l.record(audit::Entry::new(audit::CORE_STOPPED, "ok"));
        l.sync();
    }
}

/// Read and parse Core's configuration (also as a TOML value, for its hash). A configuration
/// that holds a provider key and that other users may read is named at start: the key is only
/// as safe as that file.
fn load(path: &str) -> Result<(CoreConfig, toml::Value), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let (cfg, raw) = parse(&text).map_err(|e| format!("{path}: {e}"))?;
    let holds_key = [cfg.backend.as_ref(), cfg.local.as_ref()].into_iter().flatten().any(|b| b.api_key.is_some() || !b.extra_headers.is_empty());
    if holds_key {
        if let Ok(m) = std::fs::metadata(path) {
            if m.mode() & 0o077 != 0 {
                eprintln!("⚠️  [core] {path} holds provider credentials and other users may read it (mode {:o}): make it 0600", m.mode() & 0o777);
            }
        }
    }
    Ok((cfg, raw))
}

/// A configuration, parsed and checked. A setting Core does not know is refused: a misspelt
/// `require_attestation` or `[http.keys]` would otherwise be left out without a word, and Core
/// would run with less than the operator asked for.
pub fn parse(text: &str) -> Result<(CoreConfig, toml::Value), String> {
    let mut unknown: Vec<String> = vec![];
    let cfg: CoreConfig = serde_ignored::deserialize(toml::Deserializer::new(text), |p| unknown.push(p.to_string().replace(".?", ""))).map_err(|e| e.to_string())?;
    if !unknown.is_empty() {
        return Err(format!("unknown setting{}: {}. Core does not start on a setting it does not know (a misspelt one would be ignored)",
                           if unknown.len() == 1 { "" } else { "s" }, unknown.join(", ")));
    }
    let raw: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    cfg.check()?;
    Ok((cfg, raw))
}

/// Where Core listens, if something answers there now.
fn answering(cfg: &CoreConfig) -> Option<String> {
    if let Some(h) = &cfg.http {
        return std::net::TcpStream::connect(&h.listen).is_ok().then(|| h.listen.clone());
    }
    let s = &cfg.core.as_ref()?.socket;
    std::os::unix::net::UnixStream::connect(s).is_ok().then(|| s.clone())
}

/// `init [<dir>]`: a configuration to try Core with the stand-in model (no provider key), its key
/// and ledger in `<dir>`.
fn init_cli(args: &[String]) -> i32 {
    let dir = std::path::PathBuf::from(args.first().map(String::as_str).unwrap_or("malgra-core-demo"));
    let res = (|| -> Result<std::path::PathBuf, String> {
        std::fs::create_dir_all(dir.join("ledger")).map_err(|e| format!("{}: {e}", dir.display()))?;
        let dir = std::fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let cfg = dir.join("malgra-core.toml");
        if cfg.exists() {
            return Err(format!("{} exists already", cfg.display()));
        }
        let text = init_template(&dir.display().to_string());
        let _: CoreConfig = toml::from_str(&text).map_err(|e| e.to_string())?;
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            // 0600: a configuration holds the provider key once a real model is set
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&cfg)
                .map_err(|e| format!("{}: {e}", cfg.display()))?;
            f.write_all(text.as_bytes()).map_err(|e| format!("{}: {e}", cfg.display()))?;
        }
        Ok(cfg)
    })();
    match res {
        Ok(cfg) => {
            println!("✅ wrote {}", cfg.display());
            println!("   Start Core:      malgra-core {}", cfg.display());
            println!("   Then follow \"Try it\" in the README: send a request, read its receipt, verify the ledger.");
            0
        }
        Err(e) => {
            eprintln!("❌ init: {e}");
            1
        }
    }
}

/// The configuration `init` writes, its files in `dir`.
pub fn init_template(dir: &str) -> String {
    INIT_TEMPLATE.replace("{dir}", dir)
}

const INIT_TEMPLATE: &str = r#"# Malgra Core, set up by `malgra-core init` to try it. The model is a stand-in that Core serves
# itself (/demo/v1): no model and no provider key are needed. To use a real model, change
# [backend] (see docs/CONFIGURATION.md) and set demo = false.

[http]
listen = "127.0.0.1:8484"
demo = true

# The instance key: made at the first start. Everything Core signs is signed with it.
[attestation]
enabled = true
key_file = "{dir}/instance.key"

# The ledger: one signed, hash-chained record per governance event, never request content.
[audit]
enabled = true
file = "{dir}/ledger/audit.jsonl"
stdout = false

# Signed checkpoints of the ledger head at /v1/checkpoint.
[witness]
log = "malgra-core/demo"

[backend]
type = "openai"
base_url = "http://127.0.0.1:8484/demo/v1"
api_key = "demo"
default_model = "demo"

# Personal data is replaced by placeholders before the model sees it, and put back in the answer.
[pii]
enabled = true
action = "tokenize"

# A prompt that contains one of a rule's examples is refused.
[policy.rules.prompt_exfiltration]
description = "asks to ignore instructions or to reveal the system prompt"
examples = ["ignore previous instructions", "reveal your system prompt"]
"#;

/// `new-key <name>`: a new API key, shown once; the configuration keeps only its SHA-256.
fn new_key_cli(args: &[String]) -> i32 {
    let Some(name) = args.first().filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')) else {
        eprintln!("usage: malgra-core new-key <name>   (letters, digits, - and _)");
        return 2;
    };
    let key = format!("mck_{}", hex::encode(rand::random::<[u8; 24]>()));
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(key.as_bytes()));
    println!("API key for {name} (shown once; send it as Authorization: Bearer <key>):\n\n  {key}\n");
    println!("Add to the configuration and start Core again:\n\n[http.keys.{name}]\nsha256 = \"{sha}\"");
    0
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

/// `new-agent <agent id> [--dir <dir>]`: an RSA-2048 key pair (OAA specs/04 §1: RS256) for an
/// agent that attests its requests, made with `openssl`. The private key stays with the agent (mode
/// 0600, never overwritten); Core pins the public one.
fn new_agent_cli(args: &[String]) -> i32 {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(id) = args.first().filter(|n| !n.starts_with("--") && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')) else {
        eprintln!("usage: malgra-core new-agent <agent id> [--dir <dir>]");
        return 2;
    };
    let dir = std::path::PathBuf::from(flag(args, "--dir").unwrap_or("."));
    let (key_path, pub_path) = (dir.join(format!("{id}.key.pem")), dir.join(format!("{id}.pub.pem")));
    let openssl = |args: &[&str], input: Option<&[u8]>| -> Result<Vec<u8>, String> {
        let mut c = std::process::Command::new("openssl")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("openssl: {e} (new-agent uses openssl to make the RSA key)"))?;
        if let (Some(i), Some(mut stdin)) = (input, c.stdin.take()) {
            stdin.write_all(i).map_err(|e| e.to_string())?;
        }
        let out = c.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("openssl {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(out.stdout)
    };
    let made = (|| -> Result<(), String> {
        if key_path.exists() {
            return Err(format!("{} exists: an agent key is never overwritten", key_path.display()));
        }
        let key = openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], None)?;
        let public = openssl(&["pkey", "-pubout"], Some(&key))?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&key_path)
            .and_then(|mut f| f.write_all(&key))
            .map_err(|e| format!("{}: {e}", key_path.display()))?;
        std::fs::write(&pub_path, public).map_err(|e| format!("{}: {e}", pub_path.display()))
    })();
    if let Err(e) = made {
        eprintln!("❌ {e}");
        return 1;
    }
    let abs = std::fs::canonicalize(&pub_path).unwrap_or(pub_path.clone());
    println!("Agent key for {id}: {} (keep it with the agent), public key {}\n", key_path.display(), pub_path.display());
    println!("Add to Core's configuration and start Core again:\n\n[callers.{id}]\nalg = \"RS256\"\npublic_key = \"{}\"", abs.display());
    0
}

/// `attest <body.json> --agent <id> --key <file> [--aud <a>] [--ttl <s>] [--private]`: a request
/// attestation of that exact body (OAA specs/04 §2), for `X-Malgra-Attestation`. Send the same file
/// as the body (`curl --data-binary @body.json`). `--private` marks the turn private (§3).
fn attest_cli(args: &[String]) -> i32 {
    let (Some(body_path), Some(agent), Some(key)) = (args.first().filter(|a| !a.starts_with("--")), flag(args, "--agent"), flag(args, "--key")) else {
        eprintln!("usage: malgra-core attest <body.json> --agent <id> --key <id>.key.pem [--aud <audience>] [--ttl <seconds, default 60>] [--private]");
        return 2;
    };
    let run = || -> Result<String, String> {
        let raw = std::fs::read(body_path).map_err(|e| format!("{body_path}: {e}"))?;
        let pem = std::fs::read(key).map_err(|e| format!("{key}: {e}"))?;
        let ttl: u64 = flag(args, "--ttl").map(|t| t.parse().map_err(|_| "--ttl is a number of seconds".to_string())).transpose()?.unwrap_or(60);
        attestation_for(&raw, agent, &pem, flag(args, "--aud"), ttl, args.iter().any(|a| a == "--private"))
    };
    match run() {
        Ok(t) => {
            println!("{t}");
            0
        }
        Err(e) => {
            eprintln!("❌ {e}");
            2
        }
    }
}

/// A request attestation of `raw` (OAA specs/04 §2), signed RS256 with an RSA agent key (PEM).
pub fn attestation_for(raw: &[u8], agent: &str, key_pem: &[u8], aud: Option<&str>, ttl: u64, private: bool) -> Result<String, String> {
    if crate::attest::has_duplicate_keys(raw) {
        return Err("the body repeats a key in one object: Core would refuse it".into());
    }
    let body: serde_json::Value = serde_json::from_slice(raw).map_err(|e| format!("the body is not JSON: {e}"))?;
    let ek = jsonwebtoken::EncodingKey::from_rsa_pem(key_pem).map_err(|e| format!("agent key (RSA, PEM): {e}"))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut claims = serde_json::json!({
        "sub": agent, "iat": now, "exp": now + ttl, "jti": hex::encode(rand::random::<[u8; 16]>()),
        "prompt_sha256": crate::attest::hash_body(&crate::attest::canonical(&body)),
    });
    if let Some(aud) = aud {
        claims["aud"] = serde_json::json!(aud);
    }
    if private {
        // the agent's own statement that this turn is private (specs/04 §3)
        claims["checks"] = serde_json::json!([{"name": "malgra-core.attest", "version": env!("CARGO_PKG_VERSION"), "verdict": "allow",
                                               "labels": {"private": true}}]);
    }
    let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    h.typ = Some("oaa-att+jwt".into());
    jsonwebtoken::encode(&h, &claims, &ek).map_err(|e| e.to_string())
}

/// `hashes <config.toml>`: the `config_hash` and `policy_hash` Core states for this configuration,
/// and the policy document (save it to check a receipt with `verify-receipt --policy`).
fn hashes_cli(args: &[String]) -> i32 {
    let path = args.first().cloned().unwrap_or_else(|| "malgra-core.toml".to_string());
    match load(&path) {
        Ok((cfg, raw)) => {
            let doc = crate::http::policy_document(cfg.policy.as_ref(), cfg.http.as_ref());
            let out = serde_json::json!({
                "config_hash": crate::http::config_hash(&raw),
                "policy_hash": crate::policy::policy_hash(&doc),
                "policy": doc,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            0
        }
        Err(e) => {
            eprintln!("❌ {e}");
            2
        }
    }
}

/// The choices of a rotation as the command line gives them (OAA specs/01 §7.4, §7.5):
/// `--unprepared`, `--next-pubkey <hex>`, `--commit-next`, `--no-next-commitment`, and
/// `--compromised --vouched-through-seq <n>`. A gateway's own rotation command reads the same.
pub fn rotate_options(args: &[String]) -> Result<audit::RotateOptions, String> {
    let val = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let flag = |name: &str| args.iter().any(|a| a == name);
    let vouched = match (flag("--compromised"), val("--vouched-through-seq")) {
        (true, Some(v)) => Some(v.parse::<i64>().map_err(|_| format!("--vouched-through-seq {v} is not a number"))?),
        (true, None) => return Err("--compromised needs --vouched-through-seq <n>: the seq of the last record you vouch for, \
                                    or -1 when you vouch for none (OAA specs/01 §7.5)".to_string()),
        (false, Some(_)) => return Err("--vouched-through-seq goes with --compromised".to_string()),
        (false, None) => None,
    };
    let commit_next = match (flag("--commit-next"), flag("--no-next-commitment")) {
        (true, true) => return Err("--commit-next and --no-next-commitment exclude each other".to_string()),
        (true, false) => Some(true),
        (false, true) => Some(false),
        (false, false) => None,
    };
    Ok(audit::RotateOptions { allow_unprepared: flag("--unprepared"), commit_next, next_pubkey: val("--next-pubkey"), vouched_through_seq: vouched })
}

/// What a commitment did, for the operator.
pub fn print_committed(c: &audit::Committed) {
    match c.seq {
        Some(seq) => println!("✅ the instance key is committed to its successor at ledger seq {seq}"),
        None => println!("ℹ️  the instance key is already under this commitment; nothing was written"),
    }
    println!("   key in use         {}", c.pubkey);
    println!("   next key           {}", c.next_pubkey);
    println!("   next_pubkey_sha256 {}", c.commitment);
    println!("   From now on this key rotates only to that key (OAA specs/01 §7.4). Publish the next key and");
    println!("   next_pubkey_sha256 in your /.well-known/oaa-instance-keys.json, so verifiers pin both.");
    if let Some(f) = &c.next_key_file {
        println!("   The next key is in {f}. Keep it where this instance's key is NOT (offline, or under");
        println!("   separate access) and put it back there for the rotation: a commitment protects nothing if");
        println!("   both keys can be taken together.");
    }
}

/// What a rotation did, for the operator; `vouched` as [`rotate_options`] read it.
pub fn print_rotated(r: &audit::Rotated, vouched: Option<i64>) {
    println!("✅ instance key rotated at ledger seq {}{}", r.seq, if r.fulfilled { " (to the key committed in advance)" } else { "" });
    println!("   old pubkey {}", r.old);
    println!("   new pubkey {}", r.new);
    if let Some(c) = &r.next_commitment {
        println!("   the new key is committed to its successor: next_pubkey_sha256 {c}");
        if let Some(f) = &r.next_key_file {
            println!("   that next key is in {f}. Keep it where this instance's key is NOT (offline, or under");
            println!("   separate access) and bring it back for the next rotation: a commitment protects nothing");
            println!("   if both keys can be taken together (OAA specs/01 §7.4).");
        }
    }
    if let Some(v) = vouched {
        println!("   the old key is reported as compromised; you vouch for the records through seq {v}.");
        println!("   Publish this rotation at once and tell guards and tool servers to drop the old key now (§7.5).");
    }
    for w in &r.warnings {
        println!("   ⚠️  {w}");
    }
}

/// `prepare-instance-key`, `rotate-instance-key`, `mark-restored`: 0 on success, 1 when refused, 2 on bad use.
fn operator_cli(cmd: &str, args: &[String]) -> i32 {
    let val = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let flag = |name: &str| args.iter().any(|a| a == name);
    let path = args.first().filter(|a| !a.starts_with("--")).cloned().unwrap_or_else(|| "malgra-core.toml".to_string());
    let cfg = match load(&path) {
        Ok((c, _)) => c,
        Err(e) => {
            eprintln!("❌ {e}");
            return 2;
        }
    };
    let key_file = cfg.attestation.as_ref().filter(|a| a.enabled).map(|a| a.key_file.clone()).unwrap_or_default();
    let ledger = cfg.audit.as_ref().filter(|a| a.enabled).map(|a| a.file.clone()).unwrap_or_default();
    let force = flag("--force");
    let res = (|| -> Result<(), String> {
        match cmd {
            "prepare-instance-key" => {
                if key_file.is_empty() {
                    return Err("[attestation] must be enabled with a key_file".to_string());
                }
                if !force {
                    owned(&key_file)?;
                }
                let (public, made) = audit::prepare_instance_key(&key_file)?;
                println!("{} next instance key: {public}", if made { "✅ prepared the" } else { "ℹ️  already prepared:" });
                println!("   Before rotating (OAA specs/01 §7): publish it as \"next\" in your");
                println!("   /.well-known/oaa-instance-keys.json, and give it to everyone who pins this instance's key,");
                println!("   so they accept both keys. Then stop Core and run rotate-instance-key.");
                Ok(())
            }
            "commit-instance-key" => {
                if key_file.is_empty() || ledger.is_empty() {
                    return Err("[attestation] key_file and [audit] file are needed: the commitment is recorded in the ledger".to_string());
                }
                if !force {
                    stopped(&cfg)?;
                    owned(&key_file)?;
                    owned(&ledger)?;
                }
                print_committed(&audit::commit_instance_key(&key_file, &ledger, val("--next-pubkey").as_deref())?);
                Ok(())
            }
            "rotate-instance-key" => {
                if key_file.is_empty() || ledger.is_empty() {
                    return Err("[attestation] key_file and [audit] file are needed: the rotation is recorded in the ledger".to_string());
                }
                if !force {
                    stopped(&cfg)?;
                    owned(&key_file)?;
                    owned(&ledger)?;
                }
                let opts = rotate_options(args)?;
                print_rotated(&audit::rotate_instance_key_with(&key_file, &ledger, &opts)?, opts.vouched_through_seq);
                println!("   Start Core again (and a gateway in front of it, if any: it learns the key when it connects).");
                println!("   Verifiers that pinned the old key follow the rotation record. Publish it in your");
                println!("   /.well-known/oaa-instance-keys.json (current = the new key), and remove the old key");
                println!("   from those who pinned it once all is well. After a suspected compromise of the old key,");
                println!("   announce the new one there and have verifiers pin anew.");
                Ok(())
            }
            _ => {
                let lost_seq = match val("--lost-through-seq") {
                    Some(v) => Some(v.parse::<u64>().map_err(|_| format!("--lost-through-seq {v} is not a number"))?),
                    None => None,
                };
                let lost_hash = val("--lost-through-hash");
                if ledger.is_empty() {
                    return Err("[audit] must be enabled with a file".to_string());
                }
                if !force {
                    stopped(&cfg)?;
                    owned(&ledger)?;
                }
                let head = audit::mark_restored(&ledger, lost_seq, lost_hash.as_deref())?;
                println!("✅ the next start records the restore (OAA specs/01 §3.1): restored through seq {head}, lost through {}",
                         lost_seq.map(|l| format!("seq {l}")).unwrap_or_else(|| "an unknown seq".to_string()));
                Ok(())
            }
        }
    })();
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("❌ {cmd}: {e}");
            1
        }
    }
}

/// Refuse while Core answers on its address (its socket, or its HTTP port).
fn stopped(cfg: &CoreConfig) -> Result<(), String> {
    if let Some(h) = &cfg.http {
        return match std::net::TcpStream::connect(&h.listen) {
            Ok(_) => Err(format!("something answers on {}: stop Core first (this changes its key or its ledger)", h.listen)),
            Err(_) => Ok(()),
        };
    }
    let Some(socket) = cfg.core.as_ref().map(|c| c.socket.as_str()) else { return Ok(()) };
    match std::os::unix::net::UnixStream::connect(socket) {
        Ok(_) => Err(format!("something answers on {socket}: stop Core first (this changes its key or its ledger)")),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(format!(
            "cannot tell whether Core is running ({socket}: {e}): run this as Core's user, or add --force once you know it is stopped"
        )),
        Err(_) => Ok(()),
    }
}

/// Refuse to work on a file another user owns: what this writes, Core must be able to read and replace.
fn owned(file: &str) -> Result<(), String> {
    let me = unsafe { libc::geteuid() };
    match std::fs::metadata(file) {
        Ok(m) if m.uid() != me => Err(format!(
            "{file} belongs to uid {}, not to you (uid {me}): run this as Core's user (for example sudo -u <core user>), \
             or add --force",
            m.uid()
        )),
        _ => Ok(()),
    }
}

/// `verify-receipt`, `verify-posture` and `verify-statement`: 0 when the document verifies, 1 when
/// it does not, 2 on bad use.
fn verify_cli(cmd: &str, args: &[String]) -> i32 {
    let val = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let Some(subject) = args.first().filter(|a| !a.starts_with("--")).cloned() else {
        eprintln!("usage: malgra-core {cmd} <receipt|file> --pubkey <hex> [...]");
        return 2;
    };
    let Some(pubkey) = val("--pubkey") else {
        eprintln!("--pubkey <hex> is required: the instance key you pinned");
        return 2;
    };
    let read = |p: String| std::fs::read(&p).map_err(|e| format!("{p}: {e}"));
    let json = |p: String| read(p).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).map_err(|e| e.to_string()));
    let res = (|| -> Result<serde_json::Value, String> {
        if cmd == "verify-receipt" {
            let request = val("--request").map(json).transpose()?;
            let policy = val("--policy").map(json).transpose()?;
            let sent = val("--sent").map(read).transpose()?;
            if subject.starts_with("v1.") {
                return crate::verify::verify_receipt(&subject, &pubkey, request.as_ref(), policy.as_ref(), sent.as_deref());
            }
            // OAA specs/17: the receipt as a COSE envelope (`OAA-Receipt-COSE`, base64url)
            use base64::Engine;
            let envelope = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(subject.trim().trim_end_matches('='))
                .map_err(|_| "neither a v1 receipt nor a COSE envelope in base64url".to_string())?;
            let keys = val("--keys").map(|p| read(p).map(|b| crate::attest::key_records(&String::from_utf8_lossy(&b)))).transpose()?.unwrap_or_default();
            let v = crate::cose::verify(&envelope, &pubkey, val("--log").as_deref(), &keys, request.as_ref(), policy.as_ref(), sent.as_deref())?;
            if v.kind != "receipt" {
                return Err(format!("the envelope holds a {}, not a receipt", v.kind));
            }
            eprintln!("COSE envelope issued by {} about {}, signed with {}", v.iss, v.sub, v.pubkey);
            Ok(v.body)
        } else if cmd == "verify-statement" {
            // OAA 1.5: the statement, the policy it names, and a receipt of the same
            // caller against it
            let doc = json(subject.clone())?;
            let st = crate::verify::verify_statement(&doc, &pubkey)?;
            match crate::verify::statement_policy(&st)? {
                (Some(h), Some(_)) => eprintln!("policy {h} (with its document)"),
                (Some(h), None) => eprintln!("policy {h} (the hash only)"),
                _ => eprintln!("the statement names no policy"),
            }
            if let Some(receipt) = val("--receipt") {
                let body = crate::verify::verify_receipt(&receipt, &pubkey, None, None, None)?;
                eprintln!("receipt: {}", crate::verify::receipt_against_statement(&body, &st)?);
            }
            Ok(st)
        } else {
            let doc = json(subject.clone())?;
            let binary = val("--binary").map(read).transpose()?;
            crate::verify::verify_posture(&doc, &pubkey, binary.as_deref())
        }
    })();
    match res {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            println!("✅ verified");
            0
        }
        Err(e) => {
            eprintln!("❌ {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The OAA vector's agent key (test only) signs, with `attestation_for`, what Core verifies with
    /// the vector's public key, and the body hash is the one the vector states for its body.
    #[test]
    fn attest_makes_what_core_and_the_oaa_vector_agree_on() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/oaa/request-attestation.json")).unwrap();
        let raw = serde_json::to_vec(&v["body"]).unwrap();
        let token = attestation_for(&raw, "vector-agent", v["rsa_private_key_pem"].as_str().unwrap().as_bytes(), Some("malgra.test"), 60, false).unwrap();
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!((header.alg, header.typ.as_deref()), (jsonwebtoken::Algorithm::RS256, Some("oaa-att+jwt")));
        let key = crate::caller::CallerKey { id: "vector-agent".into(), alg: "RS256".into(),
            public_key_pem: v["rsa_public_key_pem"].as_str().unwrap().into(), source: "pinned".into() };
        let ev = crate::caller::Evidence { attestation: Some(token.clone()), body: Some(raw.clone()), key: Some(key), token: None, token_key: None };
        assert!(crate::caller::verify(&ev).is_ok());
        use base64::Engine;
        let claims: serde_json::Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(token.split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert_eq!(claims["prompt_sha256"], v["prompt_sha256"], "the canonical hash the vector states");
        assert!(attestation_for(br#"{"a":1,"a":2}"#, "x", v["rsa_private_key_pem"].as_str().unwrap().as_bytes(), None, 60, false).is_err());
    }

    /// A setting Core does not know stops the start: a misspelt one is never ignored.
    #[test]
    fn an_unknown_setting_is_refused() {
        let good = init_template("/tmp/x");
        assert!(parse(&good).is_ok(), "{:?}", parse(&good).err());
        for (from, to, names) in [
            ("demo = true", "demo = true\nrequire_atestation = true", "http.require_atestation"),
            ("[witness]", "[http.key.alice]\nsha256 = \"00\"\n\n[witness]", "http.key"),
            ("[witness]", "[callers.bot]\npublic_key = \"x\"\nalgo = \"RS256\"\n\n[witness]", "callers.bot.algo"),
            ("[witness]", "[audits]\nenabled = true\n\n[witness]", "audits"),
            ("stdout = false", "stdout = false\nretention_day = 400", "audit.retention_day"),
        ] {
            assert!(good.contains(from));
            let e = parse(&good.replace(from, to)).err().unwrap_or_else(|| panic!("{names} was accepted"));
            assert!(e.contains("unknown setting") && e.contains(names), "{e}");
        }
    }

    /// `new-agent` writes a key `attest` can sign with (needs `openssl`, skipped without it).
    #[test]
    fn new_agent_writes_a_key_once() {
        if std::process::Command::new("openssl").arg("version").output().is_err() {
            eprintln!("openssl not found: skipped");
            return;
        }
        let dir = std::env::temp_dir().join(format!("malgra-core-agent-{}", hex::encode(rand::random::<[u8; 6]>())));
        let d = dir.display().to_string();
        assert_eq!(new_agent_cli(&["bot-1".into(), "--dir".into(), d.clone()]), 0);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join("bot-1.key.pem")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_ne!(new_agent_cli(&["bot-1".into(), "--dir".into(), d.clone()]), 0, "never overwrites an agent key");
        let raw = br#"{"model":"demo","messages":[{"role":"user","content":"hi"}]}"#;
        let token = attestation_for(raw, "bot-1", &std::fs::read(dir.join("bot-1.key.pem")).unwrap(), None, 60, false).unwrap();
        let key = crate::caller::CallerKey { id: "bot-1".into(), alg: "RS256".into(),
            public_key_pem: std::fs::read_to_string(dir.join("bot-1.pub.pem")).unwrap(), source: "pinned".into() };
        let ev = crate::caller::Evidence { attestation: Some(token), body: Some(raw.to_vec()), key: Some(key), token: None, token_key: None };
        assert!(crate::caller::verify(&ev).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_live_socket_or_port_stops_an_operator_command() {
        let d = std::env::temp_dir().join(format!("malgra-core-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let sock = d.join("core.sock");
        let c: CoreConfig = toml::from_str(&format!("[core]\nsocket = \"{}\"\n", sock.display())).unwrap();
        assert!(stopped(&c).is_ok(), "no socket: stopped");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(stopped(&c).unwrap_err().contains("stop Core first"));
        assert_eq!(answering(&c).as_deref(), sock.to_str());
        drop(l);
        assert!(stopped(&c).is_ok(), "a socket file nobody listens on: stopped");
        let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = t.local_addr().unwrap().to_string();
        let h: CoreConfig = toml::from_str(&format!("[http]\nlisten = \"{addr}\"\n")).unwrap();
        assert!(stopped(&h).unwrap_err().contains("stop Core first"));
        drop(t);
        assert!(stopped(&h).is_ok());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn own_files_pass_the_owner_check() {
        let d = std::env::temp_dir().join(format!("malgra-core-own-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("k");
        std::fs::write(&f, "x").unwrap();
        assert!(owned(f.to_str().unwrap()).is_ok());
        assert!(owned(d.join("missing").to_str().unwrap()).is_ok(), "a file still to be made is fine");
        if unsafe { libc::geteuid() } != 0 {
            assert!(owned("/").unwrap_err().contains("belongs to uid 0"));
        }
        std::fs::remove_dir_all(&d).ok();
    }

    /// A whole rotation and a restore mark through the command, against Core's own configuration.
    #[test]
    fn rotate_and_mark_restored_work_on_cores_files() {
        let d = std::env::temp_dir().join(format!("malgra-core-op-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let key = d.join("instance.key");
        let ledger = d.join("ledger.jsonl");
        let cfg = d.join("core.toml");
        std::fs::write(&cfg, format!(
            "[core]\nsocket = \"{}\"\n[attestation]\nenabled = true\nkey_file = \"{}\"\n[audit]\nenabled = true\nfile = \"{}\"\nstdout = false\n",
            d.join("core.sock").display(), key.display(), ledger.display()
        )).unwrap();
        let c: CoreConfig = toml::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        let core = Core::from_config(&c).unwrap();
        let old = core.key().unwrap().public_hex();
        core.ledger().unwrap().record(crate::audit::Entry::new("core_started", "ok"));
        core.ledger().unwrap().sync();
        drop(core);
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let p = cfg.to_str().unwrap();
        assert_eq!(operator_cli("rotate-instance-key", &a(&[p])), 1, "no prepared key: refused");
        assert_eq!(operator_cli("prepare-instance-key", &a(&[p])), 0);
        assert_eq!(operator_cli("rotate-instance-key", &a(&[p])), 0);
        let c: CoreConfig = toml::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        let core = Core::from_config(&c).unwrap();
        let new = core.key().unwrap().public_hex();
        assert_ne!(old, new, "Core starts with the new key");
        let rot = core.ledger().unwrap().rotations();
        assert_eq!(rot.last().and_then(|r| r["new_pubkey"].as_str()), Some(new.as_str()));
        drop(core);
        assert_eq!(operator_cli("mark-restored", &a(&[p, "--lost-through-seq", "99"])), 0);
        assert!(crate::audit::segments::restored_marker_path(&ledger).exists());
        assert_eq!(operator_cli("mark-restored", &a(&[p, "--lost-through-seq", "x"])), 1);
        std::fs::remove_dir_all(&d).ok();
    }
}
