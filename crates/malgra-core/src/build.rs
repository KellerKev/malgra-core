//! **Which build is running** (OAA 1.2, specs/02 §1 `build`): where the source of the code that holds
//! the instance key is published, the commit it was built from, and the SHA-256 of the binary that
//! runs. A verifier that holds the published binary, or rebuilds the source at that commit with
//! the reproducible build, checks the hash.
//!
//! The commit comes from the build (`MALGRA_CORE_COMMIT`, else `git rev-parse HEAD` when the build
//! ran in a checkout); the source from `MALGRA_CORE_SOURCE` at build time, none when unset (a build
//! whose source is not public). The hash is of this process's own executable, read once.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// SHA-256 (hex) of the running executable; `None` when it cannot be read.
pub fn binary_sha256() -> Option<&'static str> {
    static H: OnceLock<Option<String>> = OnceLock::new();
    H.get_or_init(|| {
        let path = std::env::current_exe().ok()?;
        let mut f = std::fs::File::open(path).ok()?;
        let mut h = Sha256::new();
        std::io::copy(&mut f, &mut h).ok()?;
        Some(hex::encode(h.finalize()))
    })
    .as_deref()
}

pub fn commit() -> Option<&'static str> {
    option_env!("MALGRA_CORE_COMMIT").filter(|c| !c.is_empty())
}

pub fn source() -> Option<&'static str> {
    option_env!("MALGRA_CORE_SOURCE").filter(|c| !c.is_empty())
}

/// The posture's `build` object.
pub fn info() -> Value {
    json!({"source": source(), "commit": commit(), "sha256": binary_sha256()})
}
