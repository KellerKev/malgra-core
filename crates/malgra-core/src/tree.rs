//! **The ledger as a Merkle tree** (OAA 1.3, specs/16).
//!
//! The record hashes are the leaves of the tree of RFC 6962 / RFC 9162 §2.1: leaf `i` is the 32
//! bytes of the `hash` of the record with `seq` `i`, so a ledger whose head is `seq` `n` has a
//! tree of size `n + 1`. A **checkpoint** commits to a size and its root; it is a C2SP
//! tlog-checkpoint (a signed note), signed with the instance key. A witness cosigns a checkpoint
//! only against a proof that its tree extends the one it cosigned before
//! ([`crate::witness`]), and anyone can be shown that one record is in a cosigned tree with a few
//! hashes and no record.
//!
//! This module holds the tree arithmetic, the note formats and the **hash file** next to the
//! ledger (`<stem>.tree`): every record's hash since `seq` 0, kept when the records themselves are
//! deleted (specs/12), so that proofs can still be given for them. The file is a cache of what the
//! ledger says and is checked against it at every start ([`TreeStore::open`]): the hashes of the
//! records still held must be the ledger's, and the part that was deleted must have exactly the
//! peaks the `ledger_pruned` record states (`tree_peaks`). A file that is missing or disagrees is
//! rebuilt from the ledger.

use base64::Engine;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub type Hash = [u8; 32];

/// Signature types of c2sp.org/signed-note: the log's own Ed25519 signature, and a timestamped
/// Ed25519 witness cosignature (c2sp.org/tlog-cosignature).
pub const NOTE_ED25519: u8 = 0x01;
pub const NOTE_COSIGNATURE_ED25519: u8 = 0x04;

/// A witness's time and the gateway's clock may differ by this much (specs/16 §3).
pub const WITNESS_LEEWAY_SECS: u64 = 300;

/// The hash of the empty tree: SHA-256 of the empty string.
pub fn empty_root() -> Hash {
    Sha256::digest(b"").into()
}

pub fn leaf_hash(entry: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(entry);
    h.finalize().into()
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn hash_from_hex(s: &str) -> Option<Hash> {
    if s.len() != 64 {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// The largest power of two smaller than `n` (`n` > 1).
fn split(n: u64) -> u64 {
    1u64 << (63 - (n - 1).leading_zeros())
}

/// A tree as its compact range: the roots of the perfect subtrees that cover its leaves, leftmost
/// (largest) first, one for each 1-bit of its size. It grows a leaf at a time and can start from
/// the peaks a `ledger_pruned` record states for the deleted part (specs/16 §6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Compact {
    size: u64,
    peaks: Vec<Hash>,
}

impl Compact {
    pub fn new() -> Compact {
        Compact::default()
    }

    pub fn from_peaks(size: u64, peaks: Vec<Hash>) -> Result<Compact, String> {
        if peaks.len() != size.count_ones() as usize {
            return Err(format!("a tree of {size} leaves has {} peak(s), got {}", size.count_ones(), peaks.len()));
        }
        Ok(Compact { size, peaks })
    }

    /// Add the next leaf: the record hash of `seq` = the size before.
    pub fn add(&mut self, entry: &Hash) {
        let mut h = leaf_hash(entry);
        let mut s = self.size;
        while s & 1 == 1 {
            let left = self.peaks.pop().unwrap_or_else(empty_root);
            h = node_hash(&left, &h);
            s >>= 1;
        }
        self.peaks.push(h);
        self.size += 1;
    }

    pub fn root(&self) -> Hash {
        let mut it = self.peaks.iter().rev();
        let Some(last) = it.next() else { return empty_root() };
        let mut h = *last;
        for left in it {
            h = node_hash(left, &h);
        }
        h
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn peaks(&self) -> &[Hash] {
        &self.peaks
    }
}

/// The root of the tree over these leaf hashes (already hashed as leaves), RFC 9162 §2.1.1.
fn mem_root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let k = split(n as u64) as usize;
            node_hash(&mem_root(&leaves[..k]), &mem_root(&leaves[k..]))
        }
    }
}

/// RFC 9162 §2.1.3.1: the audit path of leaf `index` in the tree of `size` leaves. `sub(lo, hi)`
/// gives the hash of the subtree over leaves `lo..hi`.
pub fn inclusion_path(index: u64, size: u64, sub: &mut dyn FnMut(u64, u64) -> Result<Hash, String>) -> Result<Vec<Hash>, String> {
    if index >= size {
        return Err("inclusion proof: index or size out of range".into());
    }
    let (mut lo, mut hi, mut m) = (0u64, size, index);
    let mut out = Vec::new();
    while hi - lo > 1 {
        let k = split(hi - lo);
        if m < k {
            out.push(sub(lo + k, hi)?);
            hi = lo + k;
        } else {
            out.push(sub(lo, lo + k)?);
            lo += k;
            m -= k;
        }
    }
    out.reverse();
    Ok(out)
}

/// RFC 9162 §2.1.4.1: the proof that the tree of the first `old` leaves is a prefix of the tree of
/// the first `new`. Empty when `old` is 0 or equals `new`.
pub fn consistency_path(old: u64, new: u64, sub: &mut dyn FnMut(u64, u64) -> Result<Hash, String>) -> Result<Vec<Hash>, String> {
    if old > new {
        return Err("consistency proof: sizes out of range".into());
    }
    if old == 0 || old == new {
        return Ok(vec![]);
    }
    let (mut lo, mut hi, mut m, mut whole) = (0u64, new, old, true);
    let mut out = Vec::new();
    loop {
        if m == hi - lo {
            if !whole {
                out.push(sub(lo, hi)?);
            }
            break;
        }
        let k = split(hi - lo);
        if m <= k {
            out.push(sub(lo + k, hi)?);
            hi = lo + k;
        } else {
            out.push(sub(lo, lo + k)?);
            lo += k;
            m -= k;
            whole = false;
        }
    }
    out.reverse();
    Ok(out)
}

/// RFC 9162 §2.1.3.2.
pub fn verify_inclusion(entry: &Hash, index: u64, size: u64, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnode, mut snode, mut r) = (index, size - 1, leaf_hash(entry));
    for p in proof {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            if fnode & 1 == 0 {
                while fnode != 0 && fnode & 1 == 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && r == *root
}

/// RFC 9162 §2.1.4.2, with the two cases it leaves to the caller: an empty tree is a prefix of
/// every tree, and a tree is consistent with itself only when the roots are equal. Both take an
/// empty proof (c2sp.org/tlog-witness).
pub fn verify_consistency(old: u64, new: u64, old_root: &Hash, new_root: &Hash, proof: &[Hash]) -> bool {
    if old > new {
        return false;
    }
    if old == 0 {
        return proof.is_empty() && *old_root == empty_root() && (new > 0 || *new_root == empty_root());
    }
    if old == new {
        return proof.is_empty() && old_root == new_root;
    }
    if proof.is_empty() {
        return false;
    }
    let mut path: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if old & (old - 1) == 0 {
        path.push(*old_root);
    }
    path.extend_from_slice(proof);
    let (mut fnode, mut snode) = (old - 1, new - 1);
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fnode & 1 == 0 {
                while fnode != 0 && fnode & 1 == 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && fr == *old_root && sr == *new_root
}

// ------------------------------------------------------------------ signed notes and checkpoints

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Standard base64 with padding, canonical: what was decoded encodes back to the same text.
fn b64_strict(s: &str) -> Result<Vec<u8>, String> {
    let raw = base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| "not base64".to_string())?;
    if b64(&raw) != s {
        return Err("base64 is not in canonical form".into());
    }
    Ok(raw)
}

/// A key name of c2sp.org/signed-note: not empty, at most 255 bytes, no space, `+` or control
/// character.
pub fn note_name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && !name.chars().any(|c| c.is_whitespace() || c == '+' || c.is_control())
}

/// A ledger's log name (specs/16 §2): a note name that is a domain and a path.
pub fn log_name_ok(name: &str) -> bool {
    note_name_ok(name) && name.contains('.') && name.contains('/')
}

/// c2sp.org/signed-note: the first four bytes of SHA-256(name, LF, signature type, key).
pub fn note_key_id(name: &str, sig_type: u8, pubkey: &[u8]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([b'\n', sig_type]);
    h.update(pubkey);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

/// The verifier key a C2SP witness or client is configured with: for a ledger its log name and
/// instance key (type `0x01`), for a witness its name and key (type `0x04`).
pub fn vkey(name: &str, pubkey: &Hash, sig_type: u8) -> Result<String, String> {
    if !note_name_ok(name) {
        return Err("a verifier key needs a name without spaces or '+'".into());
    }
    let mut raw = vec![sig_type];
    raw.extend_from_slice(pubkey);
    Ok(format!("{name}+{}+{}", hex::encode(note_key_id(name, sig_type, pubkey)), b64(&raw)))
}

/// `(name, signature type, public key)` of a verifier key; its key id must be the one the name,
/// type and key give.
pub fn parse_vkey(text: &str) -> Result<(String, u8, Vec<u8>), String> {
    let mut parts = text.trim().splitn(3, '+');
    let (Some(name), Some(kid), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("not a verifier key: {text:?}"));
    };
    if !note_name_ok(name) {
        return Err(format!("not a verifier key: {text:?}"));
    }
    let raw = b64_strict(key).map_err(|e| format!("verifier key of {name}: {e}"))?;
    if raw.len() < 2 {
        return Err(format!("verifier key of {name}: no key"));
    }
    let (sig_type, pubkey) = (raw[0], &raw[1..]);
    if (sig_type == NOTE_ED25519 || sig_type == NOTE_COSIGNATURE_ED25519) && pubkey.len() != 32 {
        return Err(format!("verifier key of {name}: an ed25519 key is 32 bytes"));
    }
    if hex::encode(note_key_id(name, sig_type, pubkey)) != kid.to_ascii_lowercase() {
        return Err(format!("verifier key of {name}: the key id is not the one its name and key give"));
    }
    Ok((name.to_string(), sig_type, pubkey.to_vec()))
}

/// The note text of a checkpoint (c2sp.org/tlog-checkpoint): origin, size, root, each with its
/// line feed. This is what the gateway signs and what a witness cosigns.
pub fn checkpoint_text(origin: &str, size: u64, root: &Hash) -> String {
    format!("{origin}\n{size}\n{}\n", b64(root))
}

/// One signature line of a note: `— <name> <base64(key id || signature)>` and a line feed.
pub fn signature_line(name: &str, key_id: &[u8; 4], sig: &[u8]) -> String {
    let mut raw = key_id.to_vec();
    raw.extend_from_slice(sig);
    format!("\u{2014} {name} {}\n", b64(&raw))
}

/// A parsed checkpoint: `text` is the signed note text, `signatures` the note's signature lines as
/// (key name, key id, signature bytes).
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: Hash,
    pub text: String,
    pub signatures: Vec<(String, [u8; 4], Vec<u8>)>,
    pub extensions: Vec<String>,
}

fn decimal(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return Err(format!("not a decimal number without leading zeros: {s:?}"));
    }
    s.parse::<u64>().map_err(|_| format!("number too large: {s:?}"))
}

fn parse_signature_line(line: &str) -> Result<(String, [u8; 4], Vec<u8>), String> {
    let bad = || "not a signed note: malformed signature line".to_string();
    let rest = line.strip_prefix("\u{2014} ").ok_or_else(bad)?;
    let (name, sig) = rest.rsplit_once(' ').ok_or_else(bad)?;
    if !note_name_ok(name) {
        return Err(bad());
    }
    let raw = b64_strict(sig)?;
    if raw.len() < 5 {
        return Err("not a signed note: signature too short".into());
    }
    Ok((name.to_string(), [raw[0], raw[1], raw[2], raw[3]], raw[4..].to_vec()))
}

/// The signature lines of a witness's answer to `add-checkpoint`: one or more lines, each ended by
/// a line feed.
pub fn parse_signature_lines(text: &str) -> Result<Vec<(String, [u8; 4], Vec<u8>)>, String> {
    if !text.ends_with('\n') {
        return Err("signature lines do not end with a line feed".into());
    }
    text[..text.len() - 1].split('\n').map(parse_signature_line).collect()
}

pub fn parse_checkpoint(note: &str) -> Result<Checkpoint, String> {
    if !note.ends_with('\n') {
        return Err("not a signed note: it does not end with a line feed".into());
    }
    if note.chars().any(|c| (c as u32) < 0x20 && c != '\n') {
        return Err("not a signed note: control characters".into());
    }
    let cut = note.rfind("\n\n").ok_or("not a signed note: no blank line before the signatures")?;
    let (text, sigs) = (&note[..cut + 1], &note[cut + 2..]);
    if sigs.is_empty() {
        return Err("not a signed note: no signature".into());
    }
    let signatures = parse_signature_lines(sigs)?;
    for (i, a) in signatures.iter().enumerate() {
        if signatures[..i].iter().any(|b| b.0 == a.0 && b.1 == a.1) {
            return Err("checkpoint with two signature lines of one key".into());
        }
    }
    let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
    if lines.len() < 3 || lines.iter().any(|l| l.is_empty()) {
        return Err("not a checkpoint: it needs an origin, a size and a root hash, and no empty line".into());
    }
    if !note_name_ok(lines[0]) {
        return Err("checkpoint with an origin that is not a log name".into());
    }
    let root: Hash = b64_strict(lines[2])?.try_into().map_err(|_| "checkpoint whose root hash is not 32 bytes".to_string())?;
    Ok(Checkpoint {
        origin: lines[0].to_string(),
        size: decimal(lines[1])?,
        root,
        text: text.to_string(),
        signatures,
        extensions: lines[3..].iter().map(|s| s.to_string()).collect(),
    })
}

/// What specs/16 §2 asks of a ledger's checkpoint beyond the C2SP format.
pub fn check_oaa_checkpoint(cp: &Checkpoint) -> Result<(), String> {
    if !log_name_ok(&cp.origin) {
        return Err(format!("checkpoint of {:?}: a ledger's log name is a domain and a path", cp.origin));
    }
    if !cp.extensions.is_empty() {
        return Err(format!("checkpoint of {} records has extension lines, which a ledger's checkpoint does not have", cp.size));
    }
    if cp.size == 0 {
        return Err("a ledger has no empty checkpoint".into());
    }
    Ok(())
}

/// What an ed25519 witness signs (c2sp.org/tlog-cosignature): a label, its own time, then the
/// checkpoint's note text.
pub fn cosignature_message(ts: u64, checkpoint_text: &str) -> Vec<u8> {
    let mut m = format!("cosignature/v1\ntime {ts}\n").into_bytes();
    m.extend_from_slice(checkpoint_text.as_bytes());
    m
}

/// The instance key (of those given, hex) that signed this checkpoint as the log. A signature line
/// that names one of them and does not verify makes the whole note invalid.
pub fn checkpoint_log_key(cp: &Checkpoint, instance_keys: &[String]) -> Result<String, String> {
    let mut found: Option<String> = None;
    for key in instance_keys {
        let Some(pubkey) = hash_from_hex(key) else { continue };
        let kid = note_key_id(&cp.origin, NOTE_ED25519, &pubkey);
        for (name, k, sig) in &cp.signatures {
            if *name == cp.origin && *k == kid {
                if !crate::attest::verify_sig(key, cp.text.as_bytes(), &hex::encode(sig)) {
                    return Err(format!("checkpoint of size {}: the log's signature is invalid", cp.size));
                }
                found.get_or_insert_with(|| key.to_ascii_lowercase());
            }
        }
    }
    found.ok_or_else(|| format!("checkpoint of size {} is not signed with the instance key in force there", cp.size))
}

/// The time at which the witness `name` with ed25519 key `pubkey` (hex) cosigned the note text
/// `text`, from the signature lines given; `None` when none of them is this witness's. A line that
/// names this witness's key and does not verify is an error.
pub fn cosignature_time(text: &str, signatures: &[(String, [u8; 4], Vec<u8>)], name: &str, pubkey: &str) -> Result<Option<u64>, String> {
    let key = hash_from_hex(pubkey).ok_or("the witness key is not 64 hex characters")?;
    let kid = note_key_id(name, NOTE_COSIGNATURE_ED25519, &key);
    let mut out = None;
    for (n, k, sig) in signatures {
        if n != name || *k != kid {
            continue;
        }
        if sig.len() != 8 + 64 {
            return Err(format!("cosignature of {name}: not a timestamp and an ed25519 signature"));
        }
        let ts = u64::from_be_bytes(sig[..8].try_into().unwrap_or([0; 8]));
        if !crate::attest::verify_sig(pubkey, &cosignature_message(ts, text), &hex::encode(&sig[8..])) {
            return Err(format!("cosignature of {name} is invalid"));
        }
        out = Some(out.map_or(ts, |t: u64| t.min(ts)));
    }
    Ok(out)
}

/// The gateway's signed checkpoint: the note text and its signature line (specs/16 §2). `key`
/// must hold the private key: a checkpoint is never signed for a front.
pub fn sign_checkpoint(key: &crate::attest::InstanceKey, origin: &str, size: u64, root: &Hash) -> Result<String, String> {
    use ed25519_dalek::Signer;
    if !log_name_ok(origin) {
        return Err(format!("the log name {origin:?} is not a domain and a path without spaces or '+' (OAA specs/16 §2)"));
    }
    if size == 0 {
        return Err("a ledger has no empty checkpoint".into());
    }
    let signing = key.signing_key().ok_or("only the holder of the instance key signs a checkpoint")?;
    let text = checkpoint_text(origin, size, root);
    let sig = signing.sign(text.as_bytes()).to_bytes();
    let public = signing.verifying_key().to_bytes();
    Ok(format!("{text}\n{}", signature_line(origin, &note_key_id(origin, NOTE_ED25519, &public), &sig)))
}

// ------------------------------------------------------------------ the hash file

/// Perfect subtrees of 2^8 leaves and larger are kept in memory; smaller ones are hashed from the
/// file when a proof needs them (at most 255 leaf hashes on each side of a path).
const BLOCK_BITS: u32 = 8;
const BLOCK: u64 = 1 << BLOCK_BITS;
const MAGIC: &[u8; 8] = b"OAATREE1";
const HEADER: u64 = 16;

/// `<stem>.tree` next to the ledger: every record's hash from `base` on, 32 bytes each, after a
/// header that names `base`. `base` is 0 for a ledger whose hashes were kept from its first
/// record; it is the first record held when the file had to be rebuilt after a deletion, and the
/// deleted part is then known only by its peaks (`tree_peaks`, specs/16 §6): everything about the
/// records still held can be proved, a deleted record's own inclusion cannot.
pub struct TreeStore {
    file: std::fs::File,
    path: PathBuf,
    base: u64,
    base_peaks: Vec<Hash>,
    size: u64,
    /// `upper[l][j]`: the root of the perfect subtree over leaves `j << (8 + l) .. (j + 1) << (8 + l)`,
    /// for the subtrees that lie at or after `base_block` (the first block boundary at or after `base`).
    upper: Vec<Vec<Hash>>,
    /// Hashes that could not be written yet (the disk refused): written before the next one.
    unwritten: Vec<Hash>,
}

/// What [`TreeStore::open`] did, for the start-up log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// The file agreed with the ledger; `added` hashes of records written since were appended.
    Kept { added: u64 },
    /// The file was missing or disagreed and was built anew from the ledger, for this reason.
    Rebuilt(String),
}

fn tree_err(e: std::io::Error) -> String {
    format!("tree file: {e}")
}

impl TreeStore {
    /// Open the hash file of a ledger and make it agree with the ledger, which is the authority.
    ///
    /// `first` is the `seq` of the first record held, `hashes` the hashes of the records held, in
    /// order (`first`, `first + 1`, ...). `pruned_peaks` is the `tree_peaks` of the deletion the
    /// ledger starts after (`None` when `first` is 0, or when that deletion stated none).
    ///
    /// A file is kept when every hash it holds of a record still held is the ledger's and, after a
    /// deletion, the part before `first` has exactly `pruned_peaks`. Otherwise it is rebuilt: from
    /// `seq` 0 when the ledger starts there, else from `pruned_peaks`. `Err` when neither is
    /// possible: records were deleted before their hashes were kept, so this ledger cannot have a
    /// tree (specs/16 §6).
    pub fn open(path: &Path, first: u64, hashes: &[Hash], pruned_peaks: Option<&[Hash]>) -> Result<(TreeStore, Opened), String> {
        let why = match Self::open_existing(path, first, hashes, pruned_peaks) {
            Ok(Some((store, added))) => return Ok((store, Opened::Kept { added })),
            Ok(None) => "no tree file yet".to_string(),
            Err(e) => e,
        };
        let base_peaks: Vec<Hash> = if first == 0 {
            vec![]
        } else {
            match pruned_peaks {
                Some(p) if p.len() == first.count_ones() as usize => p.to_vec(),
                _ => {
                    return Err(format!(
                        "the ledger starts at seq {first} and the deletion before it states no tree hashes (tree_peaks): \
                         its records were deleted before their hashes were kept, so it cannot have a tree (OAA specs/16 §6)"
                    ))
                }
            }
        };
        let tmp = path.with_extension(format!("tree.{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(tree_err)?;
            let mut buf = Vec::with_capacity(HEADER as usize + hashes.len() * 32);
            buf.extend_from_slice(MAGIC);
            buf.extend_from_slice(&first.to_be_bytes());
            for h in hashes {
                buf.extend_from_slice(h);
            }
            f.write_all(&buf).and_then(|_| f.sync_all()).map_err(tree_err)?;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(tree_err(e));
        }
        let file = std::fs::OpenOptions::new().read(true).write(true).open(path).map_err(tree_err)?;
        let mut store = TreeStore { file, path: path.to_path_buf(), base: first, base_peaks, size: first, upper: vec![], unwritten: vec![] };
        store.index(hashes);
        Ok((store, Opened::Rebuilt(why)))
    }

    /// The file as it is, when it agrees with the ledger: `Ok(None)` when there is none.
    fn open_existing(path: &Path, first: u64, hashes: &[Hash], pruned_peaks: Option<&[Hash]>) -> Result<Option<(TreeStore, u64)>, String> {
        use std::os::unix::fs::FileExt;
        let file = match std::fs::OpenOptions::new().read(true).write(true).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot open {}: {e}", path.display())),
        };
        let len = file.metadata().map_err(tree_err)?.len();
        let mut head = [0u8; HEADER as usize];
        if len < HEADER || file.read_exact_at(&mut head, 0).is_err() || &head[..8] != MAGIC {
            return Err("the tree file has no valid header".into());
        }
        let base = u64::from_be_bytes(head[8..16].try_into().unwrap_or([0; 8]));
        if base > first {
            return Err(format!("the tree file starts at seq {base}, after the ledger's first record (seq {first})"));
        }
        // whole hashes only: a partly written last one (a crash) is cut off
        let held = (len - HEADER) / 32;
        let next = first + hashes.len() as u64;
        if base + held < first {
            return Err("the tree file ends before the ledger's first record".into());
        }
        let mut all = vec![0u8; (held * 32) as usize];
        file.read_exact_at(&mut all, HEADER).map_err(tree_err)?;
        let entry = |i: u64| -> Hash { all[((i - base) * 32) as usize..((i - base + 1) * 32) as usize].try_into().unwrap_or([0; 32]) };
        // the records still held: the ledger's hashes, as far as the file reaches
        let have = (base + held).min(next);
        for i in first..have {
            if entry(i) != hashes[(i - first) as usize] {
                return Err(format!("the tree file holds another hash for seq {i} than the ledger"));
            }
        }
        // the deleted part: exactly the peaks the deletion stated
        let base_peaks: Vec<Hash> = if base == 0 {
            if first > 0 {
                let mut c = Compact::new();
                for i in 0..first {
                    c.add(&entry(i));
                }
                match pruned_peaks {
                    Some(p) if p == c.peaks() => {}
                    Some(_) => return Err(format!("the tree file's hashes before seq {first} do not give the tree_peaks the deletion stated")),
                    None => return Err(format!("the deletion before seq {first} states no tree_peaks to check the tree file against")),
                }
            }
            vec![]
        } else {
            // the file itself starts after a deletion: its own start is taken from the ledger
            if base != first {
                return Err(format!("the tree file starts at seq {base} without the hashes before it, the ledger at seq {first}"));
            }
            match pruned_peaks {
                Some(p) if p.len() == base.count_ones() as usize => p.to_vec(),
                _ => return Err(format!("the deletion before seq {first} states no tree_peaks")),
            }
        };
        if base + held > next || len != HEADER + held * 32 {
            // the ledger ends earlier (restored from a backup, or a record that never reached it)
            file.set_len(HEADER + (have - base) * 32).map_err(tree_err)?;
        }
        let mut store = TreeStore { file, path: path.to_path_buf(), base, base_peaks, size: base, upper: vec![], unwritten: vec![] };
        let kept: Vec<Hash> = (base..have).map(entry).collect();
        store.index(&kept);
        let added = next - have;
        for h in &hashes[(have - first) as usize..] {
            store.append(h);
        }
        if !store.unwritten.is_empty() {
            return Err("the tree file cannot be written".into());
        }
        store.file.sync_data().map_err(tree_err)?;
        Ok(Some((store, added)))
    }

    /// Take `entries` (the hashes from `self.size` on, already in the file) into the in-memory index.
    fn index(&mut self, entries: &[Hash]) {
        let mut block: Vec<Hash> = Vec::with_capacity(BLOCK as usize);
        for e in entries {
            let i = self.size;
            self.size += 1;
            // blocks are counted from the first block boundary at or after `base`
            if i < self.base_block() {
                continue;
            }
            block.push(leaf_hash(e));
            if (i + 1) % BLOCK == 0 {
                self.push_block(mem_root(&block));
                block.clear();
            }
        }
    }

    fn base_block(&self) -> u64 {
        self.base.div_ceil(BLOCK) * BLOCK
    }

    /// A block of 256 leaves is complete: its root, and every larger subtree it completes.
    fn push_block(&mut self, root: Hash) {
        let first_index = self.base_block() >> BLOCK_BITS;      // the index of upper[0][0] among all blocks
        let mut h = root;
        let mut level = 0usize;
        loop {
            if self.upper.len() <= level {
                self.upper.push(vec![]);
            }
            self.upper[level].push(h);
            // the absolute index of the node just pushed at this level
            let abs = (first_index >> level) + self.upper[level].len() as u64 - 1 + self.level_skip(level);
            if abs & 1 == 0 {
                break;
            }
            // its left sibling must be held at this level too
            let n = self.upper[level].len();
            if n < 2 {
                break;
            }
            h = node_hash(&self.upper[level][n - 2], &self.upper[level][n - 1]);
            level += 1;
        }
    }

    /// At level `l`, the nodes that begin before `base_block` are not held: how many absolute
    /// indices the first held one is past `first_index >> l`. Zero when `base_block` is aligned
    /// to that level, one otherwise.
    fn level_skip(&self, level: usize) -> u64 {
        let first_index = self.base_block() >> BLOCK_BITS;
        if level == 0 || first_index & ((1u64 << level) - 1) == 0 {
            0
        } else {
            1
        }
    }

    /// The absolute index (among all nodes of that level) of `upper[level][0]`.
    fn level_first(&self, level: usize) -> u64 {
        ((self.base_block() >> BLOCK_BITS) >> level) + self.level_skip(level)
    }

    /// Add the hash of the record just written. The file is a cache: when it cannot be written the
    /// hash waits and the tree stays at its last size until it can.
    pub fn append(&mut self, entry: &Hash) {
        use std::os::unix::fs::FileExt;
        self.unwritten.push(*entry);
        while let Some(e) = self.unwritten.first().copied() {
            let off = HEADER + (self.size - self.base) * 32;
            if self.file.write_all_at(&e, off).is_err() {
                return;
            }
            self.unwritten.remove(0);
            let i = self.size;
            self.size += 1;
            if i >= self.base_block() && (i + 1) % BLOCK == 0 {
                if let Ok(root) = self.block_root(i + 1 - BLOCK) {
                    self.push_block(root);
                }
            }
        }
    }

    /// Hashes of records written and not yet in the file.
    pub fn behind(&self) -> usize {
        self.unwritten.len()
    }

    pub fn sync(&self) -> bool {
        self.file.sync_data().is_ok()
    }

    /// The number of leaves: the `seq` after the last record the tree holds.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The first `seq` whose own hash is held (0 unless the file was rebuilt after a deletion).
    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_entries(&self, lo: u64, hi: u64) -> Result<Vec<Hash>, String> {
        use std::os::unix::fs::FileExt;
        if lo < self.base || hi > self.size || lo > hi {
            return Err(format!("the hashes of seq {lo} to {} are not held", hi.saturating_sub(1)));
        }
        let mut buf = vec![0u8; ((hi - lo) * 32) as usize];
        self.file.read_exact_at(&mut buf, HEADER + (lo - self.base) * 32).map_err(tree_err)?;
        Ok(buf.chunks_exact(32).map(|c| c.try_into().unwrap_or([0; 32])).collect())
    }

    fn block_root(&self, lo: u64) -> Result<Hash, String> {
        let leaves: Vec<Hash> = self.read_entries(lo, lo + BLOCK)?.iter().map(leaf_hash).collect();
        Ok(mem_root(&leaves))
    }

    /// The record hash of `seq`.
    pub fn entry(&self, seq: u64) -> Result<Hash, String> {
        if seq >= self.size {
            return Err(format!("the tree has {} records", self.size));
        }
        if seq < self.base {
            return Err(format!("the record at seq {seq} was deleted before its hash was kept"));
        }
        Ok(self.read_entries(seq, seq + 1)?[0])
    }

    /// The hash of the subtree over leaves `lo..hi` (`hi` at most the size).
    fn sub(&self, lo: u64, hi: u64) -> Result<Hash, String> {
        let n = hi - lo;
        if lo < self.base {
            // the deleted part is known by its peaks only
            if hi <= self.base {
                let mut start = 0u64;
                for (bit, peak) in (0..64).rev().filter(|b| self.base >> b & 1 == 1).zip(&self.base_peaks) {
                    if start == lo && (1u64 << bit) == n {
                        return Ok(*peak);
                    }
                    start += 1u64 << bit;
                }
                if n == 1 {
                    return Err(format!("the record at seq {lo} was deleted before its hash was kept"));
                }
            }
            let k = split(n);
            return Ok(node_hash(&self.sub(lo, lo + k)?, &self.sub(lo + k, hi)?));
        }
        if n == 1 {
            return Ok(leaf_hash(&self.read_entries(lo, hi)?[0]));
        }
        if n.is_power_of_two() && lo % n == 0 && n >= BLOCK {
            let level = (n.trailing_zeros() - BLOCK_BITS) as usize;
            let abs = lo / n;
            if let Some(row) = self.upper.get(level) {
                let first = self.level_first(level);
                if abs >= first {
                    if let Some(h) = row.get((abs - first) as usize) {
                        return Ok(*h);
                    }
                }
            }
        }
        if n <= BLOCK {
            let leaves: Vec<Hash> = self.read_entries(lo, hi)?.iter().map(leaf_hash).collect();
            return Ok(mem_root(&leaves));
        }
        let k = split(n);
        Ok(node_hash(&self.sub(lo, lo + k)?, &self.sub(lo + k, hi)?))
    }

    /// The root of the tree of the first `size` records.
    pub fn root_at(&self, size: u64) -> Result<Hash, String> {
        if size > self.size {
            return Err(format!("the tree has {} records, not {size}", self.size));
        }
        if size == 0 {
            return Ok(empty_root());
        }
        self.sub(0, size)
    }

    /// The roots of the perfect subtrees that cover leaves `0..size`, largest first: what a
    /// `ledger_pruned` record states as `tree_peaks` for `size` = `through_seq + 1`.
    pub fn peaks(&self, size: u64) -> Result<Vec<Hash>, String> {
        if size > self.size {
            return Err(format!("the tree has {} records, not {size}", self.size));
        }
        let mut out = Vec::new();
        let mut lo = 0u64;
        for bit in (0..64).rev().filter(|b| size >> b & 1 == 1) {
            out.push(self.sub(lo, lo + (1u64 << bit))?);
            lo += 1u64 << bit;
        }
        Ok(out)
    }

    /// The inclusion proof of the record at `seq` in the tree of `size` records.
    pub fn inclusion(&self, seq: u64, size: u64) -> Result<Vec<Hash>, String> {
        if size > self.size {
            return Err(format!("the tree has {} records, not {size}", self.size));
        }
        inclusion_path(seq, size, &mut |lo, hi| self.sub(lo, hi))
    }

    /// The proof that the tree of `new` records extends the tree of `old`.
    pub fn consistency(&self, old: u64, new: u64) -> Result<Vec<Hash>, String> {
        if new > self.size {
            return Err(format!("the tree has {} records, not {new}", self.size));
        }
        consistency_path(old, new, &mut |lo, hi| self.sub(lo, hi))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/oaa/tree")
    }

    fn text(name: &str) -> String {
        std::fs::read_to_string(vectors().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    fn expected() -> Value {
        serde_json::from_str(&text("expected.json")).unwrap()
    }

    fn entries(name: &str) -> Vec<Hash> {
        text(name).lines().map(|l| hash_from_hex(serde_json::from_str::<Value>(l).unwrap()["hash"].as_str().unwrap()).unwrap()).collect()
    }

    fn fake(i: u64) -> Hash {
        Sha256::digest(i.to_be_bytes()).into()
    }

    fn naive_root(e: &[Hash]) -> Hash {
        mem_root(&e.iter().map(leaf_hash).collect::<Vec<_>>())
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("malgra-tree-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("audit.tree")
    }

    /// Values this code did not make: the RFC 6962 roots of the Certificate Transparency test
    /// leaves (their leaf hash is over the leaf's own bytes) and the c2sp.org/signed-note example.
    #[test]
    fn known_answers() {
        let e = expected();
        let k = &e["known_answers"];
        let leaves: Vec<Vec<u8>> = k["leaves_hex"].as_array().unwrap().iter().map(|x| hex::decode(x.as_str().unwrap()).unwrap()).collect();
        let lh: Vec<Hash> = leaves.iter().map(|l| {
            let mut h = Sha256::new();
            h.update([0u8]);
            h.update(l);
            h.finalize().into()
        }).collect();
        for (n, want) in k["roots"].as_array().unwrap().iter().enumerate() {
            assert_eq!(hex::encode(mem_root(&lh[..n])), want.as_str().unwrap(), "CT root of {n} leaves");
        }
        let (name, sig_type, key) = parse_vkey(k["note_vkey"].as_str().unwrap()).unwrap();
        assert_eq!((name.as_str(), sig_type), ("example.com/foo", NOTE_ED25519));
        let note = k["note"].as_str().unwrap();
        let cut = note.rfind("\n\n").unwrap();
        let sigs = parse_signature_lines(&note[cut + 2..]).unwrap();
        assert_eq!(sigs[0].1, note_key_id(&name, sig_type, &key));
        assert!(crate::attest::verify_sig(&hex::encode(&key), note[..cut + 1].as_bytes(), &hex::encode(&sigs[0].2)));
        assert_eq!(vkey(&name, &key.clone().try_into().unwrap(), sig_type).unwrap(), k["note_vkey"].as_str().unwrap());
    }

    #[test]
    fn the_vector_ledgers_tree_checkpoints_and_proofs() {
        let e = expected();
        let (log, pubkey) = (e["log"].as_str().unwrap(), e["instance_pubkey"].as_str().unwrap().to_string());
        let ent = entries("ledger.jsonl");
        let mut c = Compact::new();
        ent.iter().for_each(|h| c.add(h));
        assert_eq!(hex::encode(c.root()), e["tree"]["ledger.jsonl"]["root"].as_str().unwrap());
        assert_eq!(vkey(log, &hash_from_hex(&pubkey).unwrap(), NOTE_ED25519).unwrap(), e["log_vkey"].as_str().unwrap());
        // the checkpoint of 13 records: the gateway's signature and two witnesses' cosignatures
        let cp = parse_checkpoint(&text("checkpoint-13.txt")).unwrap();
        check_oaa_checkpoint(&cp).unwrap();
        assert_eq!((cp.size, cp.root, cp.origin.as_str()), (13, c.root(), log));
        assert_eq!(checkpoint_log_key(&cp, &[pubkey.clone()]).unwrap(), pubkey);
        for (name, key) in e["witnesses"].as_object().unwrap() {
            let key = key.as_str().unwrap();
            assert!(cosignature_time(&cp.text, &cp.signatures, name, key).unwrap().is_some(), "{name}");
            let want = &e["witness_vkeys"][name];
            assert_eq!(vkey(name, &hash_from_hex(key).unwrap(), NOTE_COSIGNATURE_ED25519).unwrap(), want.as_str().unwrap());
        }
        // a cosignature moved from another checkpoint does not verify
        let bad = parse_checkpoint(&text("checkpoints-bad-cosignature.txt")).unwrap();
        let (w1, k1) = e["witnesses"].as_object().unwrap().iter().next().unwrap();
        assert!(cosignature_time(&bad.text, &bad.signatures, w1, k1.as_str().unwrap()).is_err());
        // signed by another key
        let wrong = parse_checkpoint(&text("checkpoints-wrong-key.txt")).unwrap();
        assert!(checkpoint_log_key(&wrong, &[pubkey.clone()]).is_err());
        // proofs, as the reference made them and as this code makes them
        let proof = |name: &str| -> (Value, Vec<Hash>) {
            let d: Value = serde_json::from_str(&text(name)).unwrap();
            let p = d["proof"].as_array().unwrap().iter().map(|h| hash_from_hex(h.as_str().unwrap()).unwrap()).collect();
            (d, p)
        };
        let lh: Vec<Hash> = ent.iter().map(leaf_hash).collect();
        let mut sub = |lo: u64, hi: u64| Ok(mem_root(&lh[lo as usize..hi as usize]));
        let (d, p) = proof("inclusion-7-of-13.json");
        assert_eq!(d["hash"].as_str().unwrap(), hex::encode(ent[7]));
        assert!(verify_inclusion(&ent[7], 7, 13, &p, &cp.root));
        assert_eq!(inclusion_path(7, 13, &mut sub).unwrap(), p);
        let (d, p) = proof("inclusion-other-record.json");
        assert!(!verify_inclusion(&hash_from_hex(d["hash"].as_str().unwrap()).unwrap(), 7, 13, &p, &cp.root));
        let cp8 = parse_checkpoint(&text("checkpoint-8.txt")).unwrap();
        let (_, p) = proof("consistency-8-13.json");
        assert!(verify_consistency(8, 13, &cp8.root, &cp.root, &p));
        assert_eq!(consistency_path(8, 13, &mut sub).unwrap(), p);
        let (_, p) = proof("consistency-short.json");
        assert!(!verify_consistency(8, 13, &cp8.root, &cp.root, &p));
    }

    #[test]
    fn a_checkpoint_this_code_signs_is_the_references() {
        // the same key (the vectors publish its seed), the same text, the same signature line
        let seed: Hash = Sha256::digest(b"oaa test vector: tree instance key").into();
        let key = crate::attest::InstanceKey::from_seed(seed);
        let e = expected();
        assert_eq!(key.public_hex(), e["instance_pubkey"].as_str().unwrap());
        let ent = entries("ledger.jsonl");
        let note = sign_checkpoint(&key, e["log"].as_str().unwrap(), 13, &naive_root(&ent)).unwrap();
        let reference = text("checkpoint-13.txt");
        assert!(reference.starts_with(&note), "{note}");
    }

    #[test]
    fn signing_needs_a_log_name_and_the_key() {
        let key = crate::attest::InstanceKey::from_seed([7; 32]);
        let root = fake(1);
        assert!(sign_checkpoint(&key, "gw.example/a", 3, &root).is_ok());
        assert!(sign_checkpoint(&key, "gw.example/a", 0, &root).is_err(), "no empty checkpoint");
        for bad in ["gw", "gw.example", "gw/a", "gw.example/a b", "gw.example/a+b", ""] {
            assert!(sign_checkpoint(&key, bad, 3, &root).is_err(), "{bad:?}");
        }
        let note = sign_checkpoint(&key, "gw.example/a", 3, &root).unwrap();
        let cp = parse_checkpoint(&note).unwrap();
        assert_eq!(checkpoint_log_key(&cp, &[key.public_hex()]).unwrap(), key.public_hex());
        // every malformed note is refused
        for bad in [note.replace("\n3\n", "\n03\n"), note.replace("\n\n", "\n"), note.trim_end().to_string(),
                    note.replace("gw.example/a\n3", "gw.example/a\n3\nextra"), format!("{note}{}", note.lines().last().unwrap().to_owned() + "\n")] {
            let r = parse_checkpoint(&bad).and_then(|c| check_oaa_checkpoint(&c).map(|_| c));
            assert!(r.is_err(), "{bad:?}");
        }
    }

    #[test]
    fn proofs_of_every_size_verify_and_no_other_does() {
        let ent: Vec<Hash> = (0..70).map(fake).collect();
        let lh: Vec<Hash> = ent.iter().map(leaf_hash).collect();
        let mut sub = |lo: u64, hi: u64| Ok(mem_root(&lh[lo as usize..hi as usize]));
        for n in 1..=70u64 {
            let root = naive_root(&ent[..n as usize]);
            let mut c = Compact::new();
            ent[..n as usize].iter().for_each(|h| c.add(h));
            assert_eq!(c.root(), root);
            assert_eq!(c.peaks().len(), n.count_ones() as usize);
            for i in 0..n {
                let p = inclusion_path(i, n, &mut sub).unwrap();
                assert!(verify_inclusion(&ent[i as usize], i, n, &p, &root));
                assert!(!verify_inclusion(&ent[i as usize], (i + 1) % n, n, &p, &root) || n == 1);
                assert!(!verify_inclusion(&fake(1000), i, n, &p, &root));
            }
            for m in 0..=n {
                let p = consistency_path(m, n, &mut sub).unwrap();
                let old = naive_root(&ent[..m as usize]);
                assert!(verify_consistency(m, n, &old, &root, &p), "{m} -> {n}");
                assert!(!verify_consistency(m, n, &fake(999), &root, &p), "{m} -> {n} with another old root");
                if !p.is_empty() {
                    assert!(!verify_consistency(m, n, &old, &root, &p[..p.len() - 1]));
                }
            }
        }
        assert!(!verify_consistency(0, 0, &empty_root(), &fake(1), &[]), "an empty tree has the empty root");
    }

    #[test]
    fn the_hash_file_answers_as_the_tree_does() {
        // across several blocks of 256, so the in-memory levels and the file both take part
        let ent: Vec<Hash> = (0..1500).map(fake).collect();
        let path = tmp("answers");
        let (mut s, how) = TreeStore::open(&path, 0, &ent[..700], None).unwrap();
        assert!(matches!(how, Opened::Rebuilt(_)));
        for h in &ent[700..] {
            s.append(h);
        }
        assert_eq!(s.size(), 1500);
        let lh: Vec<Hash> = ent.iter().map(leaf_hash).collect();
        let mut sub = |lo: u64, hi: u64| Ok(mem_root(&lh[lo as usize..hi as usize]));
        for n in [1u64, 2, 255, 256, 257, 511, 512, 513, 700, 1023, 1024, 1025, 1280, 1499, 1500] {
            assert_eq!(s.root_at(n).unwrap(), naive_root(&ent[..n as usize]), "root at {n}");
            let mut c = Compact::new();
            ent[..n as usize].iter().for_each(|h| c.add(h));
            assert_eq!(s.peaks(n).unwrap(), c.peaks(), "peaks at {n}");
            for i in [0u64, 1, 254, 255, 256, 600, n - 1] {
                if i < n {
                    assert_eq!(s.inclusion(i, n).unwrap(), inclusion_path(i, n, &mut sub).unwrap(), "inclusion {i} of {n}");
                }
            }
            for m in [0u64, 1, 255, 256, 257, 512, 700, 1024, n] {
                if m <= n {
                    assert_eq!(s.consistency(m, n).unwrap(), consistency_path(m, n, &mut sub).unwrap(), "consistency {m} -> {n}");
                }
            }
        }
        assert!(s.root_at(1501).is_err());
        assert_eq!(s.entry(1234).unwrap(), ent[1234]);
        drop(s);
        // a restart keeps the file and adds what the ledger wrote since
        let more: Vec<Hash> = (0..1600).map(fake).collect();
        let (s, how) = TreeStore::open(&path, 0, &more, None).unwrap();
        assert_eq!(how, Opened::Kept { added: 100 });
        assert_eq!(s.root_at(1600).unwrap(), naive_root(&more));
    }

    #[test]
    fn the_file_is_checked_against_the_ledger_and_rebuilt() {
        let ent: Vec<Hash> = (0..600).map(fake).collect();
        let path = tmp("checked");
        drop(TreeStore::open(&path, 0, &ent, None).unwrap());
        // one hash changed in the file: the ledger is the authority
        {
            use std::os::unix::fs::FileExt;
            let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.write_all_at(&[0xff; 32], HEADER + 300 * 32).unwrap();
        }
        let (s, how) = TreeStore::open(&path, 0, &ent, None).unwrap();
        assert!(matches!(&how, Opened::Rebuilt(why) if why.contains("another hash for seq 300")), "{how:?}");
        assert_eq!(s.root_at(600).unwrap(), naive_root(&ent));
        drop(s);
        // the ledger was restored from a backup: it ends earlier, and goes on differently
        let mut restored: Vec<Hash> = ent[..400].to_vec();
        let (s, how) = TreeStore::open(&path, 0, &restored, None).unwrap();
        assert_eq!(how, Opened::Kept { added: 0 });
        assert_eq!(s.size(), 400);
        drop(s);
        restored.push(fake(7777));
        let (s, _) = TreeStore::open(&path, 0, &restored, None).unwrap();
        assert_eq!(s.root_at(401).unwrap(), naive_root(&restored));
        drop(s);
        // a partly written last hash (a crash) and a file without a header
        {
            use std::io::Write;
            std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(&[1, 2, 3]).unwrap();
        }
        let (s, how) = TreeStore::open(&path, 0, &restored, None).unwrap();
        assert_eq!((how, s.size()), (Opened::Kept { added: 0 }, 401));
        drop(s);
        std::fs::write(&path, b"junk").unwrap();
        assert!(matches!(TreeStore::open(&path, 0, &restored, None).unwrap().1, Opened::Rebuilt(_)));
    }

    #[test]
    fn after_a_deletion_the_file_keeps_the_hashes_or_starts_from_the_peaks() {
        let ent: Vec<Hash> = (0..2600).map(fake).collect();
        let lh: Vec<Hash> = ent.iter().map(leaf_hash).collect();
        let mut sub = |lo: u64, hi: u64| Ok(mem_root(&lh[lo as usize..hi as usize]));
        for cut in [1u64, 6, 255, 256, 300, 512, 700, 769] {
            let path = tmp(&format!("deleted-{cut}"));
            let (s, _) = TreeStore::open(&path, 0, &ent, None).unwrap();
            let peaks = s.peaks(cut).unwrap();
            drop(s);
            // the records before `cut` are deleted: the file still holds their hashes
            let (s, how) = TreeStore::open(&path, cut, &ent[cut as usize..], Some(&peaks)).unwrap();
            assert_eq!(how, Opened::Kept { added: 0 }, "cut {cut}");
            assert_eq!(s.inclusion(0, 2600).unwrap(), inclusion_path(0, 2600, &mut sub).unwrap());
            drop(s);
            // wrong peaks on the ledger's side: the file does not agree with what the ledger states
            let mut wrong = peaks.clone();
            wrong[0] = fake(5);
            assert!(matches!(TreeStore::open(&path, cut, &ent[cut as usize..], Some(&wrong)).unwrap().1, Opened::Rebuilt(_)));
            // the file is lost: rebuilt from the peaks, and everything about the records held is still provable
            std::fs::remove_file(&path).unwrap();
            let (mut s, how) = TreeStore::open(&path, cut, &ent[cut as usize..850], Some(&peaks)).unwrap();
            assert!(matches!(how, Opened::Rebuilt(_)));
            for h in &ent[850..] {
                s.append(h);
            }
            assert_eq!(s.base(), cut);
            for n in [cut, cut + 1, 800, 900, 1024, 2047, 2048, 2305, 2600] {
                assert_eq!(s.root_at(n).unwrap(), naive_root(&ent[..n as usize]), "root at {n} after a cut at {cut}");
                for i in [cut, cut + 1, 799, 1500, n - 1] {
                    if i < n && i >= cut {
                        assert_eq!(s.inclusion(i, n).unwrap(), inclusion_path(i, n, &mut sub).unwrap(), "inclusion {i} of {n}, cut {cut}");
                    }
                }
                for m in [cut, 800, 1024, 2100] {
                    if m <= n {
                        assert_eq!(s.consistency(m, n).unwrap(), consistency_path(m, n, &mut sub).unwrap(), "consistency {m} -> {n}, cut {cut}");
                    }
                }
            }
            assert_eq!(s.peaks(cut).unwrap(), peaks);
            if cut > 1 {
                assert!(s.inclusion(0, 2600).is_err(), "a deleted record's own path is gone with its hash");
            }
            assert!(s.entry(cut - 1).is_err());
            drop(s);
            // and it is kept at the next start
            assert_eq!(TreeStore::open(&path, cut, &ent[cut as usize..], Some(&peaks)).unwrap().1, Opened::Kept { added: 0 });
            // without peaks a ledger that starts after a deletion has no tree
            std::fs::remove_file(&path).unwrap();
            assert!(TreeStore::open(&path, cut, &ent[cut as usize..], None).is_err());
        }
    }

    #[test]
    fn the_vector_ledger_after_a_deletion_gives_the_checkpoints_roots() {
        let lines: Vec<Value> = text("pruned.jsonl").lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let first = lines[0]["seq"].as_u64().unwrap();
        let pruned = lines.iter().rev().find(|r| r["action"] == "ledger_pruned" && r["through_seq"].as_u64() == Some(first - 1)).unwrap();
        let peaks: Vec<Hash> = pruned["tree_peaks"].as_array().unwrap().iter().map(|h| hash_from_hex(h.as_str().unwrap()).unwrap()).collect();
        let ent: Vec<Hash> = lines.iter().map(|r| hash_from_hex(r["hash"].as_str().unwrap()).unwrap()).collect();
        let path = tmp("vector-pruned");
        let (s, _) = TreeStore::open(&path, first, &ent, Some(&peaks)).unwrap();
        let latest = parse_checkpoint(&text("pruned-checkpoint-latest.txt")).unwrap();
        assert_eq!(s.root_at(latest.size).unwrap(), latest.root);
        let cp18 = parse_checkpoint(&text("pruned-checkpoint-18.txt")).unwrap();
        assert_eq!(s.root_at(18).unwrap(), cp18.root);
        let d: Value = serde_json::from_str(&text("pruned-consistency.json")).unwrap();
        let want: Vec<String> = d["proof"].as_array().unwrap().iter().map(|h| h.as_str().unwrap().to_string()).collect();
        assert_eq!(s.consistency(18, latest.size).unwrap().iter().map(hex::encode).collect::<Vec<_>>(), want);
    }
}
