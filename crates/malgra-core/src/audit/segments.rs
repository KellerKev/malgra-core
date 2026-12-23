//! The ledger in monthly segments (OAA specs/12, plan step 1).
//!
//! The configured `[audit] file` (`audit.jsonl`) is the **active** segment: records are appended to
//! it. When the first record of a new UTC month is about to be written, the active file is closed:
//! renamed to `<stem>.<first seq, 12 digits>.jsonl` next to it (`audit.000000098187.jsonl`), and a
//! new active file is begun. A closed segment never changes; deletion (specs/12) removes whole
//! closed segments, oldest first. Readers take the closed segments in `seq` order, then the active
//! file: together they are the ledger, byte for byte as one file would have been.
//!
//! Next to them: `<stem>.keys.jsonl` holds every `key_rotated` record (byte for byte, as in the
//! ledger), so the key history survives the deletion of the segment that held a rotation.

use std::path::{Path, PathBuf};

/// `(stem, directory)` of a ledger path: `audit.jsonl` → `("audit", dir)`.
fn stem_dir(active: &Path) -> (String, PathBuf) {
    let dir = active.parent().map(|p| if p.as_os_str().is_empty() { Path::new(".") } else { p }).unwrap_or(Path::new(".")).to_path_buf();
    let name = active.file_name().and_then(|n| n.to_str()).unwrap_or("audit.jsonl");
    let stem = name.strip_suffix(".jsonl").unwrap_or(name).to_string();
    (stem, dir)
}

/// The name a closed segment whose first record is `first_seq` gets.
pub fn closed_path(active: &Path, first_seq: u64) -> PathBuf {
    let (stem, dir) = stem_dir(active);
    dir.join(format!("{stem}.{first_seq:012}.jsonl"))
}

/// `<stem>.restored.json`: left by `--mark-restored` for the next start, which writes the
/// `ledger_restored` record (OAA specs/01 §3.1) and removes it.
pub fn restored_marker_path(active: &Path) -> PathBuf {
    let (stem, dir) = stem_dir(active);
    dir.join(format!("{stem}.restored.json"))
}

/// `<stem>.keys.jsonl`: the key rotation records, kept apart from the segments.
pub fn keys_path(active: &Path) -> PathBuf {
    let (stem, dir) = stem_dir(active);
    dir.join(format!("{stem}.keys.jsonl"))
}

/// `<stem>.commitments.jsonl`: the `key_committed` records (OAA specs/01 §7.4), kept apart from the
/// segments like the rotation records, so a commitment outlives the record that made it.
pub fn commitments_path(active: &Path) -> PathBuf {
    let (stem, dir) = stem_dir(active);
    dir.join(format!("{stem}.commitments.jsonl"))
}

/// `<stem>.tree`: every record's hash, for the ledger's Merkle tree (OAA specs/16, [`crate::tree`]).
pub fn tree_path(active: &Path) -> PathBuf {
    let (stem, dir) = stem_dir(active);
    dir.join(format!("{stem}.tree"))
}

/// `<stem>.checkpoints.txt`: the tree checkpoints the gateway signed, with the cosignatures it
/// received for them (OAA specs/16 §2, §3).
pub fn checkpoints_path(active: &Path) -> PathBuf {
    let (stem, dir) = stem_dir(active);
    dir.join(format!("{stem}.checkpoints.txt"))
}

/// The closed segments next to `active`, oldest first: `(first seq, path)`.
pub fn closed_segments(active: &Path) -> Vec<(u64, PathBuf)> {
    let (stem, dir) = stem_dir(active);
    let prefix = format!("{stem}.");
    let mut out: Vec<(u64, PathBuf)> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().to_str()?.to_string();
                    let mid = name.strip_prefix(&prefix)?.strip_suffix(".jsonl")?;
                    // 12 digits, zero-padded; more once seq passes 10^12 (round-9 audit N10)
                    if mid.len() >= 12 && mid.bytes().all(|b| b.is_ascii_digit()) {
                        Some((mid.parse::<u64>().ok()?, e.path()))
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|(s, _)| *s);
    out
}

/// Every file of the ledger in order: the closed segments, then the active file (when it exists).
pub fn all_paths(active: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = closed_segments(active).into_iter().map(|(_, p)| p).collect();
    if active.is_file() {
        out.push(active.to_path_buf());
    }
    out
}

/// The whole ledger as one text: the segments concatenated in order.
pub fn read_all(active: &Path) -> std::io::Result<String> {
    let mut out = String::new();
    let paths = all_paths(active);
    if paths.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("{}: no ledger file", active.display())));
    }
    for p in paths {
        out.push_str(&std::fs::read_to_string(&p)?);
    }
    Ok(out)
}

/// What a verifier was given: a ledger file or a directory. For a directory, the active file is
/// `<stem>.jsonl` of the one stem its closed segments share (or its only `*.jsonl` that is neither
/// a segment nor the keys file); for a file, the file itself (its segments are found next to it).
pub fn resolve(path: &str) -> Result<PathBuf, String> {
    let p = Path::new(path);
    if !p.is_dir() {
        return Ok(p.to_path_buf());
    }
    let mut stems = std::collections::BTreeSet::new();
    let mut plain = Vec::new();
    for e in std::fs::read_dir(p).map_err(|e| format!("read {path}: {e}"))?.filter_map(|e| e.ok()) {
        let name = match e.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        let Some(base) = name.strip_suffix(".jsonl") else { continue };
        if base.ends_with(".keys") {
            continue;
        }
        match base.rsplit_once('.') {
            Some((stem, mid)) if mid.len() == 12 && mid.bytes().all(|b| b.is_ascii_digit()) => {
                stems.insert(stem.to_string());
            }
            _ => plain.push(base.to_string()),
        }
    }
    match (stems.len(), plain.len()) {
        (1, _) => Ok(p.join(format!("{}.jsonl", stems.iter().next().unwrap()))),
        (0, 1) => Ok(p.join(format!("{}.jsonl", plain[0]))),
        (0, 0) => Err(format!("{path}: no ledger in this directory")),
        _ => Err(format!("{path}: more than one ledger in this directory; name the active file")),
    }
}

/// Months since 1970-01 of a Unix time, in UTC: two records are in the same segment month when
/// these are equal.
pub fn month_index(ts: u64) -> u64 {
    let (y, m, _) = civil_from_days((ts / 86_400) as i64);
    (y as u64 - 1970) * 12 + (m as u64 - 1)
}

/// (year, month 1-12, day) of days since 1970-01-01 (H. Hinnant's civil_from_days).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// fsync a directory, so renames and unlinks in it are on stable storage.
pub fn sync_dir(path: &Path) -> std::io::Result<()> {
    let (_, dir) = stem_dir(path);
    std::fs::File::open(dir)?.sync_all()
}

/// Write a file whole and on stable storage under a temporary name, then move it into place.
pub fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let res = f.write_all(bytes).and_then(|_| f.sync_all());
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path)
}

/// One line of a ledger file with its line end, its `seq` and `ts` when it is a record.
struct Line<'a> {
    bytes: &'a [u8],
    seq: Option<u64>,
    ts: Option<u64>,
}

fn lines_of(content: &[u8]) -> Vec<Line<'_>> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < content.len() {
        let end = content[start..].iter().position(|b| *b == b'\n').map(|i| start + i + 1).unwrap_or(content.len());
        let bytes = &content[start..end];
        let rec = serde_json::from_slice::<serde_json::Value>(bytes).ok();
        out.push(Line {
            bytes,
            seq: rec.as_ref().and_then(|r| r.get("seq")).and_then(|v| v.as_u64()),
            ts: rec.as_ref().and_then(|r| r.get("ts")).and_then(|v| v.as_u64()),
        });
        start = end;
    }
    out
}

/// What `--split-ledger` did.
#[derive(Debug)]
pub struct SplitReport {
    /// The closed segments written: `(first seq, path, records)`.
    pub closed: Vec<(u64, PathBuf, u64)>,
    /// Records left in the active file.
    pub active_records: u64,
    /// Where the original single file now is.
    pub original: PathBuf,
}

/// Split a single-file ledger into monthly segments, records byte for byte. Every closed segment
/// and the new active file are written and on stable storage under temporary names first; their
/// concatenation is compared with the original byte for byte; only then do they take their names,
/// and the original stays as `<file>.pre-split` for the operator to delete. Refuses when segments
/// exist already.
pub fn split(active: &Path) -> Result<SplitReport, String> {
    let shown = active.display().to_string();
    if !closed_segments(active).is_empty() {
        return Err(format!("{shown}: segments exist already next to it; nothing to split"));
    }
    let original = PathBuf::from(format!("{shown}.pre-split"));
    if original.exists() {
        return Err(format!("{} exists: an earlier split left it; remove it after checking, then split again", original.display()));
    }
    let content = std::fs::read(active).map_err(|e| format!("read {shown}: {e}"))?;
    if !content.is_empty() && !content.ends_with(b"\n") {
        return Err(format!("{shown} does not end with a whole line: start and stop the gateway once (it repairs the end), then split"));
    }
    let lines = lines_of(&content);
    // group consecutive lines by the month of their record; a line without ts stays with the group before it
    let mut groups: Vec<(u64, Option<u64>, Vec<u8>, u64)> = Vec::new(); // (month, first seq, bytes, records)
    for l in &lines {
        let month = l.ts.map(month_index);
        let new_group = match (groups.last(), month) {
            (None, _) => true,
            (Some(g), Some(m)) => m != g.0,
            (Some(_), None) => false,
        };
        if new_group {
            groups.push((month.unwrap_or(0), l.seq, Vec::new(), 0));
        }
        let g = groups.last_mut().unwrap();
        if g.1.is_none() {
            g.1 = l.seq;
        }
        g.2.extend_from_slice(l.bytes);
        if l.seq.is_some() {
            g.3 += 1;
        }
    }
    if groups.len() < 2 {
        return Ok(SplitReport { closed: vec![], active_records: groups.first().map(|g| g.3).unwrap_or(0), original: active.to_path_buf() });
    }
    let (last, earlier) = groups.split_last().unwrap();
    // every closed segment needs a first record to be named after
    let mut planned: Vec<(PathBuf, PathBuf, &[u8], u64, u64)> = Vec::new(); // (tmp, final, bytes, first seq, records)
    for (i, g) in earlier.iter().enumerate() {
        let first = g.1.ok_or_else(|| format!("{shown}: month group {} has no record with a seq", i + 1))?;
        let fin = closed_path(active, first);
        let tmp = PathBuf::from(format!("{}.split-tmp", fin.display()));
        planned.push((tmp, fin, &g.2, first, g.3));
    }
    let active_tmp = PathBuf::from(format!("{shown}.split-tmp"));
    let cleanup = |planned: &Vec<(PathBuf, PathBuf, &[u8], u64, u64)>| {
        for (t, _, _, _, _) in planned {
            let _ = std::fs::remove_file(t);
        }
        let _ = std::fs::remove_file(&active_tmp);
    };
    let write = |p: &Path, b: &[u8]| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(p)?;
        f.write_all(b)?;
        f.sync_all()
    };
    for (tmp, _, bytes, _, _) in &planned {
        if let Err(e) = write(tmp, bytes) {
            cleanup(&planned);
            return Err(format!("write {}: {e}", tmp.display()));
        }
    }
    if let Err(e) = write(&active_tmp, &last.2) {
        cleanup(&planned);
        return Err(format!("write {}: {e}", active_tmp.display()));
    }
    // byte for byte, read back from disk
    let mut joined = Vec::with_capacity(content.len());
    for (tmp, _, _, _, _) in &planned {
        joined.extend(std::fs::read(tmp).unwrap_or_default());
    }
    joined.extend(std::fs::read(&active_tmp).unwrap_or_default());
    if joined != content {
        cleanup(&planned);
        return Err("the segments written do not add up to the original byte for byte; nothing was changed".to_string());
    }
    for (tmp, fin, _, _, _) in &planned {
        if let Err(e) = std::fs::rename(tmp, fin) {
            cleanup(&planned);
            return Err(format!("rename {}: {e}", tmp.display()));
        }
    }
    std::fs::rename(active, &original).map_err(|e| format!("rename {shown} to {}: {e}", original.display()))?;
    std::fs::rename(&active_tmp, active).map_err(|e| format!("rename {} to {shown}: {e} (the original is {})", active_tmp.display(), original.display()))?;
    let _ = sync_dir(active);
    Ok(SplitReport {
        closed: planned.iter().map(|(_, f, _, s, n)| (*s, f.clone(), *n)).collect(),
        active_records: last.3,
        original,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn months_are_utc_calendar_months() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(month_index(0), 0);
        // 2026-12-31 23:59:59 and 2027-01-01 00:00:00
        assert_eq!(month_index(1798761599) + 1, month_index(1798761600));
        assert_eq!(civil_from_days(1798761600 / 86400), (2027, 1, 1));
        assert_eq!(civil_from_days(19782), (2024, 2, 29));
    }

    #[test]
    fn names_and_resolution() {
        let dir = std::env::temp_dir().join(format!("malgra-seg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let active = dir.join("audit.jsonl");
        assert_eq!(closed_path(&active, 98187), dir.join("audit.000000098187.jsonl"));
        assert_eq!(keys_path(&active), dir.join("audit.keys.jsonl"));
        std::fs::write(dir.join("audit.000000000010.jsonl"), "b\n").unwrap();
        std::fs::write(dir.join("audit.000000000000.jsonl"), "a\n").unwrap();
        std::fs::write(dir.join("audit.keys.jsonl"), "k\n").unwrap();
        std::fs::write(&active, "c\n").unwrap();
        assert_eq!(closed_segments(&active).iter().map(|s| s.0).collect::<Vec<_>>(), vec![0, 10]);
        assert_eq!(read_all(&active).unwrap(), "a\nb\nc\n");
        assert_eq!(resolve(dir.to_str().unwrap()).unwrap(), active);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_split_is_byte_for_byte() {
        let dir = std::env::temp_dir().join(format!("malgra-split-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let active = dir.join("audit.jsonl");
        // Nov, Nov, Dec, Jan 2027
        let text = "{\"seq\":0,\"ts\":1793500000}\n{\"seq\":1,\"ts\":1793600000}\n{\"seq\":2,\"ts\":1796100000}\n{\"seq\":3,\"ts\":1798761600}\n";
        std::fs::write(&active, text).unwrap();
        let r = split(&active).unwrap();
        assert_eq!(r.closed.iter().map(|c| (c.0, c.2)).collect::<Vec<_>>(), vec![(0, 2), (2, 1)]);
        assert_eq!(r.active_records, 1);
        assert_eq!(read_all(&active).unwrap(), text);
        assert_eq!(std::fs::read_to_string(dir.join("audit.jsonl.pre-split")).unwrap(), text);
        assert!(split(&active).is_err(), "segments exist: no second split");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
