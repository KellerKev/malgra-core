//! Header names (OAA specs/00 §2.1).
//!
//! Until OAA 1.2 every header of the specifications began with `X-Malgra-`. From 1.3 each has a
//! neutral name that begins with `OAA-`, with the rest unchanged, and the two names carry the same
//! value. Whoever sends a header sends the neutral name and, until its counterparts read that one,
//! the earlier name as well. Whoever receives one accepts either, and refuses a message in which
//! the two names carry different values: one of them was added by someone else.
//!
//! Values are compared byte for byte. Only names are case-insensitive, as HTTP has them.

use axum::http::{HeaderMap, HeaderName, HeaderValue};

/// What every neutral name begins with.
pub const NEUTRAL: &str = "oaa-";
/// What every earlier name begins with.
pub const EARLIER: &str = "x-malgra-";

/// The neutral name of the header that ends in `rest` (`receipt`, `attestation`, `request-sig`).
pub fn neutral(rest: &str) -> String {
    format!("{NEUTRAL}{}", rest.to_ascii_lowercase())
}

/// The earlier name of the same header.
pub fn earlier(rest: &str) -> String {
    format!("{EARLIER}{}", rest.to_ascii_lowercase())
}

/// The part of a header name both of its names share, when it is one of these headers.
pub fn rest_of(name: &str) -> Option<&str> {
    let n = name.get(..NEUTRAL.len()).filter(|p| p.eq_ignore_ascii_case(NEUTRAL)).map(|_| &name[NEUTRAL.len()..]);
    n.or_else(|| name.get(..EARLIER.len()).filter(|p| p.eq_ignore_ascii_case(EARLIER)).map(|_| &name[EARLIER.len()..]))
}

/// One value out of what the two names carry. `Err(())`: they differ.
///
/// Every value given must be the same bytes, whichever name it came under and however often.
pub fn one<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Result<Option<&'a [u8]>, ()> {
    let mut it = values.into_iter();
    let Some(first) = it.next() else { return Ok(None) };
    if it.all(|v| v == first) {
        Ok(Some(first))
    } else {
        Err(())
    }
}

/// What a conflict is called in an error and in the ledger (`request_rejected`).
pub const CONFLICT: &str = "header_conflict";

fn conflict(rest: &str) -> String {
    format!("{} and {} carry different values", neutral(rest), earlier(rest))
}

/// The value of the header `rest` under either name. `Err`: the names (or one name sent twice)
/// carry different values, and the message is to be refused.
pub fn get<'a>(headers: &'a HeaderMap, rest: &str) -> Result<Option<&'a HeaderValue>, String> {
    let (n, e) = (neutral(rest), earlier(rest));
    let mut all = headers.get_all(n.as_str()).iter().chain(headers.get_all(e.as_str()).iter());
    let Some(first) = all.next() else { return Ok(None) };
    if all.all(|v| v.as_bytes() == first.as_bytes()) {
        Ok(Some(first))
    } else {
        Err(conflict(rest))
    }
}

/// Every header of a message that has two names, checked at once: `Err` names the first whose
/// values differ. A receiver calls this before it reads any of them, so a header it only passes
/// on is checked as well.
pub fn check(headers: &HeaderMap) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for name in headers.keys() {
        let Some(rest) = rest_of(name.as_str()) else { continue };
        if seen.insert(rest.to_string()) {
            get(headers, rest)?;
        }
    }
    Ok(())
}

/// Set the header `rest` on a message that is sent: under the neutral name, and under the earlier
/// one too when `with_earlier`. A name or value HTTP does not allow sets nothing.
pub fn set(headers: &mut HeaderMap, rest: &str, value: &str, with_earlier: bool) {
    let Ok(v) = HeaderValue::from_str(value) else { return };
    if let Ok(n) = HeaderName::from_bytes(neutral(rest).as_bytes()) {
        headers.insert(n, v.clone());
    }
    if with_earlier {
        if let Ok(n) = HeaderName::from_bytes(earlier(rest).as_bytes()) {
            headers.insert(n, v);
        }
    }
}

/// The same check for headers kept as text pairs (the inner headers of the encrypted channel,
/// specs/06 §4): the value of `rest` under either name, or `Err` when the values differ.
pub fn get_pairs<'a, K: AsRef<str>, V: AsRef<str>>(pairs: impl IntoIterator<Item = (&'a K, &'a V)>, rest: &str) -> Result<Option<&'a str>, String>
where
    K: 'a,
    V: 'a,
{
    let (n, e) = (neutral(rest), earlier(rest));
    let mut found: Option<&'a str> = None;
    for (k, v) in pairs {
        let k = k.as_ref();
        if !(k.eq_ignore_ascii_case(&n) || k.eq_ignore_ascii_case(&e)) {
            continue;
        }
        match found {
            Some(f) if f.as_bytes() != v.as_ref().as_bytes() => return Err(conflict(rest)),
            _ => found = Some(v.as_ref()),
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn either_name_is_read() {
        let v = |h: &HeaderMap| get(h, "attestation").unwrap().map(|v| v.to_str().unwrap().to_string());
        assert_eq!(v(&map(&[("oaa-attestation", "a.b.c")])).as_deref(), Some("a.b.c"));
        assert_eq!(v(&map(&[("x-malgra-attestation", "a.b.c")])).as_deref(), Some("a.b.c"));
        assert_eq!(v(&map(&[("OAA-Attestation", "a.b.c"), ("X-Malgra-Attestation", "a.b.c")])).as_deref(), Some("a.b.c"));
        assert_eq!(v(&map(&[("x-other", "1")])), None);
        assert_eq!(get(&map(&[("oaa-receipt", "r")]), "Receipt").unwrap().unwrap(), "r", "names are not case-sensitive");
    }

    #[test]
    fn different_values_are_refused() {
        let both = map(&[("oaa-attestation", "a.b.c"), ("x-malgra-attestation", "a.b.d")]);
        assert_eq!(get(&both, "attestation").unwrap_err(), "oaa-attestation and x-malgra-attestation carry different values");
        assert!(check(&both).is_err());
        // values are compared as bytes: neither case nor surrounding space is folded
        assert!(get(&map(&[("oaa-accept-receipt", "cose"), ("x-malgra-accept-receipt", "COSE")]), "accept-receipt").is_err());
        assert!(get(&map(&[("oaa-request-ts", "17"), ("x-malgra-request-ts", "17 ")]), "request-ts").is_err(), "nothing is trimmed");
        assert!(get(&map(&[("oaa-request-ts", "17"), ("x-malgra-request-ts", "017")]), "request-ts").is_err());
        // one name sent twice with two values is the same doubt
        assert!(get(&map(&[("oaa-attestation", "a"), ("oaa-attestation", "b")]), "attestation").is_err());
        assert!(get(&map(&[("oaa-attestation", "a"), ("oaa-attestation", "a")]), "attestation").is_ok());
    }

    #[test]
    fn a_message_is_checked_whole() {
        assert!(check(&map(&[("oaa-attestation", "a"), ("x-malgra-attestation", "a"), ("authorization", "Bearer k")])).is_ok());
        // a header this receiver never reads is checked too
        let passed_on = map(&[("oaa-attestation", "a"), ("oaa-session", "s1"), ("x-malgra-session", "s2")]);
        assert_eq!(check(&passed_on).unwrap_err(), "oaa-session and x-malgra-session carry different values");
        assert!(check(&HeaderMap::new()).is_ok());
    }

    #[test]
    fn sending_sets_both_names_or_one() {
        let mut h = HeaderMap::new();
        set(&mut h, "receipt", "v1.x.y", true);
        assert_eq!((h["oaa-receipt"].to_str().unwrap(), h["x-malgra-receipt"].to_str().unwrap()), ("v1.x.y", "v1.x.y"));
        let mut h = HeaderMap::new();
        set(&mut h, "receipt", "v1.x.y", false);
        assert!(h.contains_key("oaa-receipt") && !h.contains_key("x-malgra-receipt"));
        set(&mut h, "pii", "bad\nvalue", true);
        assert!(!h.contains_key("oaa-pii"), "a value HTTP does not allow is not sent");
    }

    #[test]
    fn inner_headers_follow_the_same_rule() {
        let pairs = |p: &[(&str, &str)]| p.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>();
        let p = pairs(&[("OAA-Attestation", "a.b.c"), ("content-type", "application/json")]);
        assert_eq!(get_pairs(p.iter().map(|(k, v)| (k, v)), "attestation").unwrap(), Some("a.b.c"));
        let p = pairs(&[("x-malgra-attestation", "a.b.c"), ("oaa-attestation", "a.b.c")]);
        assert_eq!(get_pairs(p.iter().map(|(k, v)| (k, v)), "attestation").unwrap(), Some("a.b.c"));
        let p = pairs(&[("x-malgra-attestation", "a.b.c"), ("oaa-attestation", "a.b.c ")]);
        assert!(get_pairs(p.iter().map(|(k, v)| (k, v)), "attestation").is_err(), "inner values are compared as they are");
        assert_eq!(rest_of("X-Malgra-Request-Sig"), Some("Request-Sig"));
        assert_eq!(rest_of("oaa-receipt"), Some("receipt"));
        assert_eq!(rest_of("authorization"), None);
        assert_eq!(one([b"a".as_slice(), b"a".as_slice()]), Ok(Some(b"a".as_slice())));
        assert_eq!(one([b"a".as_slice(), b"b".as_slice()]), Err(()));
        assert_eq!(one(std::iter::empty::<&[u8]>()), Ok(None));
    }
}
