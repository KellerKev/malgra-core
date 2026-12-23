//! Canonical JSON for values that are hashed or signed: the JSON Canonicalization Scheme of
//! RFC 8785 (JCS). The gateway, the proxy and every other party that signs or verifies a hash over
//! a JSON value must produce exactly these bytes, so the implementation lives in one place.
//!
//! - object keys sorted by their UTF-16 code units;
//! - no whitespace between tokens;
//! - strings as UTF-8: only `"`, `\` and the control characters U+0000 to U+001F are escaped
//!   (`\b \f \n \r \t`, otherwise lowercase `\u00xx`);
//! - numbers as ECMAScript writes them: `1.0` → `1`, `1e-5` → `0.00001`, `1e21` → `1e+21`.
//!
//! Every number is an IEEE-754 double, as in RFC 8785: an integer beyond ±(2^53 − 1) is written as
//! the nearest double. A producer that needs such a value exactly sends it as a string.

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Number, Value};
use std::cell::Cell;
use std::collections::HashSet;

/// The largest integer a double holds exactly (2^53 − 1).
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// The canonical form of `v` (RFC 8785).
pub fn canonical(v: &Value) -> String {
    let mut out = String::new();
    write(v, &mut out);
    out
}

fn write(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&number(n)),
        Value::String(s) => string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // Sorted here, by UTF-16 code units, whatever order the map itself keeps: byte order
            // (a BTreeMap) differs from it for keys outside the Basic Multilingual Plane.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(k, out);
                out.push(':');
                write(item, out);
            }
            out.push('}');
        }
    }
}

fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn number(n: &Number) -> String {
    if let Some(u) = n.as_u64() {
        return if u <= MAX_SAFE_INTEGER { u.to_string() } else { es_number(u as f64) };
    }
    if let Some(i) = n.as_i64() {
        return if i.unsigned_abs() <= MAX_SAFE_INTEGER { i.to_string() } else { es_number(i as f64) };
    }
    es_number(n.as_f64().unwrap_or(0.0))
}

/// A double as ECMAScript's `Number::toString` writes it (RFC 8785 §3.2.2.3). serde_json (Ryu)
/// gives the shortest digits that read back as the same double, with an exact tie going to the even
/// digit as ECMAScript requires; only the layout of those digits differs. (Rust's own `{:e}` breaks
/// such a tie the other way: 1424953923781206.25 becomes …206.3 instead of …206.2.)
pub fn es_number(x: f64) -> String {
    if x == 0.0 || !x.is_finite() {
        return "0".to_string(); // -0 is 0; a JSON value holds no NaN or infinity
    }
    let text = serde_json::to_string(&x.abs()).unwrap_or_default();
    let (mantissa, exponent) = text.split_once('e').unwrap_or((text.as_str(), "0"));
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{int_part}{frac_part}");
    let leading = all.len() - all.trim_start_matches('0').len();
    let digits = all.trim_matches('0');
    let k = digits.len() as i32;
    // The value is 0.<digits> × 10^n: the decimal point sits after n digits.
    let n = int_part.len() as i32 + exponent.parse::<i32>().unwrap_or(0) - leading as i32;
    let mut out = String::with_capacity(24);
    if x < 0.0 {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(digits);
        out.push_str(&"0".repeat((n - k) as usize));
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.push_str(&"0".repeat((-n) as usize));
        out.push_str(digits);
    } else {
        let e = n - 1;
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if e < 0 { '-' } else { '+' });
        out.push_str(&e.abs().to_string());
    }
    out
}

/// True when a JSON text holds an object with the same key twice. Parsers disagree on which value
/// such a key has, so a text like that has no single reading and must not be hashed or signed.
/// A text that is not JSON at all is not reported here: parsing it fails elsewhere.
pub fn has_duplicate_keys(text: &[u8]) -> bool {
    let found = Cell::new(false);
    let mut de = serde_json::Deserializer::from_slice(text);
    let _ = Scan(&found).deserialize(&mut de);
    found.get()
}

struct Scan<'a>(&'a Cell<bool>);

impl<'de> DeserializeSeed<'de> for Scan<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Scan<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(Scan(self.0))?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                self.0.set(true);
            }
            map.next_value_seed(Scan(self.0))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The number examples of RFC 8785, Appendix B: IEEE-754 bit pattern → canonical text.
    #[test]
    fn numbers_as_in_rfc_8785_appendix_b() {
        let cases: [(u64, &str); 24] = [
            (0x0000000000000000, "0"),
            (0x8000000000000000, "0"),
            (0x0000000000000001, "5e-324"),
            (0x8000000000000001, "-5e-324"),
            (0x7fefffffffffffff, "1.7976931348623157e+308"),
            (0xffefffffffffffff, "-1.7976931348623157e+308"),
            (0x4340000000000000, "9007199254740992"),
            (0xc340000000000000, "-9007199254740992"),
            (0x4430000000000000, "295147905179352830000"),
            (0x44b52d02c7e14af5, "9.999999999999997e+22"),
            (0x44b52d02c7e14af6, "1e+23"),
            (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
            (0x444b1ae4d6e2ef4e, "999999999999999700000"),
            (0x444b1ae4d6e2ef4f, "999999999999999900000"),
            (0x444b1ae4d6e2ef50, "1e+21"),
            (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
            (0x3eb0c6f7a0b5ed8d, "0.000001"),
            (0x41b3de4355555553, "333333333.3333332"),
            (0x41b3de4355555554, "333333333.33333325"),
            (0x41b3de4355555555, "333333333.3333333"),
            (0x41b3de4355555556, "333333333.3333334"),
            (0x41b3de4355555557, "333333333.33333343"),
            (0xbecbf647612f3696, "-0.0000033333333333333333"),
            (0x43143ff3c1cb0959, "1424953923781206.2"),
        ];
        for (bits, want) in cases {
            assert_eq!(es_number(f64::from_bits(bits)), want, "bits {bits:016x}");
        }
    }

    #[test]
    fn numbers_in_values() {
        let v: Value = serde_json::from_str(r#"{"a":1.0,"b":1e-05,"c":1e21,"d":0.7,"e":-0.0,"f":10,"g":-3,"h":1.5e300,"i":100.0}"#).unwrap();
        assert_eq!(canonical(&v), r#"{"a":1,"b":0.00001,"c":1e+21,"d":0.7,"e":0,"f":10,"g":-3,"h":1.5e+300,"i":100}"#);
        // Integers a double cannot hold exactly are written as the double, as RFC 8785 does.
        let big: Value = serde_json::from_str(r#"[9007199254740991,9007199254740993,-9007199254740993,18446744073709551615]"#).unwrap();
        assert_eq!(canonical(&big), "[9007199254740991,9007199254740992,-9007199254740992,18446744073709552000]");
    }

    /// A float read from JSON text must be the double its digits name, or the canonical form of
    /// the parsed value is not the one the sender hashed. serde_json reads long floats one unit in
    /// the last place off unless `float_roundtrip` is on (see Cargo.toml); these are such values.
    #[test]
    fn long_floats_are_read_exactly() {
        for text in ["-2.634073021688141e+75", "7.884707671321887e-76", "2.0278311027403974e+62",
                     "5.336186130365805e-163", "1.869818687813732e-39", "0.30000000000000004"] {
            let v: Value = serde_json::from_str(&format!("[{text}]")).unwrap();
            assert_eq!(canonical(&v), format!("[{text}]"));
        }
    }

    /// RFC 8785 §3.2.3: keys are ordered by UTF-16 code units, so U+1F600 (a surrogate pair
    /// starting with D83D) sorts before U+FB33, the reverse of their UTF-8 byte order.
    #[test]
    fn keys_sorted_by_utf16_code_units() {
        let v = json!({"\u{20ac}": "Euro Sign", "\r": "Carriage Return", "\u{fb33}": "Hebrew Letter Dalet With Dagesh",
                       "1": "One", "\u{1f600}": "Emoji: Grinning Face", "\u{80}": "Control", "\u{f6}": "Latin Small Letter O With Diaeresis"});
        let want = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\
                    \"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
        assert_eq!(canonical(&v), want);
    }

    #[test]
    fn strings_escape_only_what_must_be() {
        let v = json!({"s": "quote \" backslash \\ slash / bell \u{07} nl \n tab \t del \u{7f} Zürich 日本語 🚀"});
        assert_eq!(canonical(&v), "{\"s\":\"quote \\\" backslash \\\\ slash / bell \\u0007 nl \\n tab \\t del \u{7f} Zürich 日本語 🚀\"}");
    }

    #[test]
    fn nested_values_and_empty_containers() {
        let v = json!({"b": [3, {"z": null, "a": true}, []], "a": {}});
        assert_eq!(canonical(&v), r#"{"a":{},"b":[3,{"a":true,"z":null},[]]}"#);
    }

    #[test]
    fn duplicate_keys_are_found_at_any_depth() {
        assert!(!has_duplicate_keys(br#"{"a":1,"b":{"a":2},"c":[{"a":3},{"a":4}]}"#));
        assert!(has_duplicate_keys(br#"{"a":1,"a":2}"#));
        assert!(has_duplicate_keys(br#"{"x":[{"k":1,"k":1}]}"#));
        assert!(has_duplicate_keys(br#"{"m":{"n":{"k":"a","k":"b"}}}"#));
        // An escaped spelling of the same key is the same key.
        assert!(has_duplicate_keys(b"{\"a\":1,\"\\u0061\":2}"));
        assert!(!has_duplicate_keys(b"not json"));
        assert!(!has_duplicate_keys(b"[1,2,3]"));
    }
}
