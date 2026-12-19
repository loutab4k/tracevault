use std::collections::BTreeMap;

use regex::Regex;

const UNIX_SEGMENT_MAX_LEN: usize = 28;
const UNIX_SEGMENT_HIGH_ENTROPY: f64 = 4.3;
const UNIX_MIXED_MIN_LEN: usize = 16;
const UNIX_MIXED_ENTROPY: f64 = 4.2;
const HIGH_ENTROPY_THRESHOLD: f64 = 4.4;

#[must_use]
pub fn shannon_entropy(token: &str) -> f64 {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    for &b in bytes {
        freq[usize::from(b)] += 1;
    }
    let len = f64::from(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    let mut entropy = 0.0_f64;
    for count in freq {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[must_use]
pub fn char_class_count(token: &str) -> u8 {
    let mut lower = 0u8;
    let mut upper = 0u8;
    let mut digit = 0u8;
    for b in token.bytes() {
        if b.is_ascii_lowercase() {
            lower = 1;
        } else if b.is_ascii_uppercase() {
            upper = 1;
        } else if b.is_ascii_digit() {
            digit = 1;
        }
    }
    lower + upper + digit
}

fn is_hex_only(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_unix_segment_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn is_safe_path_segment(part: &str) -> bool {
    if part.is_empty() || !part.bytes().all(is_unix_segment_char) {
        return false;
    }
    if part.len() >= UNIX_SEGMENT_MAX_LEN && shannon_entropy(part) >= UNIX_SEGMENT_HIGH_ENTROPY {
        return false;
    }
    if part.len() >= UNIX_MIXED_MIN_LEN
        && char_class_count(part) >= 3
        && shannon_entropy(part) >= UNIX_MIXED_ENTROPY
    {
        return false;
    }
    true
}

#[must_use]
pub fn is_safe_filesystem_path(token: &str) -> bool {
    if !token.starts_with('/') {
        return false;
    }
    let parts: Vec<&str> = token.split('/').filter(|p| !p.is_empty()).collect();
    parts.len() >= 2 && parts.into_iter().all(is_safe_path_segment)
}

#[must_use]
pub fn is_placeholder(val: &str) -> bool {
    val.strip_prefix("[REDACTED:")
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|inner| {
            !inner.is_empty()
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

pub fn redact_high_entropy(
    text: &str,
    token_re: &Regex,
    counts: &mut BTreeMap<String, usize>,
) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut hits = 0usize;

    for m in token_re.find_iter(text) {
        let start = m.start();
        let end = m.end();
        if start < cursor {
            continue;
        }
        let left_ok = start == 0 || !is_token_char(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_token_char(bytes[end]);
        if !left_ok || !right_ok {
            continue;
        }
        let tok = m.as_str();
        if is_placeholder(tok) || is_hex_only(tok) || is_safe_filesystem_path(tok) {
            continue;
        }
        if char_class_count(tok) >= 3 && shannon_entropy(tok) >= HIGH_ENTROPY_THRESHOLD {
            out.push_str(&text[cursor..start]);
            out.push_str("[REDACTED:HIGH_ENTROPY]");
            cursor = end;
            hits += 1;
        }
    }

    if hits == 0 {
        return text.to_owned();
    }
    out.push_str(&text[cursor..]);
    *counts.entry("HIGH_ENTROPY".to_owned()).or_insert(0) += hits;
    out
}
