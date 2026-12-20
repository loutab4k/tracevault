use std::borrow::Cow;
use std::collections::BTreeMap;

use regex::Regex;

use crate::replacement::replace_all_counted;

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
    (7..=40).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_hex_64(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn digest_context(prefix: &str) -> bool {
    let start = prefix.ceil_char_boundary(prefix.len().saturating_sub(96));
    let context = prefix[start..].trim_end_matches(|c: char| {
        c.is_ascii_whitespace() || matches!(c, ':' | '=' | '\\' | '"' | '\'' | '(' | '[')
    });
    let name = context
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-'))
        .next()
        .unwrap_or_default();
    let field = name.rsplit('_').next().unwrap_or_default();
    name.eq_ignore_ascii_case("blob_ref")
        || [
            "sha256", "sha-256", "blake3", "digest", "blob", "commit", "revision", "checksum",
            "tree", "parent",
        ]
        .iter()
        .any(|label| field.eq_ignore_ascii_case(label))
        || context.ends_with("git rev-parse HEAD")
}

fn stored_digest(token: &str) -> bool {
    token.rsplit_once('/').is_some_and(|(path, file)| {
        is_hex_64(file)
            && ["blobs", "objects/raw", "objects/sanitized"]
                .iter()
                .any(|root| {
                    path.strip_suffix(root)
                        .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('/'))
                })
    })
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
    let mut parts = token.split('/').filter(|p| !p.is_empty());
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    is_safe_path_segment(first) && is_safe_path_segment(second) && parts.all(is_safe_path_segment)
}

#[must_use]
pub fn is_placeholder(val: &str) -> bool {
    placeholder_len(val) == Some(val.len())
}

pub(crate) fn placeholder_len(value: &str) -> Option<usize> {
    let rest = value.strip_prefix("[REDACTED:")?;
    let end = rest
        .bytes()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        .count();
    (end > 0 && rest.as_bytes().get(end) == Some(&b']')).then_some("[REDACTED:".len() + end + 1)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

pub fn redact_high_entropy<'a>(
    text: &'a str,
    token_re: &Regex,
    counts: &mut BTreeMap<String, usize>,
) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    let matches = token_re.find_iter(text).filter_map(|m| {
        let start = m.start();
        let end = m.end();
        if (start > 0 && is_token_char(bytes[start - 1]))
            || (end < bytes.len() && is_token_char(bytes[end]))
        {
            return None;
        }
        let tok = m.as_str();
        if is_hex_64(tok) {
            return (!digest_context(&text[..start])).then(|| m.range());
        }
        if is_placeholder(tok)
            || is_hex_only(tok)
            || stored_digest(tok)
            || is_safe_filesystem_path(tok)
        {
            return None;
        }
        (char_class_count(tok) >= 3 && shannon_entropy(tok) >= HIGH_ENTROPY_THRESHOLD)
            .then(|| m.range())
    });
    replace_all_counted(text, matches, "HIGH_ENTROPY", counts)
}
