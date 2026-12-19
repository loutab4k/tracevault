use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tv_spec::{Blake3Digest, HexDigest64, SpecError};

#[must_use]
pub fn sha256_hex_string(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub fn sha256_digest(bytes: &[u8]) -> Result<HexDigest64, SpecError> {
    HexDigest64::parse("sha256", sha256_hex_string(bytes))
}

pub fn blake3_digest(bytes: &[u8]) -> Result<Blake3Digest, SpecError> {
    Blake3Digest::parse(blake3::hash(bytes).to_hex().to_string())
}

#[must_use]
pub fn safe_id_part(value: &str) -> String {
    let mut cleaned = String::with_capacity(value.len());
    let mut prev_underscore = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            cleaned.push(ch);
            prev_underscore = false;
        } else if !prev_underscore {
            cleaned.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = cleaned.trim_matches('_');
    let truncated: String = trimmed.chars().take(96).collect();
    if truncated.is_empty() {
        "thread".to_owned()
    } else {
        truncated
    }
}

#[must_use]
pub fn sort_json_keys(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(sort_json_keys).collect()),
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut sorted = Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k, sort_json_keys(v));
            }
            Value::Object(sorted)
        }
        other => other,
    }
}

#[must_use]
pub fn parse_iso_epoch_ms(value: &str) -> Option<i64> {
    if value.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

#[must_use]
pub fn epoch_secs_to_iso(secs: Option<i64>) -> String {
    let Some(ts) = secs.filter(|&v| v != 0) else {
        return String::new();
    };
    DateTime::<Utc>::from_timestamp(ts, 0).map_or_else(String::new, |dt| {
        dt.to_rfc3339_opts(SecondsFormat::Secs, true)
    })
}

#[must_use]
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

#[must_use]
pub fn duration_ms_between(started: Option<&str>, completed: Option<&str>) -> Option<u64> {
    let s = parse_iso_epoch_ms(started?)?;
    let c = parse_iso_epoch_ms(completed?)?;
    u64::try_from((c - s).max(0)).ok()
}
