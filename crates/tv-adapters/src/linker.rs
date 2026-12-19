use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use tv_spec::{CaseId, LinkConfidence, SpecError};

use crate::SourceSession;
use crate::codex::CodexThreadSummary;
use crate::hash::{parse_iso_epoch_ms, sha256_hex_string};

pub const HEURISTIC_TIME_WINDOW_SEC: i64 = 300;
pub const HEURISTIC_MIN_JACCARD: f64 = 0.25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedCase {
    pub case_id: CaseId,
    pub link_confidence: LinkConfidence,
    pub sessions: Vec<SourceSession>,
}

fn extract_ascii_date_prefix(raw: &str) -> &str {
    let Some(prefix) = raw.as_bytes().get(..10) else {
        return "1970-01-01";
    };
    let valid = prefix[0..4].iter().all(u8::is_ascii_digit)
        && prefix[4] == b'-'
        && prefix[5..7].iter().all(u8::is_ascii_digit)
        && prefix[7] == b'-'
        && prefix[8..10].iter().all(u8::is_ascii_digit);
    if valid { &raw[..10] } else { "1970-01-01" }
}

pub fn make_case_id(primary: &SourceSession) -> Result<CaseId, SpecError> {
    let date_part = extract_ascii_date_prefix(&primary.created_at);
    let input = format!("{}:{}", primary.source, primary.native_id);
    let digest = &sha256_hex_string(input.as_bytes())[..8];
    CaseId::parse(format!("{date_part}_{}_{digest}", primary.source))
}

fn normalize_cwd(path: Option<&Path>) -> String {
    let Some(raw) = path else {
        return String::new();
    };
    let canonical = fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf());
    canonical.to_string_lossy().trim_end_matches('/').to_owned()
}

fn tokenize(text: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let mut current = String::new();
    for ch in text.chars().take(4000) {
        if ch.is_alphanumeric() || ch == '_' {
            for lower in ch.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            if current.chars().count() >= 3 {
                tokens.insert(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if current.chars().count() >= 3 {
        tokens.insert(current);
    }
    tokens
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = u32::try_from(a.intersection(b).count()).unwrap_or(u32::MAX);
    let union = u32::try_from(a.len() + b.len())
        .unwrap_or(u32::MAX)
        .saturating_sub(inter);
    if union == 0 {
        return 0.0;
    }
    f64::from(inter) / f64::from(union)
}

fn time_overlaps(start_a: i64, end_a: i64, start_b: i64, end_b: i64) -> bool {
    start_a <= end_b.saturating_add(HEURISTIC_TIME_WINDOW_SEC)
        && start_b <= end_a.saturating_add(HEURISTIC_TIME_WINDOW_SEC)
}

#[must_use]
pub fn find_heuristic_codex_match(
    t3_session: &SourceSession,
    codex_summaries: &[CodexThreadSummary],
) -> Option<String> {
    let t_start = parse_iso_epoch_ms(&t3_session.created_at).map(|ms| ms / 1000)?;
    let t_end = parse_iso_epoch_ms(&t3_session.updated_at).map_or(t_start, |ms| ms / 1000);
    let norm_t_cwd = normalize_cwd(t3_session.cwd.as_deref());
    if norm_t_cwd.is_empty() {
        return None;
    }

    let seed_text = if t3_session.first_user_text.is_empty() {
        t3_session.title.as_str()
    } else {
        t3_session.first_user_text.as_str()
    };
    let t_tokens = tokenize(seed_text);

    let mut sorted: Vec<&CodexThreadSummary> = codex_summaries.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));

    let mut best_id: Option<String> = None;
    let mut best_score = 0.0_f64;

    for row in sorted {
        if normalize_cwd(Some(Path::new(&row.cwd))) != norm_t_cwd {
            continue;
        }
        let c_start = row.created_at;
        let c_end = if row.updated_at == 0 {
            c_start
        } else {
            row.updated_at
        };
        if c_start == 0 || !time_overlaps(t_start, t_end, c_start, c_end) {
            continue;
        }
        let cand_text = if row.first_user_message.is_empty() {
            row.title.as_str()
        } else {
            row.first_user_message.as_str()
        };
        let score = jaccard(&t_tokens, &tokenize(cand_text));
        if score >= HEURISTIC_MIN_JACCARD && score > best_score {
            best_score = score;
            best_id = Some(row.id.clone());
        }
    }

    best_id
}

pub fn link_sessions(
    primary: SourceSession,
    linked: Vec<SourceSession>,
    confidence: LinkConfidence,
) -> Result<LinkedCase, SpecError> {
    let case_id = make_case_id(&primary)?;
    let mut sessions = Vec::with_capacity(1 + linked.len());
    sessions.push(primary);
    sessions.extend(linked);
    Ok(LinkedCase {
        case_id,
        link_confidence: confidence,
        sessions,
    })
}
