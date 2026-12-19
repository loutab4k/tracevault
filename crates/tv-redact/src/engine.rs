use std::collections::BTreeMap;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::{Captures, Regex, RegexBuilder};

use crate::entropy::{is_placeholder, redact_high_entropy};
use crate::{RedactionError, RedactionOutcome, Redactor};

const MAX_PEM_BODY_BYTES: usize = 65_536;
const CUSTOM_REGEX_SIZE_LIMIT: usize = 1 << 20;

type BoundaryPred = fn(u8) -> bool;

fn is_url_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_gh_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_oauth_left(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn is_slack_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

struct CompiledRules {
    prefilter: AhoCorasick,
    begin_pem: Regex,
    end_pem: Regex,
    unclosed_pem: Regex,
    age_key: Regex,
    jwt: Regex,
    anthropic: Regex,
    openai: Regex,
    github: Regex,
    aws_key: Regex,
    aws_secret: Regex,
    google_api: Regex,
    google_oauth: Regex,
    slack: Regex,
    bearer: Regex,
    url_cred: Regex,
    url_token: Regex,
    json_secret: Regex,
    escaped_json_secret: Regex,
    env_secret: Regex,
    high_entropy: Regex,
}

fn must_compile(pattern: &str) -> Result<Regex, RedactionError> {
    RegexBuilder::new(pattern)
        .size_limit(CUSTOM_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| RedactionError::InvalidPattern(e.to_string()))
}

fn build_compiled_rules() -> Result<CompiledRules, RedactionError> {
    let prefilter = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build([
            "PRIVATE KEY",
            "AGE-SECRET-KEY-",
            "eyJ",
            "sk-ant-",
            "sk-",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "AKIA",
            "ASIA",
            "aws_secret_access_key",
            "AIza",
            "ya29.",
            "1//",
            "xox",
            "Bearer",
            "Basic",
            "://",
        ])
        .map_err(|e| RedactionError::InvalidPattern(e.to_string()))?;

    Ok(CompiledRules {
        prefilter,
        begin_pem: must_compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")?,
        end_pem: must_compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")?,
        unclosed_pem: must_compile(
            r#"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:[ \t]*[A-Za-z0-9+/=._-]+)?(?:(?:(?:\r?\n|(?:\\r)?\\n)[A-Za-z0-9-]+:[ \t]*[^\r\n\\"]*)*(?:(?:\r?\n|(?:\\r)?\\n)[ \t]*(?:\r?\n|(?:\\r)?\\n)[ \t]*[A-Za-z0-9+/=._-]+[ \t]*)?)?(?:(?:\r?\n|(?:\\r)?\\n)[ \t]*[A-Za-z0-9+/=._-]+[ \t]*)*"#,
        )?,
        age_key: must_compile(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{20,}")?,
        jwt: must_compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")?,
        anthropic: must_compile(r"sk-ant-[A-Za-z0-9_-]{16,}")?,
        openai: must_compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}")?,
        github: must_compile(
            r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
        )?,
        aws_key: must_compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")?,
        aws_secret: must_compile(
            r#"(?i)(["']?\baws_secret_access_key["']?\s*[=:]\s*["']?)([A-Za-z0-9/+=]{32,64})(["']?)"#,
        )?,
        google_api: must_compile(r"AIza[0-9A-Za-z_-]{35}")?,
        google_oauth: must_compile(r"(?:ya29\.[A-Za-z0-9._-]{20,}|1//[A-Za-z0-9_-]{20,})")?,
        slack: must_compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")?,
        bearer: must_compile(
            r#"(?i)((?:["']?\bAuthorization["']?\s*:\s*["']?)(?:Bearer|Basic)\s+|\bBearer\s+)([A-Za-z0-9._~+/=-]{12,})"#,
        )?,
        url_cred: must_compile(
            r#"(?i)(\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@"'><]{0,128}:)([^/\s"'<>]{1,256})(@(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?)"#,
        )?,
        url_token: must_compile(
            r#"(?i)(\b[a-z][a-z0-9+.-]{1,15}://)([^/\s:@"'><]{8,256})(@(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?)"#,
        )?,
        json_secret: must_compile(
            r#"(?i)("[A-Za-z0-9_-]{0,40}(?:secret|token|password|passwd|api_key|apikey|private_key|privatekey|access_key|accesskey|auth_key|authkey|client_secret|clientsecret)[A-Za-z0-9_-]{0,40}"\s*:\s*")((?:\\[^\n]|[^"\\\n])+)(")"#,
        )?,
        escaped_json_secret: must_compile(
            r#"(?i)(\\"[A-Za-z0-9_-]{0,40}(?:secret|token|password|passwd|api_key|apikey|private_key|privatekey|access_key|accesskey|auth_key|authkey|client_secret|clientsecret)[A-Za-z0-9_-]{0,40}\\"\s*:\s*\\")((?:\\\\\\\\|\\\\\\"|\\\\[^"\\\n]|\\[^"\\\n]|[^"\\\n])+)(\\")"#,
        )?,
        env_secret: must_compile(
            r#"(?im)(^|[ \t;|&]+)((?:\$[ \t]+)?(?:(?:export|env)[ \t]+)?[A-Z0-9_]{0,40}(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET)[A-Z0-9_]{0,40}[ \t]*[=:][ \t]*)("(?:\\[^\n]|[^"\\\n])+"|'[^'\n]+'|[^\s#"'\n;|&]+)"#,
        )?,
        high_entropy: must_compile(r"[A-Za-z0-9+/_-]{32,}={0,2}")?,
    })
}

static BASE_RULES: OnceLock<Result<CompiledRules, String>> = OnceLock::new();

fn base_rules() -> Result<&'static CompiledRules, RedactionError> {
    BASE_RULES
        .get_or_init(|| build_compiled_rules().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| RedactionError::InvalidPattern(e.clone()))
}

fn add_count(counts: &mut BTreeMap<String, usize>, label: &str, delta: usize) {
    if delta > 0 {
        *counts.entry(label.to_owned()).or_insert(0) += delta;
    }
}

fn redact_closed_pems(
    text: &str,
    rules: &CompiledRules,
    counts: &mut BTreeMap<String, usize>,
) -> String {
    if !text.contains("PRIVATE KEY") || !text.contains("-----END ") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut hits = 0usize;
    let mut cached_end: Option<(usize, usize)> = None;

    for b_match in rules.begin_pem.find_iter(text) {
        let b_start = b_match.start();
        let b_end = b_match.end();
        if b_start < cursor {
            continue;
        }
        let end_span = match cached_end {
            Some((es, ee)) if es >= b_end => Some((es, ee)),
            _ => {
                cached_end = rules
                    .end_pem
                    .find_at(text, b_end)
                    .map(|m| (m.start(), m.end()));
                cached_end
            }
        };
        let Some((e_start, e_end)) = end_span else {
            break;
        };
        if e_start - b_end <= MAX_PEM_BODY_BYTES {
            out.push_str(&text[cursor..b_start]);
            out.push_str("[REDACTED:PRIVATE_KEY]");
            cursor = e_end;
            cached_end = None;
            hits += 1;
        }
    }

    if hits == 0 {
        return text.to_owned();
    }
    out.push_str(&text[cursor..]);
    add_count(counts, "PRIVATE_KEY", hits);
    out
}

fn replace_bounded(
    text: &str,
    pattern: &Regex,
    left_pred: BoundaryPred,
    right_pred: BoundaryPred,
    label: &str,
    counts: &mut BTreeMap<String, usize>,
) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut hits = 0usize;

    for m in pattern.find_iter(text) {
        let start = m.start();
        let end = m.end();
        if start < cursor {
            continue;
        }
        let left_ok = start == 0 || !left_pred(bytes[start - 1]);
        let right_ok = end == bytes.len() || !right_pred(bytes[end]);
        if !left_ok || !right_ok {
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str("[REDACTED:");
        out.push_str(label);
        out.push(']');
        cursor = end;
        hits += 1;
    }

    if hits == 0 {
        return text.to_owned();
    }
    out.push_str(&text[cursor..]);
    add_count(counts, label, hits);
    out
}

fn replace_all_counted(
    text: &str,
    pattern: &Regex,
    label: &str,
    counts: &mut BTreeMap<String, usize>,
    mut replacer: impl FnMut(&Captures<'_>) -> Option<String>,
) -> String {
    let mut hits = 0usize;
    let output = pattern.replace_all(text, |caps: &Captures<'_>| {
        if let Some(rep) = replacer(caps) {
            hits += 1;
            rep
        } else {
            caps.get(0)
                .map_or_else(String::new, |m| m.as_str().to_owned())
        }
    });
    add_count(counts, label, hits);
    output.into_owned()
}

fn strip_matching_quotes(val: &str) -> &str {
    val.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(val)
}

#[derive(Debug, Clone)]
pub struct RedactionEngine {
    custom_rules: Vec<Regex>,
}

impl RedactionEngine {
    pub fn new(extra_patterns: &[String]) -> Result<Self, RedactionError> {
        let _ = base_rules()?;
        let mut custom_rules = Vec::with_capacity(extra_patterns.len());
        for pat in extra_patterns {
            custom_rules.push(must_compile(pat)?);
        }
        Ok(Self { custom_rules })
    }

    pub fn default_engine() -> Result<Self, RedactionError> {
        Self::new(&[])
    }
}

fn apply_prefiltered_rules(
    input: &str,
    rules: &CompiledRules,
    counts: &mut BTreeMap<String, usize>,
) -> (String, bool) {
    let mut out = redact_closed_pems(input, rules, counts);
    out = replace_bounded(
        &out,
        &rules.age_key,
        is_alnum,
        is_alnum,
        "AGE_SECRET_KEY",
        counts,
    );
    out = replace_bounded(
        &out,
        &rules.jwt,
        is_url_token_char,
        is_url_token_char,
        "JWT",
        counts,
    );
    out = replace_bounded(
        &out,
        &rules.anthropic,
        is_url_token_char,
        is_url_token_char,
        "ANTHROPIC_KEY",
        counts,
    );
    out = replace_bounded(
        &out,
        &rules.openai,
        is_url_token_char,
        is_url_token_char,
        "OPENAI_KEY",
        counts,
    );
    out = replace_bounded(
        &out,
        &rules.github,
        is_gh_char,
        is_gh_char,
        "GITHUB_TOKEN",
        counts,
    );
    out = replace_bounded(
        &out,
        &rules.aws_key,
        is_alnum,
        is_alnum,
        "AWS_ACCESS_KEY",
        counts,
    );
    out = replace_bounded(
        &out,
        &rules.google_api,
        is_url_token_char,
        is_url_token_char,
        "GOOGLE_API_KEY",
        counts,
    );
    out = replace_bounded(
        &out,
        &rules.google_oauth,
        is_oauth_left,
        is_url_token_char,
        "GOOGLE_OAUTH",
        counts,
    );
    out = replace_bounded(
        &out,
        &rules.slack,
        is_slack_char,
        is_slack_char,
        "SLACK_TOKEN",
        counts,
    );

    let mut escalated_secret = false;
    if out.contains("PRIVATE KEY") {
        let before = counts.get("PRIVATE_KEY").copied().unwrap_or(0);
        out = replace_all_counted(&out, &rules.unclosed_pem, "PRIVATE_KEY", counts, |_| {
            Some("[REDACTED:PRIVATE_KEY_UNCLOSED]".to_owned())
        });
        escalated_secret = counts.get("PRIVATE_KEY").copied().unwrap_or(0) > before;
    }
    out = apply_auth_and_url_rules(&out, rules, counts);
    (out, escalated_secret)
}

fn apply_auth_and_url_rules(
    input: &str,
    rules: &CompiledRules,
    counts: &mut BTreeMap<String, usize>,
) -> String {
    let mut out = replace_all_counted(input, &rules.aws_secret, "AWS_SECRET_KEY", counts, |caps| {
        let p = caps.get(1).map_or("", |m| m.as_str());
        let s = caps.get(3).map_or("", |m| m.as_str());
        Some(format!("{p}[REDACTED:AWS_SECRET_KEY]{s}"))
    });
    out = replace_all_counted(&out, &rules.bearer, "AUTH_HEADER", counts, |caps| {
        let p = caps.get(1).map_or("", |m| m.as_str());
        Some(format!("{p}[REDACTED:AUTH_HEADER]"))
    });
    out = replace_all_counted(&out, &rules.url_cred, "URL_CRED", counts, |caps| {
        let p = caps.get(1).map_or("", |m| m.as_str());
        let s = caps.get(3).map_or("", |m| m.as_str());
        Some(format!("{p}[REDACTED:URL_CRED]{s}"))
    });
    replace_all_counted(&out, &rules.url_token, "URL_CRED", counts, |caps| {
        let val = caps.get(2).map_or("", |m| m.as_str());
        if is_placeholder(val) {
            return None;
        }
        let p = caps.get(1).map_or("", |m| m.as_str());
        let s = caps.get(3).map_or("", |m| m.as_str());
        Some(format!("{p}[REDACTED:URL_CRED]{s}"))
    })
}

impl Redactor for RedactionEngine {
    fn redact(&self, input: &str) -> RedactionOutcome {
        let Ok(rules) = base_rules() else {
            return RedactionOutcome {
                text: input.to_owned(),
                counts: BTreeMap::new(),
                escalated_secret: false,
            };
        };

        let mut counts = BTreeMap::new();
        let (mut out, escalated_secret) = if rules.prefilter.is_match(input) {
            apply_prefiltered_rules(input, rules, &mut counts)
        } else {
            (input.to_owned(), false)
        };

        out = replace_all_counted(
            &out,
            &rules.json_secret,
            "JSON_SECRET",
            &mut counts,
            |caps| {
                let val = caps.get(2).map_or("", |m| m.as_str());
                if is_placeholder(val) {
                    return None;
                }
                let p = caps.get(1).map_or("", |m| m.as_str());
                let s = caps.get(3).map_or("", |m| m.as_str());
                Some(format!("{p}[REDACTED:JSON_SECRET]{s}"))
            },
        );

        out = replace_all_counted(
            &out,
            &rules.escaped_json_secret,
            "JSON_SECRET",
            &mut counts,
            |caps| {
                let val = caps.get(2).map_or("", |m| m.as_str());
                if is_placeholder(val) {
                    return None;
                }
                let p = caps.get(1).map_or("", |m| m.as_str());
                let s = caps.get(3).map_or("", |m| m.as_str());
                Some(format!("{p}[REDACTED:JSON_SECRET]{s}"))
            },
        );

        out = replace_all_counted(&out, &rules.env_secret, "ENV_SECRET", &mut counts, |caps| {
            let val = caps.get(3).map_or("", |m| m.as_str());
            if is_placeholder(strip_matching_quotes(val)) {
                return None;
            }
            let sep = caps.get(1).map_or("", |m| m.as_str());
            let p = caps.get(2).map_or("", |m| m.as_str());
            Some(format!("{sep}{p}[REDACTED:ENV_SECRET]"))
        });

        for custom in &self.custom_rules {
            out = replace_all_counted(&out, custom, "CUSTOM_SECRET", &mut counts, |_| {
                Some("[REDACTED:CUSTOM_SECRET]".to_owned())
            });
        }

        out = redact_high_entropy(&out, &rules.high_entropy, &mut counts);

        RedactionOutcome {
            text: out,
            counts,
            escalated_secret,
        }
    }
}
