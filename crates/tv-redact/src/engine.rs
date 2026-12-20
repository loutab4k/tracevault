use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

use regex::{Regex, RegexBuilder};

use crate::entropy::{is_placeholder, redact_high_entropy};
use crate::prefilter::{self, Prefilter};
use crate::replacement::{apply, replace_all_counted};
use crate::values::Context;
use crate::{RedactionError, RedactionOutcome, Redactor};

const MAX_PEM_BODY_BYTES: usize = 65_536;
const CUSTOM_REGEX_SIZE_LIMIT: usize = 1 << 20;

type BoundaryPred = fn(u8) -> bool;

struct Provider {
    group: u32,
    pattern: Regex,
    label: &'static str,
    left: BoundaryPred,
    right: BoundaryPred,
}

impl Provider {
    fn new(
        group: u32,
        pattern: &str,
        label: &'static str,
        left: BoundaryPred,
        right: BoundaryPred,
    ) -> Result<Self, RedactionError> {
        Ok(Self {
            group,
            pattern: must_compile(pattern)?,
            label,
            left,
            right,
        })
    }
}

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
    prefilter: Prefilter,
    providers: [Provider; 9],
    begin_pem: Regex,
    end_pem: Regex,
    unclosed_pem: Regex,
    aws_secret: Regex,
    bearer: Regex,
    authorization: Regex,
    secret_header: Regex,
    cli_secret: Regex,
    curl_user: Regex,
    url_cred: Regex,
    url_token: Regex,
    json_secret: Regex,
    env_secret: Regex,
    high_entropy: Regex,
}

fn must_compile(pattern: &str) -> Result<Regex, RedactionError> {
    RegexBuilder::new(pattern)
        .size_limit(CUSTOM_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| RedactionError::InvalidPattern(e.to_string()))
}

fn compile_providers() -> Result<[Provider; 9], RedactionError> {
    Ok([
        Provider::new(
            prefilter::AGE,
            r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{20,}",
            "AGE_SECRET_KEY",
            is_alnum,
            is_alnum,
        )?,
        Provider::new(
            prefilter::JWT,
            r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            "JWT",
            is_url_token_char,
            is_url_token_char,
        )?,
        Provider::new(
            prefilter::ANTHROPIC,
            r"sk-ant-[A-Za-z0-9_-]{16,}",
            "ANTHROPIC_KEY",
            is_url_token_char,
            is_url_token_char,
        )?,
        Provider::new(
            prefilter::OPENAI,
            r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}",
            "OPENAI_KEY",
            is_url_token_char,
            is_url_token_char,
        )?,
        Provider::new(
            prefilter::GITHUB,
            r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
            "GITHUB_TOKEN",
            is_gh_char,
            is_gh_char,
        )?,
        Provider::new(
            prefilter::AWS_KEY,
            r"(?:AKIA|ASIA)[0-9A-Z]{16}",
            "AWS_ACCESS_KEY",
            is_alnum,
            is_alnum,
        )?,
        Provider::new(
            prefilter::GOOGLE_API,
            r"AIza[0-9A-Za-z_-]{35}",
            "GOOGLE_API_KEY",
            is_url_token_char,
            is_url_token_char,
        )?,
        Provider::new(
            prefilter::GOOGLE_OAUTH,
            r"(?:ya29\.[A-Za-z0-9._-]{20,}|1//[A-Za-z0-9_-]{20,})",
            "GOOGLE_OAUTH",
            is_oauth_left,
            is_url_token_char,
        )?,
        Provider::new(
            prefilter::SLACK,
            r"xox[baprs]-[0-9A-Za-z-]{10,}",
            "SLACK_TOKEN",
            is_slack_char,
            is_slack_char,
        )?,
    ])
}

fn build_compiled_rules() -> Result<CompiledRules, RedactionError> {
    let horizontal = r"(?:[ \t]|\\{1,8}t)";
    let whitespace = r"(?:\s|\\{1,8}t)";
    let option_separator = format!("(?:=|{horizontal}+)");
    let quote = r#"(?:\\{0,7}["'])?"#;
    Ok(CompiledRules {
        prefilter: Prefilter::new()?,
        providers: compile_providers()?,
        begin_pem: must_compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")?,
        end_pem: must_compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")?,
        unclosed_pem: must_compile(
            r#"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:[ \t]*[A-Za-z0-9+/=._-]+)?(?:(?:(?:\r?\n|(?:\\r)?\\n)[A-Za-z0-9-]+:[ \t]*[^\r\n\\"]*)*(?:(?:\r?\n|(?:\\r)?\\n)[ \t]*(?:\r?\n|(?:\\r)?\\n)[ \t]*[A-Za-z0-9+/=._-]+[ \t]*)?)?(?:(?:\r?\n|(?:\\r)?\\n)[ \t]*[A-Za-z0-9+/=._-]+[ \t]*)*"#,
        )?,
        aws_secret: must_compile(
            r#"(?i)(["']?\baws_secret_access_key["']?\s*[=:]\s*["']?)([A-Za-z0-9/+=]{32,64})(["']?)"#,
        )?,
        bearer: must_compile(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]{12,})")?,
        authorization: must_compile(&format!(
            r"(?i)(?:\b|\\[nrt])Authorization{quote}{whitespace}*[:=]{whitespace}*{quote}(?:Bearer|Basic|Token|ApiKey){whitespace}+"
        ))?,
        secret_header: must_compile(&format!(
            r#"(?im)(?:^|[\s;|&"'(\[,{{]|\\[nrt])(?:(?:x-)?api-key|(?:x-)?auth-token|client-secret|access-token){quote}{horizontal}*[=:]{horizontal}*"#
        ))?,
        cli_secret: must_compile(&format!(
            r"(?i)--(?:api-key|token|password|passwd|secret|auth-token|access-token|client-secret){option_separator}"
        ))?,
        curl_user: must_compile(&format!(
            r#"(?i)curl\b|(?:-u|--user){option_separator}|[;\r\n|&]|\\[nr]|\\{{0,7}}["']"#
        ))?,
        url_cred: must_compile(
            r#"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@"'><]{0,128}:[^/\s"'<>]{1,256}@(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?"#,
        )?,
        url_token: must_compile(
            r#"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@"'><]{8,256}@(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?"#,
        )?,
        json_secret: must_compile(
            r#"(?i)"[A-Za-z0-9_-]{0,40}(?:secret|token|password|passwd|api_key|apikey|private_key|privatekey|access_key|accesskey|auth_key|authkey|client_secret|clientsecret)[A-Za-z0-9_-]{0,40}\\{0,7}"\s*:\s*"#,
        )?,
        env_secret: must_compile(
            r#"(?im)(?:^|[ \t\r;|&"'(\[]|\\[nrt])[A-Z0-9_]{0,40}(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET)[A-Z0-9_]{0,40}[ \t]*[=:][ \t]*"#,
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

fn redact_closed_pems<'a>(
    text: &'a str,
    rules: &CompiledRules,
    counts: &mut BTreeMap<String, usize>,
) -> Cow<'a, str> {
    let mut ends = rules.end_pem.find_iter(text).peekable();
    let mut cursor = 0;
    let matches = rules.begin_pem.find_iter(text).filter_map(|begin| {
        if begin.start() < cursor {
            return None;
        }
        while ends.peek().is_some_and(|end| end.start() < begin.end()) {
            ends.next();
        }
        let end = ends.peek()?;
        if end.start() - begin.end() > MAX_PEM_BODY_BYTES {
            return None;
        }
        cursor = end.end();
        Some(begin.start()..cursor)
    });
    replace_all_counted(text, matches, "PRIVATE_KEY", counts)
}

fn replace_bounded<'a>(
    text: &'a str,
    pattern: &Regex,
    left_pred: BoundaryPred,
    right_pred: BoundaryPred,
    label: &str,
    counts: &mut BTreeMap<String, usize>,
) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    let matches = pattern.find_iter(text).filter_map(|m| {
        let left_ok = m.start() == 0 || !left_pred(bytes[m.start() - 1]);
        let right_ok = m.end() == bytes.len() || !right_pred(bytes[m.end()]);
        (left_ok && right_ok).then(|| m.range())
    });
    replace_all_counted(text, matches, label, counts)
}

fn replace_captured<'a>(
    text: &'a str,
    pattern: &Regex,
    label: &str,
    counts: &mut BTreeMap<String, usize>,
) -> Cow<'a, str> {
    if !pattern.is_match(text) {
        return Cow::Borrowed(text);
    }
    let matches = pattern.captures_iter(text).filter_map(|caps| {
        let value = caps.get(2)?;
        (!is_placeholder(value.as_str())).then(|| value.range())
    });
    replace_all_counted(text, matches, label, counts)
}

fn redact_url<'a>(
    text: &'a str,
    pattern: &Regex,
    counts: &mut BTreeMap<String, usize>,
) -> Cow<'a, str> {
    let matches = pattern.find_iter(text).filter_map(|m| {
        let (before_host, _) = m.as_str().rsplit_once('@')?;
        let (_, credentials) = before_host.split_once("://")?;
        if is_placeholder(credentials) {
            return None;
        }
        let secret = credentials
            .split_once(':')
            .map_or(credentials, |(_, password)| password);
        let end = m.start() + before_host.len();
        (!is_placeholder(secret)).then_some(end - secret.len()..end)
    });
    replace_all_counted(text, matches, "URL_CRED", counts)
}

#[derive(Clone)]
pub struct RedactionEngine {
    rules: &'static CompiledRules,
    custom_rules: Vec<Regex>,
}

impl fmt::Debug for RedactionEngine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedactionEngine")
            .field("custom_rule_count", &self.custom_rules.len())
            .finish_non_exhaustive()
    }
}

impl RedactionEngine {
    pub fn new(extra_patterns: &[String]) -> Result<Self, RedactionError> {
        let rules = base_rules()?;
        let mut custom_rules = Vec::with_capacity(extra_patterns.len());
        for pat in extra_patterns {
            custom_rules.push(must_compile(pat)?);
        }
        Ok(Self {
            rules,
            custom_rules,
        })
    }

    pub fn default_engine() -> Result<Self, RedactionError> {
        Self::new(&[])
    }
}

fn apply_prefiltered_rules(
    out: &mut Cow<'_, str>,
    rules: &CompiledRules,
    counts: &mut BTreeMap<String, usize>,
    groups: u32,
) -> bool {
    if groups & prefilter::PEM != 0 {
        apply(out, |text| redact_closed_pems(text, rules, counts));
    }
    for rule in &rules.providers {
        if groups & rule.group != 0 {
            apply(out, |text| {
                replace_bounded(
                    text,
                    &rule.pattern,
                    rule.left,
                    rule.right,
                    rule.label,
                    counts,
                )
            });
        }
    }
    let escalated = groups & prefilter::PEM != 0
        && apply(out, |text| {
            let ranges = rules.unclosed_pem.find_iter(text).map(|m| m.range());
            replace_all_counted(text, ranges, "PRIVATE_KEY_UNCLOSED", counts)
        });
    if groups & prefilter::AUTH != 0 {
        apply(out, |text| {
            Context::Header.redact(text, &rules.authorization, counts)
        });
    }
    if groups & prefilter::HEADER != 0 {
        apply(out, |text| {
            Context::Header.redact(text, &rules.secret_header, counts)
        });
    }
    for (group, pattern, label) in [
        (prefilter::AWS_SECRET, &rules.aws_secret, "AWS_SECRET_KEY"),
        (prefilter::AUTH, &rules.bearer, "AUTH_HEADER"),
    ] {
        if groups & group != 0 {
            apply(out, |text| replace_captured(text, pattern, label, counts));
        }
    }
    if groups & prefilter::URL != 0 && out.as_bytes().contains(&b'@') {
        for pattern in [&rules.url_cred, &rules.url_token] {
            apply(out, |text| redact_url(text, pattern, counts));
        }
    }
    if groups & prefilter::ASSIGNMENT != 0 {
        if out.contains('"') {
            apply(out, |text| {
                Context::Json.redact(text, &rules.json_secret, counts)
            });
        }
        if groups & prefilter::OPTION != 0 {
            apply(out, |text| {
                Context::Option.redact(text, &rules.cli_secret, counts)
            });
        }
        if out.as_bytes().contains(&b':') || out.as_bytes().contains(&b'=') {
            apply(out, |text| {
                Context::Environment.redact(text, &rules.env_secret, counts)
            });
        }
    }
    if groups & prefilter::CURL != 0 && groups & prefilter::USER != 0 {
        apply(out, |text| {
            Context::CurlUser.redact(text, &rules.curl_user, counts)
        });
    }
    escalated
}

impl Redactor for RedactionEngine {
    fn redact(&self, input: &str) -> RedactionOutcome {
        let rules = self.rules;
        let mut counts = BTreeMap::new();
        let mut out = Cow::Borrowed(input);
        let groups = rules.prefilter.groups(input);
        let escalated_secret =
            groups != 0 && apply_prefiltered_rules(&mut out, rules, &mut counts, groups);

        for custom in &self.custom_rules {
            apply(&mut out, |text| {
                let matches = custom.find_iter(text).map(|m| m.range());
                replace_all_counted(text, matches, "CUSTOM_SECRET", &mut counts)
            });
        }

        apply(&mut out, |text| {
            redact_high_entropy(text, &rules.high_entropy, &mut counts)
        });

        RedactionOutcome {
            text: out.into_owned(),
            counts,
            escalated_secret,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_replacement_borrows_the_input_even_for_rejected_matches() -> Result<(), RedactionError> {
        let rules = base_rules()?;
        let mut counts = BTreeMap::new();
        let text = "noncandidate --token $VAR https://user:[REDACTED:URL_CRED]@example.com";
        let word = must_compile("candidate")?;
        let bounded = replace_bounded(text, &word, is_alnum, is_alnum, "TEST", &mut counts);
        assert!(matches!(bounded, Cow::Borrowed(_)));
        let mut output = Cow::Borrowed(text);
        assert!(!apply_prefiltered_rules(
            &mut output,
            rules,
            &mut counts,
            rules.prefilter.groups(text),
        ));
        assert!(matches!(output, Cow::Borrowed(_)));
        let digest = "commit a7e7b1c0cec90fee1a0f3af290a6d6ecf8b91863";
        let entropy = redact_high_entropy(digest, &rules.high_entropy, &mut counts);
        assert!(matches!(entropy, Cow::Borrowed(_)));
        assert!(counts.is_empty());
        Ok(())
    }
}
