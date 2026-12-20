use std::sync::OnceLock;

use regex::Regex;
use tv_spec::{Actor, CaseCard, CaseId, CaseMetrics, EventSpan, EventType};

use crate::hash::{parse_iso_epoch_ms, truncate_chars};

struct DistillerPatterns {
    stack_hints: Vec<(&'static str, Regex)>,
    error_tags: Vec<(&'static str, Regex)>,
    verify_cmd: Regex,
}

fn patterns() -> Option<&'static DistillerPatterns> {
    static PATS: OnceLock<Option<DistillerPatterns>> = OnceLock::new();
    PATS.get_or_init(|| {
        let stack_specs = [
            ("python", r"(?i)\b(?:python[23]?|pip[23]?|pytest|uv|ruff|pyproject\.toml|venv|poetry|django|flask|mypy)\b|\.py\b"),
            ("typescript", r"(?i)\b(?:typescript|tsx?|tsc|tsconfig\.json|bun|vitest|package\.json)\b"),
            ("go", r"(?i)\b(?:golang|go\s+(?:build|test|mod|run|get|fmt|vet|generate|install|work)|go\.(?:mod|sum|work))\b|\.go\b"),
            ("mise", r"(?i)\bmise\b"),
            ("rust", r"(?i)\b(?:rust|cargo|rustc|rustup|rustfmt|clippy)\b|\.rs\b"),
            ("shell", r"(?i)\b(?:zsh|bash|shfmt|shellcheck)\b"),
            ("docker", r"(?i)\b(?:docker|dockerfile|dockerd|dockerignore|compose\.ya?ml)\b"),
            ("kubernetes", r"(?i)\b(?:kubernetes|kubectl|k8s|kubelet|kustomize|helm|kubeconfig)\b"),
            ("sql", r"(?i)\b(?:sql|sqlite3?|postgresql|mysql|mariadb|psql|select\s+[^\n;]{1,120}\s+from|insert\s+into|delete\s+from|(?:create|alter|drop)\s+table)\b"),
            ("git", r"(?i)\b(?:git|gitignore|gitattributes|gitmodules)\b"),
        ];
        let error_specs = [
            ("tuf_provenance_error", r"(?i)\b(provenance|sigstore|tuf|root\.json)\b"),
            ("tls_protocol_error", r"(?i)\b(protocol version|tls|ssl|handshake)\b"),
            (
                "auth_or_rate_limit",
                r"(?i)\b(?:http\s+403|http\s+429|error\s+403|error\s+429|rate_limit|unauthorized|access_denied)\b",
            ),
            ("command_failed", r"(?i)\b(exit code:\s*[1-9]|command failed|traceback)\b"),
            ("dependency_install_error", r"(?i)\b(failed to install|npm\s+err|mise\s+error)\b"),
            ("compile_error", r"(?i)\b(?:compil(?:e|er|ation)[ _-](?:failed|error)|failed to compile|could not compile|cannot find symbol|syntaxerror|error\s+ts\d+)\b|\berror\[e\d+\]"),
            ("test_failed", r"(?im)\b(?:tests?[ _-](?:failed|failure)|test result:\s*failed|[1-9]\d* failed|failures:\s*[1-9]\d*)\b|^(?:---\s+)?fail(?:ed)?[ :\t]+.+(?:test|spec)"),
            ("lint_error", r"(?i)\b(?:lint(?:ing)?[ _-](?:failed|error)|(?:eslint|clippy|ruff|golangci-lint|pylint)[:\s]+(?:failed|error)|failed to lint)\b"),
            ("timeout_error", r"(?i)\b(?:time[ _-]?out(?:error)?|timed out|deadline exceeded|etimedout)\b"),
            ("oom_error", r"(?i)\b(?:oom(?:kill(?:ed|er)?)?|out[ -]of[ -]memory|cannot allocate memory|memoryerror)\b"),
            ("permission_denied", r"(?i)\b(?:permission[ _-]denied|operation not permitted|eacces|eperm)\b"),
            ("network_error", r"(?i)\b(?:network (?:error|is unreachable|unreachable)|connection (?:refused|reset|aborted)|could not resolve host|name resolution failed|dns failure|econnrefused|econnreset|enetunreach|enotfound)\b"),
        ];

        let mut stack_hints = Vec::with_capacity(stack_specs.len());
        for (name, pat) in stack_specs {
            stack_hints.push((name, Regex::new(pat).ok()?));
        }
        let mut error_tags = Vec::with_capacity(error_specs.len());
        for (name, pat) in error_specs {
            error_tags.push((name, Regex::new(pat).ok()?));
        }
        Some(DistillerPatterns {
            stack_hints,
            error_tags,
            verify_cmd: Regex::new(r"(?m)^\$\s+(.{3,200})$").ok()?,
        })
    })
    .as_ref()
}

#[derive(Debug, Clone)]
pub struct DistillInput<'a> {
    pub case_id: &'a CaseId,
    pub title: &'a str,
    pub repo_id: Option<&'a str>,
    pub outcome: &'a str,
    pub models: &'a [String],
    pub events: &'a [EventSpan],
}

pub trait CardDistiller: Send + Sync {
    fn distill(&self, input: &DistillInput<'_>) -> CaseCard;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicCardDistiller;

fn calc_duration_sec(events: &[EventSpan]) -> u64 {
    let mut min_ms: Option<i64> = None;
    let mut max_ms: Option<i64> = None;
    let mut count = 0usize;
    for ev in events {
        if let Some(ms) = parse_iso_epoch_ms(&ev.ts) {
            min_ms = Some(min_ms.map_or(ms, |cur| cur.min(ms)));
            max_ms = Some(max_ms.map_or(ms, |cur| cur.max(ms)));
            count += 1;
        }
    }
    if count < 2 {
        return 0;
    }
    match (min_ms, max_ms) {
        (Some(lo), Some(hi)) if hi > lo => u64::try_from((hi - lo) / 1000).unwrap_or(0),
        _ => 0,
    }
}

fn detect_tags(corpus: &str, specs: &[(&'static str, Regex)]) -> Vec<String> {
    specs
        .iter()
        .filter(|(_, re)| re.is_match(corpus))
        .map(|(name, _)| (*name).to_owned())
        .collect()
}

fn extract_verification_commands(events: &[EventSpan], verify_re: &Regex) -> Vec<String> {
    let mut cmds = Vec::new();
    for ev in events {
        if ev.actor != Actor::Tool && ev.event_type != EventType::ToolCall {
            continue;
        }
        for caps in verify_re.captures_iter(&ev.content) {
            let cmd = caps.get(1).map_or("", |m| m.as_str()).trim();
            if !cmd.is_empty() && !cmds.iter().any(|existing| existing == cmd) {
                cmds.push(cmd.to_owned());
                if cmds.len() >= 6 {
                    return cmds;
                }
            }
        }
    }
    cmds
}

fn failed_rust_tool(event: &EventSpan) -> bool {
    if event.event_type != EventType::Error && event.exit_code.is_none_or(|code| code == 0) {
        return false;
    }
    let Some(command) = event.content.strip_prefix("$ ") else {
        return false;
    };
    matches!(
        command.split_whitespace().next(),
        Some("mise" | "ripgrep" | "starship" | "zoxide" | "bat" | "jj")
    )
}

impl CardDistiller for DeterministicCardDistiller {
    fn distill(&self, input: &DistillInput<'_>) -> CaseCard {
        let corpus = input
            .events
            .iter()
            .take(80)
            .map(|e| truncate_chars(&e.content, 600))
            .collect::<Vec<_>>()
            .join("\n");

        let goal = input
            .events
            .iter()
            .find(|e| e.actor == Actor::User && !e.content.trim().is_empty())
            .map_or_else(
                || input.title.to_owned(),
                |e| truncate_chars(&e.content, 320).trim().to_owned(),
            );

        let what_worked = input
            .events
            .iter()
            .rev()
            .find(|e| {
                e.actor == Actor::Assistant
                    && e.event_type == EventType::Message
                    && !e.content.trim().is_empty()
            })
            .map(|e| vec![truncate_chars(e.content.trim(), 360)])
            .unwrap_or_default();

        let dead_ends: Vec<String> = input
            .events
            .iter()
            .filter(|e| {
                e.event_type == EventType::Error || e.exit_code.is_some_and(|code| code != 0)
            })
            .take(4)
            .map(|e| truncate_chars(&e.content, 200).trim().to_owned())
            .collect();

        let (mut stack, mut error_tags, verification_commands) = patterns().map_or_else(
            || (Vec::new(), Vec::new(), Vec::new()),
            |pats| {
                (
                    detect_tags(&corpus, &pats.stack_hints),
                    detect_tags(&corpus, &pats.error_tags),
                    extract_verification_commands(input.events, &pats.verify_cmd),
                )
            },
        );

        if !stack.iter().any(|name| name == "rust")
            && input.events.iter().take(80).any(failed_rust_tool)
        {
            stack.push("rust".to_owned());
        }

        if !dead_ends.is_empty() && error_tags.is_empty() {
            error_tags.push("command_failed".to_owned());
        }

        let tool_calls = input
            .events
            .iter()
            .filter(|e| {
                e.event_type == EventType::ToolCall
                    || e.event_type == EventType::ToolResult
                    || e.tool_name.is_some()
            })
            .count();

        CaseCard {
            case_id: input.case_id.clone(),
            title: truncate_chars(input.title, 180),
            repo_id: input.repo_id.map(str::to_owned),
            stack,
            goal,
            outcome: input.outcome.to_owned(),
            what_worked,
            dead_ends,
            error_tags,
            verification_commands,
            metrics: CaseMetrics {
                event_count: u64::try_from(input.events.len()).unwrap_or(u64::MAX),
                tool_calls: u64::try_from(tool_calls).unwrap_or(u64::MAX),
                duration_sec: calc_duration_sec(input.events),
                models: input.models.to_vec(),
            },
        }
    }
}
