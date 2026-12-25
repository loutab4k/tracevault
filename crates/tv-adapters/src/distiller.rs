use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;
use tv_spec::{Actor, CaseCard, CaseId, CaseMetrics, EventSpan, EventType};

use crate::hash::{parse_iso_epoch_ms, truncate_chars};

const EVENT_SCAN_CHARS: usize = 4096;
const MAX_JSON_COMMAND_DEPTH: usize = 32;

struct DistillerPatterns {
    stack_hints: Vec<(&'static str, Regex)>,
    error_tags: Vec<(&'static str, Regex)>,
    verify_cmd: Regex,
    verify_tool_cmd: Regex,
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
        let verify_tool_cmd = Regex::new(
            r"(?i)^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:env\s+)?)(?:cargo\s+(?:test|nextest|clippy|check|fmt|deny|build|kani)|(?:python[23]?\s+-m\s+|uv\s+run\s+)?(?:pytest|ruff|mypy|flake8)|(?:npm|pnpm|yarn|bun)\s+(?:test|check|lint|typecheck|build|run\s+(?:test|lint|check|typecheck|build))|(?:npx|bunx)\s+(?:vitest|jest|tsc|eslint|biome)|vitest|jest|tsc|eslint|biome|go\s+(?:test|vet|build)|golangci-lint|shellcheck|shfmt|make\s+(?:test|check|lint)|just\s+(?:test|check|lint)|deno\s+(?:test|check|lint)|swift\s+test|dotnet\s+test|rspec)\b",
        )
        .ok()?;
        Some(DistillerPatterns {
            stack_hints,
            error_tags,
            verify_cmd: Regex::new(r"(?m)^\$\s+(.{3,200})$").ok()?,
            verify_tool_cmd,
        })
    })
    .as_ref()
}

#[derive(Debug, Clone)]
pub struct DistillInput<'a> {
    pub case_id: &'a CaseId,
    pub title: &'a str,
    pub repo_id: Option<&'a str>,
    pub parent_session_id: Option<&'a str>,
    pub outcome: &'a str,
    pub models: &'a [String],
    pub events: &'a [EventSpan],
}

pub trait CardDistiller: Send + Sync {
    fn distill(&self, input: &DistillInput<'_>) -> CaseCard;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicCardDistiller;

enum DurationSpan {
    Empty,
    Single(i64),
    Range { min: i64, max: i64 },
}

fn calc_duration_sec(events: &[EventSpan]) -> u64 {
    let mut span = DurationSpan::Empty;
    for ev in events {
        if let Some(ms) = parse_iso_epoch_ms(&ev.ts) {
            span = match span {
                DurationSpan::Empty => DurationSpan::Single(ms),
                DurationSpan::Single(only) => DurationSpan::Range {
                    min: only.min(ms),
                    max: only.max(ms),
                },
                DurationSpan::Range { min, max } => DurationSpan::Range {
                    min: min.min(ms),
                    max: max.max(ms),
                },
            };
        }
    }
    match span {
        DurationSpan::Range { min, max } if max > min => {
            u64::try_from(max.saturating_sub(min) / 1000).unwrap_or(0)
        }
        DurationSpan::Empty | DurationSpan::Single(_) | DurationSpan::Range { .. } => 0,
    }
}

fn slice_prefix_chars(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &text[..byte_idx],
        None => text,
    }
}

fn is_error_tag_eligible(event: &EventSpan) -> bool {
    event.event_type == EventType::Error || event.exit_code.is_some_and(|code| code != 0)
}

fn scan_tags_streaming(
    events: &[EventSpan],
    pats: &DistillerPatterns,
) -> (Vec<String>, Vec<String>) {
    let mut stack_found = vec![false; pats.stack_hints.len()];
    let mut error_found = vec![false; pats.error_tags.len()];
    let mut stack_remaining = pats.stack_hints.len();
    let mut error_remaining = pats.error_tags.len();

    for ev in events {
        if stack_remaining == 0 && error_remaining == 0 {
            break;
        }
        let sample = slice_prefix_chars(&ev.content, EVENT_SCAN_CHARS);
        if stack_remaining > 0 {
            for (idx, (_, re)) in pats.stack_hints.iter().enumerate() {
                if !stack_found[idx] && re.is_match(sample) {
                    stack_found[idx] = true;
                    stack_remaining -= 1;
                }
            }
        }
        if error_remaining > 0 && is_error_tag_eligible(ev) {
            for (idx, (_, re)) in pats.error_tags.iter().enumerate() {
                if !error_found[idx] && re.is_match(sample) {
                    error_found[idx] = true;
                    error_remaining -= 1;
                }
            }
        }
    }

    let stack = pats
        .stack_hints
        .iter()
        .enumerate()
        .filter(|(idx, _)| stack_found[*idx])
        .map(|(_, (name, _))| (*name).to_owned())
        .collect();
    let error_tags = pats
        .error_tags
        .iter()
        .enumerate()
        .filter(|(idx, _)| error_found[*idx])
        .map(|(_, (name, _))| (*name).to_owned())
        .collect();
    (stack, error_tags)
}

fn push_unique_command(cmds: &mut Vec<String>, raw: &str) -> bool {
    let cmd = truncate_chars(raw.trim(), 200);
    if cmd.len() < 3 || cmds.iter().any(|existing| existing == &cmd) {
        return false;
    }
    cmds.push(cmd);
    cmds.len() >= 6
}

fn extract_json_command_str(value: &Value) -> Option<&str> {
    extract_json_command_str_at(value, 0)
}

fn extract_json_command_str_at(value: &Value, depth: usize) -> Option<&str> {
    if depth > MAX_JSON_COMMAND_DEPTH {
        return None;
    }
    let obj = value.as_object()?;
    for key in ["command", "cmd", "CommandLine", "command_line"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return Some(s);
        }
    }
    for nested_key in ["input", "arguments", "params"] {
        if let Some(nested) = obj.get(nested_key)
            && let Some(found) = extract_json_command_str_at(nested, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

fn extract_verification_commands(events: &[EventSpan], pats: &DistillerPatterns) -> Vec<String> {
    let mut cmds = Vec::new();
    for ev in events {
        if ev.actor != Actor::Tool && ev.event_type != EventType::ToolCall {
            continue;
        }
        for caps in pats.verify_cmd.captures_iter(&ev.content) {
            let cmd = caps.get(1).map_or("", |m| m.as_str());
            if push_unique_command(&mut cmds, cmd) {
                return cmds;
            }
        }
        let trimmed = ev.content.trim_start();
        if ev.event_type == EventType::ToolCall
            && trimmed.starts_with('{')
            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
            && let Some(raw_cmd) = extract_json_command_str(&parsed)
        {
            for segment in raw_cmd.split(['\n', ';']).flat_map(|part| part.split("&&")) {
                let candidate = segment.trim();
                if pats.verify_tool_cmd.is_match(candidate)
                    && push_unique_command(&mut cmds, candidate)
                {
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

fn sum_tokens(events: &[EventSpan]) -> Option<u64> {
    let mut total: Option<u64> = None;
    for ev in events {
        if let Some(tokens) = ev.tokens {
            total = Some(total.map_or(tokens, |acc| acc.saturating_add(tokens)));
        }
    }
    total
}

impl CardDistiller for DeterministicCardDistiller {
    fn distill(&self, input: &DistillInput<'_>) -> CaseCard {
        let goal = input
            .events
            .iter()
            .find(|e| e.actor == Actor::User && !e.content.trim().is_empty())
            .map_or_else(
                || input.title.to_owned(),
                |e| truncate_chars(&e.content, 320).trim().to_owned(),
            );

        let what_worked = if input.outcome == "success" {
            input
                .events
                .iter()
                .rev()
                .find(|e| {
                    e.actor == Actor::Assistant
                        && e.event_type == EventType::Message
                        && !e.content.trim().is_empty()
                })
                .map(|e| vec![truncate_chars(e.content.trim(), 360)])
                .unwrap_or_default()
        } else {
            Vec::new()
        };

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
                let (s, e) = scan_tags_streaming(input.events, pats);
                let v = extract_verification_commands(input.events, pats);
                (s, e, v)
            },
        );

        if !stack.iter().any(|name| name == "rust") && input.events.iter().any(failed_rust_tool) {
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
            parent_session_id: input.parent_session_id.map(str::to_owned),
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
                total_tokens: sum_tokens(input.events),
                canonical_models: Vec::new(),
                estimated_cost_micros: None,
            },
        }
    }
}
