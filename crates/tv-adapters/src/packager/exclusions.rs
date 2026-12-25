use std::collections::BTreeSet;
use std::path::Path;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use tv_spec::{EventType, is_windows_drive_abs, strip_win32_trailing_dots_spaces};
use url::Url;

mod json;

use super::StageOptions;
use crate::{AdapterError, RawAdapterEvent, SourceSession};

const MAX_PATH_DEPTH: u8 = 64;

pub(super) struct ExcludedPaths(GlobSet);

fn normalize_pattern_str(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.strip_prefix("./").unwrap_or(&normalized);
    if trimmed.starts_with('/') || is_windows_drive_abs(trimmed) || trimmed.starts_with("**/") {
        trimmed.to_owned()
    } else {
        format!("**/{trimmed}")
    }
}

fn add_patterns(
    builder: &mut GlobSetBuilder,
    layer: &str,
    patterns: &[String],
) -> Result<(), AdapterError> {
    for (index, pattern) in patterns.iter().enumerate() {
        let pattern = normalize_pattern_str(pattern);
        let glob = GlobBuilder::new(&pattern)
            .case_insensitive(cfg!(any(target_os = "macos", target_os = "windows")))
            .backslash_escape(false)
            .build()
            .map_err(|_| {
                AdapterError::InvalidPolicy(format!(
                    "invalid glob in {layer} exclude_paths at entry {}",
                    index + 1
                ))
            })?;
        builder.add(glob);
    }
    Ok(())
}

fn normalize_candidate_str(raw: &str) -> String {
    let without_verbatim = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(raw);
    let forward = without_verbatim.replace('\\', "/");
    let (prefix, rest) = if is_windows_drive_abs(&forward) {
        (
            format!("{}:/", forward.as_bytes()[0].to_ascii_uppercase() as char),
            &forward[3..],
        )
    } else if let Some(r) = forward.strip_prefix('/') {
        ("/".to_owned(), r)
    } else {
        (String::new(), forward.as_str())
    };
    let strip_ads_colon = cfg!(windows) || !prefix.is_empty() && prefix.len() == 3;
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if !parts.is_empty() {
                parts.pop();
            } else if prefix.is_empty() {
                parts.push("..");
            }
            continue;
        }
        let no_ads = if let Some((head, _)) = seg.split_once("::$") {
            head
        } else if strip_ads_colon {
            seg.split(':').next().unwrap_or(seg)
        } else {
            seg
        };
        let clean = if cfg!(windows) || strip_ads_colon {
            strip_win32_trailing_dots_spaces(no_ads)
        } else {
            no_ads
        };
        if !clean.is_empty() {
            parts.push(clean);
        }
    }
    let mut out = prefix;
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(part);
    }
    out
}

pub(crate) fn validate_exclude_patterns(patterns: &[String]) -> Result<(), AdapterError> {
    let mut builder = GlobSetBuilder::new();
    add_patterns(&mut builder, "user", patterns)?;
    builder
        .build()
        .map(|_| ())
        .map_err(|_| AdapterError::InvalidPolicy("cannot compile exclude_paths globs".to_owned()))
}

impl ExcludedPaths {
    pub(super) fn compile(opts: &StageOptions<'_>) -> Result<Self, AdapterError> {
        let mut builder = GlobSetBuilder::new();
        for (layer, policy) in [("repo", opts.repo_policy), ("user", opts.user_policy)] {
            let Some(policy) = policy else {
                continue;
            };
            add_patterns(&mut builder, layer, policy.exclude_paths())?;
        }
        builder.build().map(Self).map_err(|_| {
            AdapterError::InvalidPolicy("cannot compile exclude_paths globs".to_owned())
        })
    }

    pub(super) fn check_cwds(&self, sessions: &[SourceSession]) -> Result<(), AdapterError> {
        if self.0.is_empty() {
            return Ok(());
        }
        for (index, session) in sessions.iter().enumerate() {
            if let Some(cwd) = &session.cwd
                && self.matches(cwd, None, true)
            {
                return Err(AdapterError::ExcludedPath(format!(
                    "working directory (cwd) of linked session {} matches policy",
                    index + 1
                )));
            }
        }
        Ok(())
    }

    pub(super) fn event_ids<'a>(&self, session: &'a SourceSession) -> BTreeSet<&'a str> {
        if self.0.is_empty() {
            return BTreeSet::new();
        }
        let cwd = session.cwd.as_deref();
        session
            .events
            .iter()
            .filter(|event| {
                is_tool_event(event)
                    && (self.content_matches(&event.raw_content, cwd, 0)
                        || event
                            .reasoning
                            .as_deref()
                            .is_some_and(|s| self.content_matches(s, cwd, 0)))
            })
            .map(|event| event.span_id.as_str())
            .collect()
    }

    fn matches(&self, path: &Path, cwd: Option<&Path>, directory: bool) -> bool {
        let raw_norm = normalize_candidate_str(&path.to_string_lossy());
        if !raw_norm.is_empty() && self.0.is_match(&raw_norm) {
            return true;
        }
        let is_abs_str = raw_norm.starts_with('/') || is_windows_drive_abs(&raw_norm);
        let combined = if let Some(base) = cwd
            && !is_abs_str
        {
            let base_norm = normalize_candidate_str(&base.to_string_lossy());
            let joined = if base_norm.ends_with('/') {
                format!("{base_norm}{raw_norm}")
            } else {
                format!("{base_norm}/{raw_norm}")
            };
            normalize_candidate_str(&joined)
        } else {
            raw_norm
        };
        if combined.is_empty() {
            return false;
        }
        self.0.is_match(&combined) || (directory && self.0.is_match(format!("{combined}/")))
    }

    fn path_matches(&self, value: &str, cwd: Option<&Path>) -> bool {
        if value.starts_with("file:")
            && let Ok(url) = Url::parse(value)
        {
            if let Ok(path) = url.to_file_path()
                && self.matches(&path, cwd, false)
            {
                return true;
            }
            if self.matches(Path::new(url.path()), cwd, false) {
                return true;
            }
        }
        self.matches(Path::new(value), cwd, false)
    }

    fn command_token_matches(&self, token: &str, cwd: Option<&Path>) -> bool {
        if token.is_empty() {
            return false;
        }
        if self.path_matches(token, cwd) {
            return true;
        }
        if let Some((_, value)) = token.split_once('=')
            && self.path_matches(value.trim_matches(['\'', '"']), cwd)
        {
            return true;
        }
        token
            .split(|ch: char| ch.is_whitespace() || "|;><&()".contains(ch))
            .filter(|part| !part.is_empty())
            .any(|part| {
                let path = part.split_once('=').map_or(part, |(_, value)| value);
                self.path_matches(path.trim_matches(['\'', '"']), cwd)
            })
    }

    fn command_matches(&self, command: &str, cwd: Option<&Path>) -> bool {
        self.command_matches_posix(command, cwd) || self.command_matches_literal(command, cwd)
    }

    fn command_matches_posix(&self, command: &str, cwd: Option<&Path>) -> bool {
        enum PosixState {
            Unquoted { escaped: bool },
            Single,
            Double { escaped: bool },
        }

        let mut state = PosixState::Unquoted { escaped: false };
        let mut token = String::new();
        let mut quoted = String::new();
        for ch in command.chars() {
            match state {
                PosixState::Unquoted { escaped: true } => {
                    if ch != '\n' {
                        token.push(ch);
                    }
                    state = PosixState::Unquoted { escaped: false };
                }
                PosixState::Unquoted { escaped: false } => match ch {
                    '\\' => state = PosixState::Unquoted { escaped: true },
                    '\'' => {
                        quoted.clear();
                        state = PosixState::Single;
                    }
                    '"' => {
                        quoted.clear();
                        state = PosixState::Double { escaped: false };
                    }
                    c if c.is_whitespace() || "|;><&()".contains(c) => {
                        if self.command_token_matches(&token, cwd) {
                            return true;
                        }
                        token.clear();
                    }
                    c => token.push(c),
                },
                PosixState::Single => {
                    if ch == '\'' {
                        if self.command_token_matches(&quoted, cwd) {
                            return true;
                        }
                        quoted.clear();
                        state = PosixState::Unquoted { escaped: false };
                    } else {
                        quoted.push(ch);
                        token.push(ch);
                    }
                }
                PosixState::Double { escaped: true } => {
                    if ch != '\n' {
                        if !matches!(ch, '"' | '\\' | '$' | '`') {
                            quoted.push('\\');
                            token.push('\\');
                        }
                        quoted.push(ch);
                        token.push(ch);
                    }
                    state = PosixState::Double { escaped: false };
                }
                PosixState::Double { escaped: false } => match ch {
                    '\\' => state = PosixState::Double { escaped: true },
                    '"' => {
                        if self.command_token_matches(&quoted, cwd) {
                            return true;
                        }
                        quoted.clear();
                        state = PosixState::Unquoted { escaped: false };
                    }
                    c => {
                        quoted.push(c);
                        token.push(c);
                    }
                },
            }
        }
        match state {
            PosixState::Unquoted { escaped: true } => token.push('\\'),
            PosixState::Double { escaped: true } => {
                quoted.push('\\');
                token.push('\\');
            }
            _ => {}
        }
        if !matches!(state, PosixState::Unquoted { .. }) && self.command_token_matches(&quoted, cwd)
        {
            return true;
        }
        self.command_token_matches(&token, cwd)
    }

    fn command_matches_literal(&self, command: &str, cwd: Option<&Path>) -> bool {
        enum LiteralState {
            Unquoted,
            Single,
            Double { escaped: bool },
        }

        let mut state = LiteralState::Unquoted;
        let mut token = String::new();
        let mut quoted = String::new();
        for ch in command.chars() {
            match state {
                LiteralState::Unquoted => match ch {
                    '\'' => {
                        quoted.clear();
                        state = LiteralState::Single;
                    }
                    '"' => {
                        quoted.clear();
                        state = LiteralState::Double { escaped: false };
                    }
                    c if c.is_whitespace() || "|;><&()".contains(c) => {
                        if self.command_token_matches(&token, cwd) {
                            return true;
                        }
                        token.clear();
                    }
                    c => token.push(c),
                },
                LiteralState::Single => {
                    if ch == '\'' {
                        if self.command_token_matches(&quoted, cwd) {
                            return true;
                        }
                        quoted.clear();
                        state = LiteralState::Unquoted;
                    } else {
                        quoted.push(ch);
                        token.push(ch);
                    }
                }
                LiteralState::Double { escaped: true } => {
                    if ch != '"' {
                        quoted.push('\\');
                        token.push('\\');
                    }
                    quoted.push(ch);
                    token.push(ch);
                    state = LiteralState::Double { escaped: false };
                }
                LiteralState::Double { escaped: false } => match ch {
                    '\\' => state = LiteralState::Double { escaped: true },
                    '"' => {
                        if self.command_token_matches(&quoted, cwd) {
                            return true;
                        }
                        quoted.clear();
                        state = LiteralState::Unquoted;
                    }
                    c => {
                        quoted.push(c);
                        token.push(c);
                    }
                },
            }
        }
        if matches!(state, LiteralState::Double { escaped: true }) {
            quoted.push('\\');
            token.push('\\');
        }
        if !matches!(state, LiteralState::Unquoted) && self.command_token_matches(&quoted, cwd) {
            return true;
        }
        self.command_token_matches(&token, cwd)
    }

    fn diff_matches(&self, line: &str, cwd: Option<&Path>) -> bool {
        let Some(path) = [
            "+++ ",
            "--- ",
            "*** Update File: ",
            "*** Add File: ",
            "*** Delete File: ",
            "*** Move to: ",
        ]
        .iter()
        .find_map(|prefix| line.trim_start().strip_prefix(prefix)) else {
            return false;
        };
        let path = path.split('\t').next().unwrap_or_default().trim();
        let quoted;
        let path = if path.starts_with('"') {
            let Ok(unescaped) = serde_json::from_str::<String>(path) else {
                return true;
            };
            quoted = unescaped;
            &quoted
        } else {
            path
        };
        let relative = path
            .strip_prefix("a/")
            .or_else(|| path.strip_prefix("b/"))
            .unwrap_or(path);
        self.path_matches(relative, cwd) || (relative != path && self.path_matches(path, cwd))
    }

    fn content_matches(&self, text: &str, cwd: Option<&Path>, depth: u8) -> bool {
        let text = text.trim();
        if depth >= MAX_PATH_DEPTH {
            return true;
        }
        if text.starts_with(['{', '[']) {
            match json::matches(self, text, cwd, depth + 1) {
                Ok(found) => return found,
                Err(_) if text[1..].trim_start().starts_with(['"', '{', '[']) => return true,
                Err(_) => {}
            }
        }
        if depth == 0 && text.contains("\\\n") && self.command_matches(text, cwd) {
            return true;
        }
        text.lines().any(|line| {
            let line = line.trim_start();
            if let Some(command) = line.strip_prefix("$ ") {
                return self.command_matches(command, cwd)
                    || self.content_matches(command, cwd, depth.saturating_add(1));
            }
            self.diff_matches(line, cwd)
                || (depth == 0
                    && line.contains(['/', '\\', '.'])
                    && self.command_matches(line, cwd))
                || (line.len() < text.len()
                    && line.starts_with(['{', '['])
                    && self.content_matches(line, cwd, depth))
        })
    }
}

pub(super) fn is_tool_event(event: &RawAdapterEvent) -> bool {
    matches!(
        event.event_type,
        EventType::ToolCall | EventType::ToolResult | EventType::Error
    )
}
