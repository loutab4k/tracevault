use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};
use tv_spec::EventType;
use url::Url;

mod json;

use super::StageOptions;
use crate::{AdapterError, RawAdapterEvent, SourceSession};

const MAX_PATH_DEPTH: u8 = 64;

pub(super) struct ExcludedPaths(GlobSet);

fn add_patterns(
    builder: &mut GlobSetBuilder,
    layer: &str,
    patterns: &[String],
) -> Result<(), AdapterError> {
    for (index, pattern) in patterns.iter().enumerate() {
        let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
        let pattern = if Path::new(pattern).is_absolute() || pattern.starts_with("**/") {
            pattern.to_owned()
        } else {
            format!("**/{pattern}")
        };
        builder.add(Glob::new(&pattern).map_err(|_| {
            AdapterError::InvalidPolicy(format!(
                "invalid glob in {layer} exclude_paths at entry {}",
                index + 1
            ))
        })?);
    }
    Ok(())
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
        if self.0.is_match(path) {
            return true;
        }
        let joined = cwd
            .filter(|_| path.is_relative())
            .map(|base| base.join(path));
        let path = joined.as_deref().unwrap_or(path);
        let mut normalized = PathBuf::new();
        for component in path.components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir if normalized.file_name().is_some() => {
                    normalized.pop();
                }
                Component::ParentDir if normalized.has_root() => {}
                other => normalized.push(other),
            }
        }
        self.0.is_match(&normalized) || (directory && self.0.is_match(normalized.join("")))
    }

    fn path_matches(&self, value: &str, cwd: Option<&Path>) -> bool {
        if value.starts_with("file:")
            && let Ok(url) = Url::parse(value)
            && let Ok(path) = url.to_file_path()
            && self.matches(&path, cwd, false)
        {
            return true;
        }
        self.matches(Path::new(value), cwd, false)
            || (value.contains('\\')
                && self.matches(Path::new(&value.replace('\\', "/")), cwd, false))
    }

    fn command_matches(&self, command: &str, cwd: Option<&Path>) -> bool {
        command.split(['\'', '"']).enumerate().any(|(i, part)| {
            if i % 2 == 1 && self.path_matches(part, cwd) {
                return true;
            }
            part.split(|ch: char| ch.is_whitespace() || "|;><&()".contains(ch))
                .filter(|token| !token.is_empty())
                .any(|token| {
                    let path = token.split_once('=').map_or(token, |(_, value)| value);
                    self.path_matches(path, cwd)
                })
        })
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
