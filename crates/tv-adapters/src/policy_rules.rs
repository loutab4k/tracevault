use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobMatcher};
use tv_spec::{ArchivePolicy, DataRights, PolicyRule, Sensitivity};

use crate::git_origin::{canonicalize_deepest_ancestor, inspect_cwd_origins};
use crate::packager::validate_exclude_patterns;
use crate::{AdapterError, has_unsafe_repo_path};

/// Policy matching target for a single session inside a case.
#[derive(Debug, Clone, Copy, Default)]
pub struct PolicySessionTarget<'a> {
    pub native_repo_id: Option<&'a str>,
    pub cwd: Option<&'a Path>,
}

impl<'a> PolicySessionTarget<'a> {
    #[must_use]
    pub const fn new(native_repo_id: Option<&'a str>, cwd: Option<&'a Path>) -> Self {
        Self {
            native_repo_id,
            cwd,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledPolicyRules {
    repo_rules: Vec<(usize, GlobMatcher)>,
    path_rules: Vec<(usize, Vec<GlobMatcher>)>,
    allow_repos: Vec<GlobMatcher>,
    allow_paths: Vec<GlobMatcher>,
}

fn absolute_home_dir(label: &str) -> Result<PathBuf, AdapterError> {
    let Some(raw) = env::var_os("HOME").filter(|v| !v.is_empty()) else {
        return Err(AdapterError::InvalidPolicy(format!(
            "{label} uses '~/' but HOME is not set"
        )));
    };
    let home = PathBuf::from(raw);
    if !home.is_absolute() {
        return Err(AdapterError::InvalidPolicy(format!(
            "{label} uses '~/' but HOME is not an absolute path"
        )));
    }
    Ok(home)
}

fn expand_path_pattern(
    pattern: &str,
    label: &str,
) -> Result<(String, Option<String>), AdapterError> {
    if let Some(rest) = pattern.strip_prefix("~/") {
        let home = absolute_home_dir(label)?;
        let base = home.to_string_lossy();
        let base = base.trim_end_matches('/').to_owned();
        return Ok((format!("{base}/{rest}"), Some(base)));
    }
    if pattern.starts_with('/') {
        return Ok((pattern.to_owned(), None));
    }
    Err(AdapterError::InvalidPolicy(format!(
        "{label} pattern must start with '/' or '~/'"
    )))
}

fn has_glob_meta(segment: &str) -> bool {
    segment.contains(['*', '?', '[', ']', '{', '}'])
}

fn escape_glob_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '{' | '}') {
            out.push('[');
            out.push(ch);
            out.push(']');
        } else {
            out.push(ch);
        }
    }
    out
}

fn canonicalize_static_prefix(expanded: &str) -> Option<String> {
    let mut static_prefix = PathBuf::from("/");
    let mut dynamic_tail = Vec::new();
    let mut seen_glob = false;
    for part in expanded.split('/').filter(|s| !s.is_empty()) {
        if !seen_glob && !has_glob_meta(part) {
            static_prefix.push(part);
        } else {
            seen_glob = true;
            dynamic_tail.push(part);
        }
    }
    let resolved = canonicalize_deepest_ancestor(&static_prefix)?;
    let mut out = escape_glob_literal(&resolved.to_string_lossy());
    for part in dynamic_tail {
        if !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(part);
    }
    (out != expanded).then_some(out)
}

fn compile_repo_glob(
    pattern: &str,
    label: &str,
    entry_index: usize,
    literal_separator: bool,
) -> Result<GlobMatcher, AdapterError> {
    GlobBuilder::new(pattern)
        .case_insensitive(true)
        .literal_separator(literal_separator)
        .backslash_escape(false)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|_| {
            AdapterError::InvalidPolicy(format!(
                "invalid glob in user {label} at entry {}",
                entry_index + 1
            ))
        })
}

fn compile_path_glob(
    pattern: &str,
    label: &str,
    entry_index: usize,
    literal_separator: bool,
) -> Result<GlobMatcher, AdapterError> {
    GlobBuilder::new(pattern)
        .case_insensitive(cfg!(any(target_os = "macos", target_os = "windows")))
        .literal_separator(literal_separator)
        .backslash_escape(false)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|_| {
            AdapterError::InvalidPolicy(format!(
                "invalid glob in user {label} at entry {}",
                entry_index + 1
            ))
        })
}

fn excluded_home_roots(home_base: Option<&str>) -> Vec<String> {
    let mut excluded_roots = Vec::new();
    if let Some(home) = home_base {
        excluded_roots.push(home.to_owned());
        excluded_roots.push(escape_glob_literal(home));
        if let Some(canonical_home) = canonicalize_deepest_ancestor(Path::new(home)) {
            let trimmed = canonical_home
                .to_string_lossy()
                .trim_end_matches('/')
                .to_owned();
            excluded_roots.push(escape_glob_literal(&trimmed));
            excluded_roots.push(trimmed);
        }
    }
    excluded_roots
}

fn push_root_variant(
    variants: &mut Vec<GlobMatcher>,
    root: &str,
    excluded_roots: &[String],
    label: &str,
    entry_index: usize,
    literal_separator: bool,
) -> Result<(), AdapterError> {
    if !root.is_empty() && root != "/" && !excluded_roots.iter().any(|h| h == root) {
        variants.push(compile_path_glob(
            root,
            label,
            entry_index,
            literal_separator,
        )?);
    }
    Ok(())
}

fn compile_path_variants(
    expanded: &str,
    home_base: Option<&str>,
    entry_index: usize,
) -> Result<Vec<GlobMatcher>, AdapterError> {
    let mut variants = Vec::new();
    let mut raw_patterns = vec![expanded.to_owned()];
    if let Some(canonical) = canonicalize_static_prefix(expanded) {
        raw_patterns.push(canonical);
    }
    let excluded_roots = excluded_home_roots(home_base);
    for base in raw_patterns {
        let trimmed = base.trim_end_matches('/');
        if trimmed.is_empty() {
            variants.push(compile_path_glob("/", "path_rules", entry_index, false)?);
            variants.push(compile_path_glob("/**", "path_rules", entry_index, false)?);
            continue;
        }
        variants.push(compile_path_glob(
            trimmed,
            "path_rules",
            entry_index,
            false,
        )?);
        if let Some(root) = trimmed.strip_suffix("/**") {
            push_root_variant(
                &mut variants,
                root,
                &excluded_roots,
                "path_rules",
                entry_index,
                false,
            )?;
        } else if let Some(root) = trimmed.strip_suffix("/*") {
            variants.push(compile_path_glob(
                &format!("{trimmed}/**"),
                "path_rules",
                entry_index,
                false,
            )?);
            push_root_variant(
                &mut variants,
                root,
                &excluded_roots,
                "path_rules",
                entry_index,
                false,
            )?;
        } else {
            variants.push(compile_path_glob(
                &format!("{trimmed}/**"),
                "path_rules",
                entry_index,
                false,
            )?);
        }
    }
    Ok(variants)
}

fn env_home_base() -> Option<String> {
    let raw = env::var_os("HOME").filter(|v| !v.is_empty())?;
    let home = PathBuf::from(raw);
    home.is_absolute()
        .then(|| home.to_string_lossy().trim_end_matches('/').to_owned())
}

fn is_overbroad_allow_path(trimmed: &str, excluded_roots: &[String]) -> bool {
    if trimmed.is_empty() || trimmed == "/" {
        return true;
    }
    if excluded_roots.iter().any(|h| {
        h == trimmed
            || trimmed
                .strip_prefix(h.as_str())
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|tail| {
                    tail.split('/')
                        .filter(|s| !s.is_empty())
                        .all(|s| s == "*" || s == "**")
                })
    }) {
        return true;
    }
    trimmed
        .split('/')
        .filter(|s| !s.is_empty())
        .all(|s| s == "*" || s == "**")
}

fn compile_allow_path_variants(
    expanded: &str,
    home_base: Option<&str>,
    entry_index: usize,
) -> Result<Vec<GlobMatcher>, AdapterError> {
    let env_home = env_home_base();
    let effective_home = home_base.or(env_home.as_deref());
    let excluded_roots = excluded_home_roots(effective_home);
    let is_literal_dir = !expanded.split('/').any(has_glob_meta);
    let mut variants = Vec::new();
    let mut raw_patterns = vec![expanded.to_owned()];
    if let Some(canonical) = canonicalize_static_prefix(expanded) {
        raw_patterns.push(canonical);
    }
    for base in raw_patterns {
        let trimmed = base.trim_end_matches('/');
        if is_overbroad_allow_path(trimmed, &excluded_roots) {
            return Err(AdapterError::InvalidPolicy(format!(
                "allow_paths entry {} must be narrower than root or home directory",
                entry_index + 1
            )));
        }
        variants.push(compile_path_glob(
            trimmed,
            "allow_paths",
            entry_index,
            true,
        )?);
        if let Some(root) = trimmed.strip_suffix("/**") {
            push_root_variant(
                &mut variants,
                root,
                &excluded_roots,
                "allow_paths",
                entry_index,
                true,
            )?;
        } else if is_literal_dir {
            variants.push(compile_path_glob(
                &format!("{trimmed}/**"),
                "allow_paths",
                entry_index,
                true,
            )?);
        }
    }
    Ok(variants)
}

fn validate_rule_lists(
    rule: &PolicyRule,
    kind: &str,
    entry_index: usize,
) -> Result<(), AdapterError> {
    if !rule.redact_extra_patterns().is_empty() {
        tv_redact::RedactionEngine::new(rule.redact_extra_patterns()).map_err(|_| {
            AdapterError::InvalidPolicy(format!(
                "invalid redaction pattern in user {kind} at entry {}",
                entry_index + 1
            ))
        })?;
    }
    if !rule.exclude_paths().is_empty() {
        validate_exclude_patterns(rule.exclude_paths()).map_err(|_| {
            AdapterError::InvalidPolicy(format!(
                "invalid exclude_paths glob in user {kind} at entry {}",
                entry_index + 1
            ))
        })?;
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir if out.file_name().is_some() => {
                out.pop();
            }
            Component::ParentDir if out.has_root() => {}
            other => out.push(other),
        }
    }
    out
}

fn deny_cwd_candidates(cwd: &Path) -> Vec<PathBuf> {
    if !cwd.is_absolute() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2);
    let lexical = normalize_lexical(cwd);
    if let Some(canonical) = canonicalize_deepest_ancestor(cwd)
        && canonical != lexical
    {
        out.push(canonical);
    }
    out.push(lexical);
    out
}

fn allow_cwd_canonical(cwd: &Path) -> Option<PathBuf> {
    if !cwd.is_absolute() || cwd.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let canonical = fs::canonicalize(cwd).ok()?;
    let meta = fs::metadata(&canonical).ok()?;
    meta.is_dir().then_some(canonical)
}

fn is_safe_repo_id(repo_id: &str) -> bool {
    !repo_id.trim().is_empty()
        && !repo_id.chars().any(|c| c.is_control() || c.is_whitespace())
        && !has_unsafe_repo_path(repo_id)
}

impl CompiledPolicyRules {
    /// Validate and compile all `repo_rules`, `path_rules`, `allow_repos`, `allow_paths`,
    /// and their nested patterns. Error messages never echo raw rule patterns.
    pub fn compile(policy: &ArchivePolicy) -> Result<Self, AdapterError> {
        if !policy.redact_extra_patterns().is_empty() {
            tv_redact::RedactionEngine::new(policy.redact_extra_patterns()).map_err(|_| {
                AdapterError::InvalidPolicy("invalid custom policy redaction pattern".to_owned())
            })?;
        }
        if !policy.exclude_paths().is_empty() {
            validate_exclude_patterns(policy.exclude_paths())?;
        }

        let mut repo_rules = Vec::with_capacity(policy.repo_rules().len());
        for (idx, rule) in policy.repo_rules().iter().enumerate() {
            validate_rule_lists(rule, "repo_rules", idx)?;
            repo_rules.push((
                idx,
                compile_repo_glob(rule.pattern(), "repo_rules", idx, false)?,
            ));
        }

        let mut path_rules = Vec::with_capacity(policy.path_rules().len());
        for (idx, rule) in policy.path_rules().iter().enumerate() {
            validate_rule_lists(rule, "path_rules", idx)?;
            let (expanded, home_base) = expand_path_pattern(rule.pattern(), "path_rules")?;
            path_rules.push((
                idx,
                compile_path_variants(&expanded, home_base.as_deref(), idx)?,
            ));
        }

        let mut allow_repos = Vec::with_capacity(policy.allow_repos().len());
        for (idx, pattern) in policy.allow_repos().iter().enumerate() {
            allow_repos.push(compile_repo_glob(pattern, "allow_repos", idx, true)?);
        }

        let mut allow_paths = Vec::with_capacity(policy.allow_paths().len());
        for (idx, pattern) in policy.allow_paths().iter().enumerate() {
            let (expanded, home_base) = expand_path_pattern(pattern, "allow_paths")?;
            allow_paths.extend(compile_allow_path_variants(
                &expanded,
                home_base.as_deref(),
                idx,
            )?);
        }

        Ok(Self {
            repo_rules,
            path_rules,
            allow_repos,
            allow_paths,
        })
    }

    fn repo_id_allowed(&self, repo_id: &str) -> bool {
        is_safe_repo_id(repo_id) && self.allow_repos.iter().any(|m| m.is_match(repo_id))
    }

    fn session_passes_allowlist(&self, session: &PolicySessionTarget<'_>) -> bool {
        let Some(cwd) = session.cwd.filter(|p| !p.as_os_str().is_empty()) else {
            return false;
        };
        let Some(canonical) = allow_cwd_canonical(cwd) else {
            return false;
        };
        if let Some(native) = session.native_repo_id.filter(|s| !s.is_empty())
            && !self.repo_id_allowed(native)
        {
            return false;
        }
        let lexical_scan = inspect_cwd_origins(cwd);
        let canonical_scan = inspect_cwd_origins(&canonical);
        if lexical_scan.rejected || canonical_scan.rejected {
            return false;
        }
        if !lexical_scan
            .repo_ids
            .iter()
            .all(|id| self.repo_id_allowed(id))
        {
            return false;
        }
        if !canonical_scan.repo_ids.is_empty() {
            return canonical_scan
                .repo_ids
                .iter()
                .all(|id| self.repo_id_allowed(id));
        }
        // Without canonical on-disk git remotes, require allow_paths (never inherit lexical repo).
        if self.allow_paths.is_empty() {
            return false;
        }
        self.allow_paths.iter().any(|m| m.is_match(&canonical))
    }

    /// Materialize all matching `repo_rules`, `path_rules`, and optional default-deny allowlist
    /// onto `policy`. Evaluates every session independently so a linked session cannot smuggle
    /// an unlisted repository or path past `unmatched_data_rights`.
    pub fn resolve_for_sessions(
        &self,
        policy: &ArchivePolicy,
        sessions: &[PolicySessionTarget<'_>],
    ) -> Result<ArchivePolicy, AdapterError> {
        let mut matched: Vec<&PolicyRule> = Vec::new();
        let mut all_repos: Vec<String> = Vec::new();
        let mut all_candidates: Vec<PathBuf> = Vec::new();
        for sess in sessions {
            if let Some(repo) = sess.native_repo_id.filter(|s| !s.is_empty()) {
                all_repos.push(repo.to_owned());
            }
            if let Some(cwd) = sess.cwd.filter(|p| !p.as_os_str().is_empty()) {
                all_repos.extend(inspect_cwd_origins(cwd).repo_ids);
                all_candidates.extend(deny_cwd_candidates(cwd));
            }
        }
        for (idx, matcher) in &self.repo_rules {
            if all_repos.iter().any(|repo| matcher.is_match(repo))
                && let Some(rule) = policy.repo_rules().get(*idx)
            {
                matched.push(rule);
            }
        }
        for (idx, variants) in &self.path_rules {
            if all_candidates
                .iter()
                .any(|cand| variants.iter().any(|m| m.is_match(cand)))
                && let Some(rule) = policy.path_rules().get(*idx)
            {
                matched.push(rule);
            }
        }
        let allowlist_passed = policy.explicit_unmatched_data_rights().is_none()
            || (!sessions.is_empty()
                && sessions
                    .iter()
                    .all(|sess| self.session_passes_allowlist(sess)));
        policy
            .materialize_resolution(&matched, allowlist_passed)
            .map_err(Into::into)
    }

    fn unmatched_vetoes_rights(
        &self,
        policy: &ArchivePolicy,
        repo_id: Option<&str>,
        allowed_rights: &[DataRights],
    ) -> bool {
        let Some(fallback) = policy.explicit_unmatched_data_rights() else {
            return false;
        };
        if allowed_rights.contains(&fallback) {
            return false;
        }
        match repo_id.filter(|s| !s.is_empty()) {
            Some(repo) => !self.repo_id_allowed(repo),
            None => true,
        }
    }

    /// Returns true if any matching `repo_rules` entry or `unmatched_data_rights` vetoes export
    /// or escalates rights above `allowed_rights` for `repo_id`.
    #[must_use]
    pub fn vetoes_repo_export_for_rights(
        &self,
        policy: &ArchivePolicy,
        repo_id: Option<&str>,
        allowed_rights: &[DataRights],
    ) -> bool {
        if self.unmatched_vetoes_rights(policy, repo_id, allowed_rights) {
            return true;
        }
        let Some(repo) = repo_id.filter(|s| !s.is_empty()) else {
            return false;
        };
        self.repo_rules.iter().any(|(idx, matcher)| {
            matcher.is_match(repo)
                && policy.repo_rules().get(*idx).is_some_and(|rule| {
                    rule.vetoes_export()
                        || rule
                            .explicit_data_rights()
                            .is_some_and(|required| !allowed_rights.contains(&required))
                })
        })
    }

    /// Returns true if any matching `repo_rules` entry or `unmatched_data_rights` makes `repo_id`
    /// ineligible for read/improvement analytics under `allowed_rights` (ignoring `allow_export = false`).
    #[must_use]
    pub fn vetoes_repo_read_for_rights(
        &self,
        policy: &ArchivePolicy,
        repo_id: Option<&str>,
        allowed_rights: &[DataRights],
    ) -> bool {
        if self.unmatched_vetoes_rights(policy, repo_id, allowed_rights) {
            return true;
        }
        let Some(repo) = repo_id.filter(|s| !s.is_empty()) else {
            return false;
        };
        self.repo_rules.iter().any(|(idx, matcher)| {
            matcher.is_match(repo)
                && policy.repo_rules().get(*idx).is_some_and(|rule| {
                    rule.explicit_data_rights() == Some(DataRights::ClientNda)
                        || rule.explicit_sensitivity() == Some(Sensitivity::Secret)
                        || rule
                            .explicit_data_rights()
                            .is_some_and(|required| !allowed_rights.contains(&required))
                })
        })
    }
}
