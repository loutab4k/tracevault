use std::env;
use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobMatcher};
use tv_spec::{ArchivePolicy, DataRights, PolicyRule};

use crate::AdapterError;
use crate::git_origin::canonicalize_deepest_ancestor;
use crate::packager::validate_exclude_patterns;

#[derive(Debug, Clone)]
pub struct CompiledPolicyRules {
    repo_matchers: Vec<(usize, GlobMatcher)>,
    path_matchers: Vec<(usize, Vec<GlobMatcher>)>,
}

fn absolute_home_dir() -> Result<PathBuf, AdapterError> {
    let Some(raw) = env::var_os("HOME").filter(|v| !v.is_empty()) else {
        return Err(AdapterError::InvalidPolicy(
            "path_rules uses '~/' but HOME is not set".to_owned(),
        ));
    };
    let home = PathBuf::from(raw);
    if !home.is_absolute() {
        return Err(AdapterError::InvalidPolicy(
            "path_rules uses '~/' but HOME is not an absolute path".to_owned(),
        ));
    }
    Ok(home)
}

fn expand_path_pattern(pattern: &str) -> Result<(String, Option<String>), AdapterError> {
    if let Some(rest) = pattern.strip_prefix("~/") {
        let home = absolute_home_dir()?;
        let base = home.to_string_lossy();
        let base = base.trim_end_matches('/').to_owned();
        return Ok((format!("{base}/{rest}"), Some(base)));
    }
    if pattern.starts_with('/') {
        return Ok((pattern.to_owned(), None));
    }
    Err(AdapterError::InvalidPolicy(
        "path_rules pattern must start with '/' or '~/'".to_owned(),
    ))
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

fn compile_path_glob(pattern: &str, entry_index: usize) -> Result<GlobMatcher, AdapterError> {
    let mut builder = GlobBuilder::new(pattern);
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    builder.case_insensitive(true);
    builder.build().map(|g| g.compile_matcher()).map_err(|_| {
        AdapterError::InvalidPolicy(format!(
            "invalid glob in user path_rules at entry {}",
            entry_index + 1
        ))
    })
}

fn push_root_variant(
    variants: &mut Vec<GlobMatcher>,
    root: &str,
    excluded_roots: &[String],
    entry_index: usize,
) -> Result<(), AdapterError> {
    if !root.is_empty() && root != "/" && !excluded_roots.iter().any(|h| h == root) {
        variants.push(compile_path_glob(root, entry_index)?);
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

    for base in raw_patterns {
        let trimmed = base.trim_end_matches('/');
        if trimmed.is_empty() {
            variants.push(compile_path_glob("/", entry_index)?);
            variants.push(compile_path_glob("/**", entry_index)?);
            continue;
        }
        variants.push(compile_path_glob(trimmed, entry_index)?);
        if let Some(root) = trimmed.strip_suffix("/**") {
            push_root_variant(&mut variants, root, &excluded_roots, entry_index)?;
        } else if let Some(root) = trimmed.strip_suffix("/*") {
            variants.push(compile_path_glob(&format!("{trimmed}/**"), entry_index)?);
            push_root_variant(&mut variants, root, &excluded_roots, entry_index)?;
        } else {
            variants.push(compile_path_glob(&format!("{trimmed}/**"), entry_index)?);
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

fn cwd_candidates(cwd: &Path) -> Vec<PathBuf> {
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

impl CompiledPolicyRules {
    /// Validate and compile all `repo_rules`, `path_rules`, and their nested patterns.
    /// Error messages never echo raw rule patterns.
    pub fn compile(policy: &ArchivePolicy) -> Result<Self, AdapterError> {
        if !policy.redact_extra_patterns().is_empty() {
            tv_redact::RedactionEngine::new(policy.redact_extra_patterns()).map_err(|_| {
                AdapterError::InvalidPolicy("invalid custom policy redaction pattern".to_owned())
            })?;
        }
        if !policy.exclude_paths().is_empty() {
            validate_exclude_patterns(policy.exclude_paths())?;
        }

        let mut repo_matchers = Vec::with_capacity(policy.repo_rules().len());
        for (idx, rule) in policy.repo_rules().iter().enumerate() {
            validate_rule_lists(rule, "repo_rules", idx)?;
            let matcher = GlobBuilder::new(rule.pattern())
                .case_insensitive(true)
                .build()
                .map(|g| g.compile_matcher())
                .map_err(|_| {
                    AdapterError::InvalidPolicy(format!(
                        "invalid glob in user repo_rules at entry {}",
                        idx + 1
                    ))
                })?;
            repo_matchers.push((idx, matcher));
        }

        let mut path_matchers = Vec::with_capacity(policy.path_rules().len());
        for (idx, rule) in policy.path_rules().iter().enumerate() {
            validate_rule_lists(rule, "path_rules", idx)?;
            let (expanded, home_base) = expand_path_pattern(rule.pattern())?;
            let variants = compile_path_variants(&expanded, home_base.as_deref(), idx)?;
            path_matchers.push((idx, variants));
        }

        Ok(Self {
            repo_matchers,
            path_matchers,
        })
    }

    /// Materialize all matching `repo_rules` and `path_rules` onto `policy`.
    pub fn resolve_policy(
        &self,
        policy: &ArchivePolicy,
        repo_ids: &[&str],
        cwds: &[&Path],
    ) -> Result<ArchivePolicy, AdapterError> {
        let mut matched: Vec<&PolicyRule> = Vec::new();
        for (idx, matcher) in &self.repo_matchers {
            if repo_ids.iter().any(|repo| matcher.is_match(repo))
                && let Some(rule) = policy.repo_rules().get(*idx)
            {
                matched.push(rule);
            }
        }
        let all_candidates: Vec<PathBuf> =
            cwds.iter().flat_map(|cwd| cwd_candidates(cwd)).collect();
        for (idx, variants) in &self.path_matchers {
            if all_candidates
                .iter()
                .any(|cand| variants.iter().any(|m| m.is_match(cand)))
                && let Some(rule) = policy.path_rules().get(*idx)
            {
                matched.push(rule);
            }
        }
        policy.apply_matched_rules(&matched).map_err(Into::into)
    }

    /// Returns true if any matching `repo_rules` entry vetoes export or escalates
    /// rights above `allowed_rights` for `repo_id`.
    #[must_use]
    pub fn vetoes_repo_export_for_rights(
        &self,
        policy: &ArchivePolicy,
        repo_id: Option<&str>,
        allowed_rights: &[DataRights],
    ) -> bool {
        let Some(repo) = repo_id.filter(|s| !s.is_empty()) else {
            return false;
        };
        self.repo_matchers.iter().any(|(idx, matcher)| {
            matcher.is_match(repo)
                && policy.repo_rules().get(*idx).is_some_and(|rule| {
                    rule.vetoes_export()
                        || rule
                            .explicit_data_rights()
                            .is_some_and(|required| !allowed_rights.contains(&required))
                })
        })
    }
}
