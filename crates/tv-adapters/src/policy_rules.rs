use std::env;
use std::fs;
#[cfg(windows)]
use std::path::Prefix;
use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobMatcher};
#[cfg(windows)]
use tv_spec::looks_like_short_8_3_name;
use tv_spec::{
    ArchivePolicy, DataRights, PolicyRule, Sensitivity, has_glob_meta, has_ntfs_ads,
    has_relative_prefix_or_root, is_allowed_local_disk_path, is_windows_drive_abs,
    is_windows_drive_root, strip_verbatim_disk, strip_win32_trailing_dots_spaces,
};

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

fn path_eq_platform(a: &str, b: &str) -> bool {
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn strip_prefix_platform<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        if text.len() >= prefix.len()
            && text.is_char_boundary(prefix.len())
            && text[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            return Some(&text[prefix.len()..]);
        }
        None
    } else {
        text.strip_prefix(prefix)
    }
}

fn trim_root_trailing_slashes(path: &str) -> &str {
    if is_windows_drive_abs(path) {
        let trimmed = path.trim_end_matches('/');
        if trimmed.len() == 2 {
            return &path[..3];
        }
        return trimmed;
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() && path.starts_with('/') {
        "/"
    } else {
        trimmed
    }
}

fn normalize_path_for_glob(path: &Path, strip_win_tails: bool) -> Option<String> {
    if !is_allowed_local_disk_path(path) {
        return None;
    }
    let mut root = String::new();
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => {
                #[cfg(windows)]
                match prefix.kind() {
                    Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                        root = format!("{}:/", (drive as char).to_ascii_uppercase());
                    }
                    _ => return None,
                }
                #[cfg(not(windows))]
                {
                    let _ = prefix;
                    return None;
                }
            }
            Component::RootDir => {
                if root.is_empty() {
                    root.push('/');
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(seg) => {
                let raw = if strip_win_tails {
                    seg.to_string_lossy().into_owned()
                } else {
                    seg.to_str()?.to_owned()
                };
                let cleaned = if strip_win_tails && cfg!(windows) {
                    let without_ads = raw.split(':').next().unwrap_or(&raw);
                    strip_win32_trailing_dots_spaces(without_ads).to_owned()
                } else {
                    raw
                };
                if !cleaned.is_empty() {
                    parts.push(cleaned);
                }
            }
        }
    }
    if root.is_empty() {
        return None;
    }
    if parts.is_empty() {
        return Some(root);
    }
    let mut out = root;
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(part);
    }
    Some(out)
}

fn env_home_candidates() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(raw) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if is_allowed_local_disk_path(&p) {
            dirs.push(p);
        }
    }
    #[cfg(windows)]
    if let Some(raw) = env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if is_allowed_local_disk_path(&p) && !dirs.iter().any(|existing| existing == &p) {
            dirs.push(p);
        }
    }
    dirs
}

fn absolute_home_dir(label: &str) -> Result<PathBuf, AdapterError> {
    if let Some(home) = env_home_candidates().into_iter().next() {
        return Ok(home);
    }
    let has_any = env::var_os("HOME").is_some_and(|v| !v.is_empty())
        || (cfg!(windows) && env::var_os("USERPROFILE").is_some_and(|v| !v.is_empty()));
    if has_any {
        Err(AdapterError::InvalidPolicy(format!(
            "{label} uses '~/' but HOME is not a valid local absolute path"
        )))
    } else {
        Err(AdapterError::InvalidPolicy(format!(
            "{label} uses '~/' but HOME is not set"
        )))
    }
}

fn expand_path_patterns_for_deny(
    pattern: &str,
    label: &str,
) -> Result<Vec<(String, Option<String>)>, AdapterError> {
    if let Some(rest) = pattern.strip_prefix("~/") {
        let homes = env_home_candidates();
        if homes.is_empty() {
            let _ = absolute_home_dir(label)?;
        }
        let mut expanded = Vec::with_capacity(homes.len());
        for home in homes {
            let Some(base_norm) = normalize_path_for_glob(&home, false) else {
                continue;
            };
            let base = base_norm.trim_end_matches('/').to_owned();
            let candidate = format!("{base}/{rest}");
            if !expanded
                .iter()
                .any(|(existing, _): &(String, Option<String>)| {
                    path_eq_platform(existing, &candidate)
                })
            {
                expanded.push((candidate, Some(base)));
            }
        }
        if expanded.is_empty() {
            return Err(AdapterError::InvalidPolicy(format!(
                "{label} uses '~/' but HOME is not a valid local absolute path"
            )));
        }
        return Ok(expanded);
    }
    Ok(vec![expand_path_pattern(pattern, label)?])
}

fn expand_path_pattern(
    pattern: &str,
    label: &str,
) -> Result<(String, Option<String>), AdapterError> {
    if let Some(rest) = pattern.strip_prefix("~/") {
        let home = absolute_home_dir(label)?;
        let Some(base_norm) = normalize_path_for_glob(&home, false) else {
            return Err(AdapterError::InvalidPolicy(format!(
                "{label} uses '~/' but HOME is not a valid local absolute path"
            )));
        };
        let base = base_norm.trim_end_matches('/').to_owned();
        return Ok((format!("{base}/{rest}"), Some(base)));
    }
    if is_windows_drive_abs(pattern) {
        let mut normalized = String::with_capacity(pattern.len());
        normalized.push(pattern.as_bytes()[0].to_ascii_uppercase() as char);
        normalized.push_str(&pattern[1..]);
        return Ok((normalized, None));
    }
    if pattern.starts_with('/') && !pattern.starts_with("//") {
        return Ok((pattern.to_owned(), None));
    }
    Err(AdapterError::InvalidPolicy(format!(
        "{label} pattern must start with '/', '~/', or a Windows drive root like 'C:/'"
    )))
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
    let (mut static_prefix, tail_str) = if is_windows_drive_abs(expanded) {
        let drive = expanded.as_bytes()[0].to_ascii_uppercase() as char;
        let root = if cfg!(windows) {
            PathBuf::from(format!("{drive}:\\"))
        } else {
            PathBuf::from(format!("{drive}:/"))
        };
        (root, &expanded[3..])
    } else {
        let rest = expanded.strip_prefix('/')?;
        (PathBuf::from("/"), rest)
    };
    let mut dynamic_tail = Vec::new();
    let mut seen_glob = false;
    for part in tail_str.split('/').filter(|s| !s.is_empty()) {
        if !seen_glob && !has_glob_meta(part) {
            static_prefix.push(part);
        } else {
            seen_glob = true;
            dynamic_tail.push(part);
        }
    }
    let resolved = canonicalize_deepest_ancestor(&static_prefix)?;
    let resolved_norm = normalize_path_for_glob(&resolved, false)?;
    let mut out = escape_glob_literal(&resolved_norm);
    for part in dynamic_tail {
        if !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(part);
    }
    (!path_eq_platform(&out, expanded)).then_some(out)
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

fn push_excluded_root(excluded_roots: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" || is_windows_drive_root(trimmed) {
        return;
    }
    let escaped = escape_glob_literal(trimmed);
    for candidate in [trimmed.to_owned(), escaped] {
        if !excluded_roots
            .iter()
            .any(|existing| path_eq_platform(existing, &candidate))
        {
            excluded_roots.push(candidate);
        }
    }
}

fn excluded_home_roots(home_base: Option<&str>) -> Vec<String> {
    let mut excluded_roots = Vec::new();
    let mut raw_homes: Vec<PathBuf> = env_home_candidates();
    if let Some(home) = home_base {
        push_excluded_root(&mut excluded_roots, home);
        let p = PathBuf::from(home);
        if is_allowed_local_disk_path(&p) && !raw_homes.iter().any(|h| h == &p) {
            raw_homes.push(p);
        }
    }
    for home in raw_homes {
        if let Some(norm) = normalize_path_for_glob(&home, false) {
            push_excluded_root(&mut excluded_roots, &norm);
        }
        if let Some(canonical_home) = canonicalize_deepest_ancestor(&home)
            && let Some(norm) = normalize_path_for_glob(&canonical_home, false)
        {
            push_excluded_root(&mut excluded_roots, &norm);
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
    if !root.is_empty()
        && root != "/"
        && !is_windows_drive_root(root)
        && !excluded_roots.iter().any(|h| path_eq_platform(h, root))
    {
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
        let trimmed = trim_root_trailing_slashes(&base);
        if trimmed == "/" {
            variants.push(compile_path_glob("/", "path_rules", entry_index, false)?);
            variants.push(compile_path_glob("/**", "path_rules", entry_index, false)?);
            continue;
        }
        if is_windows_drive_root(trimmed) {
            let prefix = trimmed.trim_end_matches('/');
            variants.push(compile_path_glob(
                &format!("{prefix}/"),
                "path_rules",
                entry_index,
                false,
            )?);
            variants.push(compile_path_glob(
                &format!("{prefix}/**"),
                "path_rules",
                entry_index,
                false,
            )?);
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

fn path_body_after_root(trimmed: &str) -> &str {
    if is_windows_drive_abs(trimmed) {
        &trimmed[3..]
    } else if let Some(rest) = trimmed.strip_prefix('/') {
        rest
    } else {
        trimmed
    }
}

fn is_overbroad_allow_path(trimmed: &str, excluded_roots: &[String]) -> bool {
    if trimmed.is_empty() || trimmed == "/" || is_windows_drive_root(trimmed) {
        return true;
    }
    let body = path_body_after_root(trimmed);
    let segments: Vec<&str> = body.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() || !segments.iter().any(|s| !has_glob_meta(s)) {
        return true;
    }
    excluded_roots.iter().any(|h| {
        path_eq_platform(h, trimmed)
            || strip_prefix_platform(trimmed, h)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|tail| {
                    !tail
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .any(|s| !has_glob_meta(s))
                })
    })
}

fn matcher_covers_protected_root(
    matcher: &GlobMatcher,
    trimmed: &str,
    excluded_roots: &[String],
) -> bool {
    if matcher.is_match("/") {
        return true;
    }
    if is_windows_drive_abs(trimmed) {
        let drive_root = format!("{}:/", trimmed.as_bytes()[0].to_ascii_uppercase() as char);
        if matcher.is_match(&drive_root) {
            return true;
        }
    }
    excluded_roots.iter().any(|root| {
        matcher.is_match(root)
            || ["__tracevault_probe__", "a", "0"].iter().any(|child| {
                let probe = format!("{root}/{child}");
                let nested = format!("{probe}/sub");
                matcher.is_match(&probe) || matcher.is_match(&nested)
            })
    })
}

fn compile_allow_path_variants(
    expanded: &str,
    home_base: Option<&str>,
    entry_index: usize,
) -> Result<Vec<GlobMatcher>, AdapterError> {
    let excluded_roots = excluded_home_roots(home_base);
    let is_literal_dir = !path_body_after_root(expanded).split('/').any(has_glob_meta);
    let mut variants = Vec::new();
    let mut raw_patterns = vec![expanded.to_owned()];
    if let Some(canonical) = canonicalize_static_prefix(expanded) {
        raw_patterns.push(canonical);
    }
    for base in raw_patterns {
        let trimmed = trim_root_trailing_slashes(&base);
        if is_overbroad_allow_path(trimmed, &excluded_roots) {
            return Err(AdapterError::InvalidPolicy(format!(
                "allow_paths entry {} must be narrower than root or home directory",
                entry_index + 1
            )));
        }
        let mut base_variants = vec![compile_path_glob(
            trimmed,
            "allow_paths",
            entry_index,
            true,
        )?];
        if let Some(root) = trimmed.strip_suffix("/**") {
            push_root_variant(
                &mut base_variants,
                root,
                &excluded_roots,
                "allow_paths",
                entry_index,
                true,
            )?;
        } else if is_literal_dir {
            base_variants.push(compile_path_glob(
                &format!("{trimmed}/**"),
                "allow_paths",
                entry_index,
                true,
            )?);
        }
        if base_variants
            .iter()
            .any(|m| matcher_covers_protected_root(m, trimmed, &excluded_roots))
        {
            return Err(AdapterError::InvalidPolicy(format!(
                "allow_paths entry {} must not cover root or home directory",
                entry_index + 1
            )));
        }
        variants.extend(base_variants);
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

#[cfg(windows)]
fn has_uncanonicalized_short_8_3(cwd: &Path, allowed_local: bool) -> bool {
    if !allowed_local || fs::canonicalize(cwd).is_ok() {
        return false;
    }
    let comps: Vec<Component<'_>> = cwd.components().collect();
    let mut existing_prefix_len = 0usize;
    for split in (1..=comps.len()).rev() {
        let mut prefix = PathBuf::new();
        for comp in &comps[..split] {
            prefix.push(comp);
        }
        if is_allowed_local_disk_path(&prefix) && fs::canonicalize(&prefix).is_ok() {
            existing_prefix_len = split;
            break;
        }
    }
    comps[existing_prefix_len..].iter().any(|comp| {
        matches!(
            comp,
            Component::Normal(seg) if seg.to_str().is_none_or(looks_like_short_8_3_name)
        )
    })
}

#[cfg(not(windows))]
const fn has_uncanonicalized_short_8_3(_cwd: &Path, _allowed_local: bool) -> bool {
    false
}

fn is_hostile_cwd_for_denylist(cwd: &Path) -> bool {
    let raw = cwd.to_string_lossy();
    let allowed_local = is_allowed_local_disk_path(cwd);
    if allowed_local {
        if let Some(after_verbatim) = raw.strip_prefix(r"\\?\")
            && (after_verbatim.contains('/')
                || cwd
                    .components()
                    .any(|c| matches!(c, Component::Normal(s) if s == "." || s == "..")))
        {
            return true;
        }
    } else if raw.starts_with(r"\\")
        || raw.starts_with("//")
        || has_relative_prefix_or_root(cwd)
        || cwd.is_absolute()
    {
        return true;
    }
    (cfg!(windows) && has_ntfs_ads(&raw))
        || raw.contains("::$")
        || has_uncanonicalized_short_8_3(cwd, allowed_local)
}

fn deny_cwd_candidates(cwd: &Path) -> Vec<String> {
    if !is_allowed_local_disk_path(cwd) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2);
    let lexical = normalize_path_for_glob(cwd, true);
    if let Some(canonical) = canonicalize_deepest_ancestor(cwd)
        && let Some(canon_str) = normalize_path_for_glob(&canonical, true)
        && lexical
            .as_deref()
            .is_none_or(|lex| !path_eq_platform(&canon_str, lex))
    {
        out.push(canon_str);
    }
    if let Some(lex) = lexical {
        out.push(lex);
    }
    out
}

fn allow_cwd_canonical(cwd: &Path) -> Option<(PathBuf, String)> {
    if !is_allowed_local_disk_path(cwd)
        || cwd.components().any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    if cfg!(windows) && cwd.to_str().is_none_or(has_ntfs_ads) {
        return None;
    }
    let canonical_raw = fs::canonicalize(cwd).ok()?;
    if !is_allowed_local_disk_path(&canonical_raw) {
        return None;
    }
    let meta = fs::metadata(&canonical_raw).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let canonical = strip_verbatim_disk(canonical_raw);
    let normalized = normalize_path_for_glob(&canonical, false)?;
    Some((canonical, normalized))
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
            let mut variants = Vec::new();
            for (expanded, home_base) in
                expand_path_patterns_for_deny(rule.pattern(), "path_rules")?
            {
                variants.extend(compile_path_variants(&expanded, home_base.as_deref(), idx)?);
            }
            path_rules.push((idx, variants));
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
        let Some((canonical, canonical_norm)) = allow_cwd_canonical(cwd) else {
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
        self.allow_paths.iter().any(|m| m.is_match(&canonical_norm))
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
        let mut all_candidates: Vec<String> = Vec::new();
        let mut hostile_denylist_cwd = false;
        for sess in sessions {
            if let Some(repo) = sess.native_repo_id.filter(|s| !s.is_empty()) {
                all_repos.push(repo.to_owned());
            }
            if let Some(cwd) = sess.cwd.filter(|p| !p.as_os_str().is_empty()) {
                if !self.path_rules.is_empty() && is_hostile_cwd_for_denylist(cwd) {
                    hostile_denylist_cwd = true;
                }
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
        let materialized = policy.materialize_resolution(&matched, allowlist_passed)?;
        if hostile_denylist_cwd {
            return materialized.escalate_client_nda().map_err(Into::into);
        }
        Ok(materialized)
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
