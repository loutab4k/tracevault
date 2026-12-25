use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
#[cfg(windows)]
use std::path::Prefix;
use std::path::{Component, Path, PathBuf};

use tv_spec::{is_allowed_local_disk_path, strip_verbatim_disk};

use crate::normalize_repo_id;

const MAX_WALK_DEPTH: usize = 64;
const POINTER_LIMIT: u64 = 16 * 1024;
const CONFIG_LIMIT: u64 = 1024 * 1024;

fn read_regular_bounded(path: &Path, limit: u64) -> Option<String> {
    if !is_allowed_local_disk_path(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path).ok()?;
    let actual = file.metadata().ok()?;
    if actual.file_type().is_symlink() || !actual.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (actual.dev(), actual.ino()) {
            return None;
        }
    }
    let mut raw = String::new();
    file.take(limit + 1).read_to_string(&mut raw).ok()?;
    (raw.len() as u64 <= limit).then_some(raw)
}

fn check_dir_component(cur: &mut PathBuf, part: Component<'_>) -> Option<()> {
    match part {
        Component::CurDir => Some(()),
        Component::ParentDir => {
            if !cur.pop() {
                return None;
            }
            Some(())
        }
        Component::Normal(seg) => {
            cur.push(seg);
            #[cfg(target_os = "macos")]
            if matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc")) {
                let target = Path::new("/private").join(seg);
                if cur.canonicalize().ok().as_deref() == Some(target.as_path()) {
                    *cur = target;
                    return Some(());
                }
            }
            let meta = fs::symlink_metadata(&*cur).ok()?;
            meta.is_dir().then_some(())
        }
        Component::Prefix(prefix) => {
            #[cfg(windows)]
            if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
                return None;
            }
            cur.push(Component::Prefix(prefix));
            Some(())
        }
        Component::RootDir => {
            cur.push(Component::RootDir);
            Some(())
        }
    }
}

fn resolve_dir_from(base: &Path, target: &str) -> Option<PathBuf> {
    if !is_allowed_local_disk_path(base) || target.starts_with("//") || target.starts_with(r"\\") {
        return None;
    }
    let target_path = Path::new(target);
    let mut cur = if target_path.is_absolute() {
        if !is_allowed_local_disk_path(target_path) {
            return None;
        }
        PathBuf::new()
    } else {
        base.to_path_buf()
    };
    for comp in target_path.components() {
        if !target_path.is_absolute() && matches!(comp, Component::RootDir | Component::Prefix(_)) {
            return None;
        }
        check_dir_component(&mut cur, comp)?;
    }
    if !is_allowed_local_disk_path(&cur) {
        return None;
    }
    fs::symlink_metadata(&cur)
        .ok()
        .filter(fs::Metadata::is_dir)
        .map(|_| cur)
}

fn parse_gitdir_pointer(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let value = trimmed.strip_prefix("gitdir:")?.trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    Some(value)
}

fn parse_commondir(raw: &str) -> Option<&str> {
    let value = raw.trim_end_matches(['\r', '\n']).trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    Some(value)
}

fn resolve_git_config_paths(repo_dir: &Path, git_entry: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let meta = fs::symlink_metadata(git_entry).ok()?;
    if meta.is_dir() {
        let config = git_entry.join("config");
        let worktree = git_entry.join("config.worktree");
        return Some((config, vec![worktree]));
    }
    if !meta.is_file() {
        return None;
    }
    let pointer_raw = read_regular_bounded(git_entry, POINTER_LIMIT)?;
    let gitdir_target = parse_gitdir_pointer(&pointer_raw)?;
    let gitdir = resolve_dir_from(repo_dir, gitdir_target)?;

    let commondir_file = gitdir.join("commondir");
    let config = match fs::symlink_metadata(&commondir_file) {
        Ok(common_meta) => {
            if !common_meta.is_file() {
                return None;
            }
            let common_raw = read_regular_bounded(&commondir_file, POINTER_LIMIT)?;
            let common_target = parse_commondir(&common_raw)?;
            let common_dir = resolve_dir_from(&gitdir, common_target)?;
            return Some((
                common_dir.join("config"),
                vec![
                    gitdir.join("config.worktree"),
                    common_dir.join("config.worktree"),
                ],
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => gitdir.join("config"),
        Err(_) => return None,
    };
    Some((config, vec![gitdir.join("config.worktree")]))
}

fn strip_unquoted_comment<'a>(line: &'a str, in_quotes: &mut bool) -> Result<&'a str, ()> {
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            if !*in_quotes && matches!(ch, '#' | ';') {
                return Err(());
            }
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => *in_quotes = !*in_quotes,
            '#' | ';' if !*in_quotes => return Ok(&line[..idx]),
            _ => {}
        }
    }
    Ok(line)
}

fn logical_config_lines(config: &str) -> Result<Vec<(String, bool)>, ()> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut continuing = false;
    let mut had_continuation = false;
    let mut in_quotes = false;
    for raw in config.lines() {
        let trimmed_end = raw.trim_end_matches('\r');
        let line = if continuing {
            trimmed_end
        } else {
            trimmed_end.trim_start()
        };
        if !continuing && (line.is_empty() || line.starts_with(['#', ';'])) {
            continue;
        }
        let effective = strip_unquoted_comment(line, &mut in_quotes)?;
        let mut backslashes = 0usize;
        for ch in effective.chars().rev() {
            if ch == '\\' {
                backslashes += 1;
            } else {
                break;
            }
        }
        let continued = backslashes % 2 == 1;
        if continued {
            current.push_str(&effective[..effective.len() - 1]);
            continuing = true;
            had_continuation = true;
        } else {
            if in_quotes {
                return Err(());
            }
            current.push_str(effective);
            lines.push((std::mem::take(&mut current), had_continuation));
            continuing = false;
            had_continuation = false;
        }
    }
    if in_quotes {
        return Err(());
    }
    if !current.is_empty() {
        lines.push((current, had_continuation));
    }
    Ok(lines)
}

fn parse_section_header(line: &str) -> Result<Option<(&str, &str)>, ()> {
    let Some(header) = line.strip_prefix('[') else {
        return Ok(None);
    };
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in header.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ']' if !in_quotes => {
                let section = &header[..idx];
                let rest = header[idx + 1..].trim_start();
                return Ok(Some((section, rest)));
            }
            _ => {}
        }
    }
    Err(())
}

fn section_base_and_sub(section: &str) -> (&str, Option<&str>) {
    let trimmed = section.trim();
    if let Some((base, sub)) = trimmed.split_once(|c: char| c.is_ascii_whitespace() || c == '"') {
        if let Some(quoted) = trimmed[base.len()..].trim().strip_prefix('"') {
            return (base, quoted.strip_suffix('"'));
        }
        let _ = sub;
    }
    if let Some((base, sub)) = trimmed.split_once('.') {
        return (base.trim(), Some(sub.trim()));
    }
    (trimmed, None)
}

fn is_origin_section(section: &str) -> bool {
    let (base, sub) = section_base_and_sub(section);
    base.eq_ignore_ascii_case("remote") && sub.is_some_and(|s| s.eq_ignore_ascii_case("origin"))
}

fn is_any_remote_section(section: &str) -> bool {
    let (base, sub) = section_base_and_sub(section);
    base.eq_ignore_ascii_case("remote") && sub.is_some_and(|s| !s.is_empty())
}

fn is_unsupported_policy_section(section: &str) -> bool {
    let (base, _) = section_base_and_sub(section);
    base.eq_ignore_ascii_case("include")
        || base.eq_ignore_ascii_case("includeif")
        || base.eq_ignore_ascii_case("url")
}

fn is_explicitly_false_git_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "false" | "no" | "off" | "0"
    )
}

fn origin_url(config: &str) -> Result<Option<String>, ()> {
    let mut in_origin = false;
    let mut last_url = None;
    for (logical, had_continuation) in logical_config_lines(config)? {
        let mut line = logical.trim();
        let mut bad_header = false;
        loop {
            match parse_section_header(line) {
                Ok(Some((section, rest))) => {
                    in_origin = is_origin_section(section);
                    line = rest;
                }
                Ok(None) => break,
                Err(()) => {
                    in_origin = false;
                    bad_header = true;
                    break;
                }
            }
        }
        if bad_header || !in_origin {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("url") {
            continue;
        }
        if had_continuation {
            return Err(());
        }
        last_url = Some(raw.trim().to_owned());
    }
    Ok(last_url)
}

fn all_remote_urls(config: &str) -> Result<Vec<String>, ()> {
    enum ConfigSection {
        Other,
        Remote,
        Extensions,
    }

    let mut section_kind = ConfigSection::Other;
    let mut urls = Vec::new();
    for (logical, _) in logical_config_lines(config)? {
        let mut line = logical.trim();
        while let Some((section, rest)) = parse_section_header(line)? {
            if is_unsupported_policy_section(section) {
                return Err(());
            }
            let (base, _) = section_base_and_sub(section);
            section_kind = if is_any_remote_section(section) {
                ConfigSection::Remote
            } else if base.eq_ignore_ascii_case("extensions") {
                ConfigSection::Extensions
            } else {
                ConfigSection::Other
            };
            line = rest;
        }
        match section_kind {
            ConfigSection::Extensions => {
                if let Some((key, raw)) = line.split_once('=') {
                    if key.trim().eq_ignore_ascii_case("worktreeconfig")
                        && !is_explicitly_false_git_bool(raw)
                    {
                        return Err(());
                    }
                } else if line.trim().eq_ignore_ascii_case("worktreeconfig") {
                    return Err(());
                }
            }
            ConfigSection::Remote => {
                let Some((key, raw)) = line.split_once('=') else {
                    continue;
                };
                let key = key.trim();
                if !key.eq_ignore_ascii_case("url") && !key.eq_ignore_ascii_case("pushurl") {
                    continue;
                }
                let value = raw.trim();
                if value.is_empty() {
                    return Err(());
                }
                urls.push(value.to_owned());
            }
            ConfigSection::Other => {}
        }
    }
    Ok(urls)
}

fn normalized_origin(raw: &str) -> Option<String> {
    let decoded;
    let (value, rest) = if raw.starts_with('"') {
        let mut values = serde_json::Deserializer::from_str(raw).into_iter::<String>();
        decoded = values.next()?.ok()?;
        (decoded.as_str(), raw.get(values.byte_offset()..)?)
    } else {
        let before_comment = raw
            .split_once(['#', ';'])
            .map_or(raw, |(head, _)| head)
            .trim_end();
        let value = before_comment.split_whitespace().next()?;
        if value.contains(['"', '\\']) {
            return None;
        }
        (value, before_comment.strip_prefix(value)?)
    };
    let rest = rest.trim_start();
    if !rest.is_empty() && !rest.starts_with(['#', ';']) {
        return None;
    }
    normalize_repo_id(Some(value))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OriginLookup {
    Found(String),
    Rejected,
    Absent,
}

fn walk_for_origin(start: &Path) -> OriginLookup {
    if !is_allowed_local_disk_path(start) {
        return OriginLookup::Absent;
    }
    let mut cur = start;
    for _ in 0..MAX_WALK_DEPTH {
        let git_entry = cur.join(".git");
        if fs::symlink_metadata(&git_entry).is_ok() {
            let Some((config_path, _)) = resolve_git_config_paths(cur, &git_entry) else {
                return OriginLookup::Rejected;
            };
            let Some(config) = read_regular_bounded(&config_path, CONFIG_LIMIT) else {
                return OriginLookup::Rejected;
            };
            let Ok(maybe_url) = origin_url(&config) else {
                return OriginLookup::Rejected;
            };
            let Some(url) = maybe_url else {
                return OriginLookup::Absent;
            };
            return match normalized_origin(&url) {
                Some(id) => OriginLookup::Found(id),
                None => OriginLookup::Rejected,
            };
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    OriginLookup::Absent
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CwdOriginScan {
    pub repo_ids: Vec<String>,
    pub rejected: bool,
}

fn has_worktree_config(paths: &[PathBuf]) -> bool {
    paths.iter().any(
        |path| !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == ErrorKind::NotFound),
    )
}

fn walk_all_origins(start: &Path) -> CwdOriginScan {
    if !is_allowed_local_disk_path(start) {
        return CwdOriginScan {
            rejected: true,
            ..CwdOriginScan::default()
        };
    }
    let mut scan = CwdOriginScan::default();
    let mut cur = start;
    let mut reached_limit = true;
    for _ in 0..MAX_WALK_DEPTH {
        let git_entry = cur.join(".git");
        if fs::symlink_metadata(&git_entry).is_ok() {
            reached_limit = false;
            let Some((config_path, worktree_configs)) = resolve_git_config_paths(cur, &git_entry)
            else {
                scan.rejected = true;
                return scan;
            };
            if has_worktree_config(&worktree_configs) {
                scan.rejected = true;
                return scan;
            }
            let Some(config) = read_regular_bounded(&config_path, CONFIG_LIMIT) else {
                scan.rejected = true;
                return scan;
            };
            let Ok(urls) = all_remote_urls(&config) else {
                scan.rejected = true;
                return scan;
            };
            for url in urls {
                match normalized_origin(&url) {
                    Some(id) => {
                        if !scan.repo_ids.contains(&id) {
                            scan.repo_ids.push(id);
                        }
                    }
                    None => scan.rejected = true,
                }
            }
            break;
        }
        let Some(parent) = cur.parent() else {
            reached_limit = false;
            break;
        };
        cur = parent;
    }
    if reached_limit {
        scan.rejected = true;
    }
    scan
}

/// Canonicalize the deepest existing ancestor of an allowed local-disk path and re-append any tail.
#[must_use]
pub fn canonicalize_deepest_ancestor(path: &Path) -> Option<PathBuf> {
    if !is_allowed_local_disk_path(path) {
        return None;
    }
    let comps: Vec<Component<'_>> = path.components().collect();
    if comps.is_empty() {
        return None;
    }
    for split in (1..=comps.len()).rev() {
        let mut prefix = PathBuf::new();
        for comp in &comps[..split] {
            prefix.push(comp);
        }
        if !is_allowed_local_disk_path(&prefix) {
            continue;
        }
        if let Ok(resolved_raw) = fs::canonicalize(&prefix) {
            if !is_allowed_local_disk_path(&resolved_raw) {
                return None;
            }
            let mut resolved = strip_verbatim_disk(resolved_raw);
            for comp in &comps[split..] {
                match comp {
                    Component::CurDir => {}
                    Component::ParentDir if resolved.file_name().is_some() => {
                        resolved.pop();
                    }
                    Component::ParentDir if resolved.has_root() => {}
                    other => resolved.push(other),
                }
            }
            return Some(resolved);
        }
    }
    None
}

pub(crate) fn lookup_repo_id_from_cwd(cwd: &Path) -> OriginLookup {
    if !is_allowed_local_disk_path(cwd) {
        return OriginLookup::Absent;
    }
    let cwd_norm = strip_verbatim_disk(cwd.to_path_buf());
    if let Some(canonical) = fs::canonicalize(cwd)
        .ok()
        .filter(|p| is_allowed_local_disk_path(p))
        .map(strip_verbatim_disk)
        .or_else(|| canonicalize_deepest_ancestor(cwd))
        && canonical != cwd_norm
    {
        return walk_for_origin(&canonical);
    }
    walk_for_origin(&cwd_norm)
}

/// Infer a normalized `repo_id` from the nearest `.git` directory or worktree pointer.
/// Uses the canonical path alone when it differs from the lexical path, stopping at the first `.git` entry.
#[must_use]
pub fn infer_repo_id_from_cwd(cwd: &Path) -> Option<String> {
    match lookup_repo_id_from_cwd(cwd) {
        OriginLookup::Found(id) => Some(id),
        OriginLookup::Rejected | OriginLookup::Absent => None,
    }
}

/// Inspect all git remotes reachable from `cwd` (both canonical and lexical paths).
/// Sets `rejected = true` on relative paths, UNC/device paths, depth exhaustion, symlinks,
/// worktree overrides, includes, URL rewrites, or malformed configs/URLs.
#[must_use]
pub fn inspect_cwd_origins(cwd: &Path) -> CwdOriginScan {
    if !is_allowed_local_disk_path(cwd) {
        return CwdOriginScan {
            rejected: true,
            ..CwdOriginScan::default()
        };
    }
    let cwd_norm = strip_verbatim_disk(cwd.to_path_buf());
    let mut merged = walk_all_origins(&cwd_norm);
    if let Some(canonical) = fs::canonicalize(cwd)
        .ok()
        .filter(|p| is_allowed_local_disk_path(p))
        .map(strip_verbatim_disk)
        .or_else(|| canonicalize_deepest_ancestor(cwd))
        && canonical != cwd_norm
    {
        let other = walk_all_origins(&canonical);
        merged.rejected |= other.rejected;
        for id in other.repo_ids {
            if !merged.repo_ids.contains(&id) {
                merged.repo_ids.push(id);
            }
        }
    }
    merged
}

/// Collect every normalized `repo_id` reachable from `cwd` (both canonical and lexical paths).
#[must_use]
pub fn collect_repo_ids_for_cwd(cwd: &Path) -> Vec<String> {
    inspect_cwd_origins(cwd).repo_ids
}
