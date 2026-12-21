use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use crate::normalize_repo_id;

const MAX_WALK_DEPTH: usize = 16;
const POINTER_LIMIT: u64 = 16 * 1024;
const CONFIG_LIMIT: u64 = 1024 * 1024;

fn read_regular_bounded(path: &Path, limit: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let file = File::open(path).ok()?;
    let actual = file.metadata().ok()?;
    if !actual.is_file() {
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
        Component::RootDir | Component::Prefix(_) => {
            cur.push(part);
            Some(())
        }
    }
}

fn resolve_dir_from(base: &Path, target: &str) -> Option<PathBuf> {
    let target_path = Path::new(target);
    let mut cur = if target_path.is_absolute() {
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

fn resolve_git_config_path(repo_dir: &Path, git_entry: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(git_entry).ok()?;
    if meta.is_dir() {
        return Some(git_entry.join("config"));
    }
    if !meta.is_file() {
        return None;
    }
    let pointer_raw = read_regular_bounded(git_entry, POINTER_LIMIT)?;
    let gitdir_target = parse_gitdir_pointer(&pointer_raw)?;
    let gitdir = resolve_dir_from(repo_dir, gitdir_target)?;

    let commondir_file = gitdir.join("commondir");
    match fs::symlink_metadata(&commondir_file) {
        Ok(common_meta) => {
            if !common_meta.is_file() {
                return None;
            }
            let common_raw = read_regular_bounded(&commondir_file, POINTER_LIMIT)?;
            let common_target = parse_commondir(&common_raw)?;
            let common_dir = resolve_dir_from(&gitdir, common_target)?;
            Some(common_dir.join("config"))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Some(gitdir.join("config")),
        Err(_) => None,
    }
}

fn is_origin_section(section: &str) -> bool {
    let trimmed = section.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 6 || !bytes[..6].eq_ignore_ascii_case(b"remote") {
        return false;
    }
    let rest = &trimmed[6..];
    if rest.eq_ignore_ascii_case(".origin") {
        return true;
    }
    rest.trim_start() == "\"origin\""
}

fn origin_url(config: &str) -> Option<&str> {
    let mut in_origin = false;
    let mut last_url = None;
    for line in config.lines() {
        let mut line = line.trim();
        if let Some(header) = line.strip_prefix('[') {
            let Some((section, rest)) = header.split_once(']') else {
                in_origin = false;
                continue;
            };
            in_origin = is_origin_section(section);
            line = rest.trim_start();
        }
        if !in_origin {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("url") {
            continue;
        }
        last_url = Some(raw.trim());
    }
    last_url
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
    if !start.is_absolute() {
        return OriginLookup::Absent;
    }
    let mut cur = start;
    for _ in 0..MAX_WALK_DEPTH {
        let git_entry = cur.join(".git");
        if fs::symlink_metadata(&git_entry).is_ok() {
            let Some(config_path) = resolve_git_config_path(cur, &git_entry) else {
                return OriginLookup::Rejected;
            };
            let Some(config) = read_regular_bounded(&config_path, CONFIG_LIMIT) else {
                return OriginLookup::Rejected;
            };
            let Some(url) = origin_url(&config) else {
                return OriginLookup::Absent;
            };
            return match normalized_origin(url) {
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

/// Canonicalize the deepest existing ancestor of an absolute path and re-append any remaining tail.
#[must_use]
pub fn canonicalize_deepest_ancestor(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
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
        if let Ok(mut resolved) = fs::canonicalize(&prefix) {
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
    if !cwd.is_absolute() {
        return OriginLookup::Absent;
    }
    let lexical = walk_for_origin(cwd);
    if !matches!(lexical, OriginLookup::Absent) {
        return lexical;
    }
    if let Some(canonical) = canonicalize_deepest_ancestor(cwd)
        && canonical != cwd
    {
        return walk_for_origin(&canonical);
    }
    OriginLookup::Absent
}

/// Infer a normalized `repo_id` from the nearest `.git` directory or worktree pointer.
/// Stops at the first `.git` entry encountered (failing closed on symlinks or malformed files).
#[must_use]
pub fn infer_repo_id_from_cwd(cwd: &Path) -> Option<String> {
    match lookup_repo_id_from_cwd(cwd) {
        OriginLookup::Found(id) => Some(id),
        OriginLookup::Rejected | OriginLookup::Absent => None,
    }
}

/// Collect every normalized `repo_id` reachable from `cwd` (both lexical and canonicalized paths).
#[must_use]
pub fn collect_repo_ids_for_cwd(cwd: &Path) -> Vec<String> {
    if !cwd.is_absolute() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let OriginLookup::Found(id) = walk_for_origin(cwd) {
        out.push(id);
    }
    if let Some(canonical) = canonicalize_deepest_ancestor(cwd)
        && canonical != cwd
        && let OriginLookup::Found(id) = walk_for_origin(&canonical)
        && !out.contains(&id)
    {
        out.push(id);
    }
    out
}
