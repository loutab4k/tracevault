use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use super::T3ProjectRow;
use crate::normalize_repo_id;

const CONFIG_LIMIT: u64 = 1024 * 1024;

fn read_config(workspace: &Path) -> Option<String> {
    if !workspace.is_absolute() {
        return None;
    }
    let git = workspace.join(".git");
    if !fs::symlink_metadata(&git).ok()?.is_dir() {
        return None;
    }
    let config = git.join("config");
    let metadata = fs::symlink_metadata(&config).ok()?;
    if !metadata.is_file() || metadata.len() > CONFIG_LIMIT {
        return None;
    }
    let mut raw = String::new();
    File::open(config)
        .ok()?
        .take(CONFIG_LIMIT + 1)
        .read_to_string(&mut raw)
        .ok()?;
    (raw.len() as u64 <= CONFIG_LIMIT).then_some(raw)
}

fn is_origin(section: &str) -> bool {
    let Some((name, subsection)) = section.trim().split_once(char::is_whitespace) else {
        return section.trim().eq_ignore_ascii_case("remote.origin");
    };
    name.eq_ignore_ascii_case("remote") && subsection.trim() == "\"origin\""
}

fn origin_url(config: &str) -> Option<&str> {
    let mut in_origin = false;
    for line in config.lines() {
        let mut line = line.trim();
        if let Some(header) = line.strip_prefix('[') {
            let (section, rest) = header.split_once(']')?;
            in_origin = is_origin(section);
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
        return Some(raw.trim());
    }
    None
}

fn normalized_origin(raw: &str) -> Option<String> {
    let decoded;
    let (value, rest) = if raw.starts_with('"') {
        let mut values = serde_json::Deserializer::from_str(raw).into_iter::<String>();
        decoded = values.next()?.ok()?;
        (decoded.as_str(), raw.get(values.byte_offset()..)?)
    } else {
        let value = raw.split_whitespace().next()?;
        if value.contains(['"', '\\']) {
            return None;
        }
        (value, raw.strip_prefix(value)?)
    };
    let rest = rest.trim_start();
    if !rest.is_empty() && (!rest.starts_with(['#', ';']) || rest.contains('@')) {
        return None;
    }
    normalize_repo_id(Some(value))
}

pub(super) fn repo_id(project: T3ProjectRow) -> Option<String> {
    let config = read_config(Path::new(&project.workspace_root));
    if let Some(url) = config.as_deref().and_then(origin_url) {
        return normalized_origin(url);
    }
    (!project.title.is_empty()).then_some(project.title)
}
