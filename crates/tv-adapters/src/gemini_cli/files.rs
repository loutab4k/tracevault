use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use serde_json::Value;

use crate::{AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES};

const HEADER_BYTES: u64 = 64 * 1024;

pub(super) enum Transcript {
    Complete(Bytes),
    Oversized,
}

fn root_error(error: &io::Error) -> AdapterError {
    AdapterError::SourceIo(format!("read Gemini CLI root failed: {error}"))
}

fn session_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("jsonl" | "json")
    ) && path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| !name.contains(".tmp-") && !name.contains(".unreadable-"))
}

pub(super) fn visit(
    root: &Path,
    requested: Option<&str>,
    mut accept: impl FnMut(PathBuf, Transcript),
) -> Result<(), AdapterError> {
    let root = root.components().as_path();
    let direct = root.file_name().is_some_and(|name| name == "chats");
    if direct && root.parent().is_some_and(Path::is_symlink) {
        return Ok(());
    }
    let mut pending = vec![(root.to_path_buf(), direct)];
    while let Some((dir, in_chats)) = pending.pop() {
        let metadata = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(e) if dir == root && e.kind() != io::ErrorKind::NotFound => {
                return Err(root_error(&e));
            }
            Err(_) => continue,
        };
        if metadata.is_symlink() {
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if dir == root => return Err(root_error(&e)),
            Err(_) => continue,
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) if dir == root => return Err(root_error(&e)),
                Err(_) => continue,
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                let subdir = if in_chats || entry.file_name() == "chats" {
                    path
                } else {
                    path.join("chats")
                };
                pending.push((subdir, true));
            } else if in_chats
                && meta.is_file()
                && session_file(&path)
                && let Some(data) = read(&path, &meta, requested)
            {
                accept(path, data);
            }
        }
    }
    Ok(())
}

fn prefix_matches_session_id(prefix: &[u8], requested: &str) -> bool {
    if let Some(Ok(header)) = serde_json::Deserializer::from_slice(prefix)
        .into_iter::<Value>()
        .next()
        && header.get("sessionId").and_then(Value::as_str) == Some(requested)
    {
        return true;
    }
    let Ok(expected) = serde_json::to_string(requested) else {
        return false;
    };
    let text = String::from_utf8_lossy(prefix);
    let mut rest = text.as_ref();
    while let Some(pos) = rest.find("\"sessionId\"") {
        rest = &rest[pos + "\"sessionId\"".len()..];
        let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n']);
        if let Some(after_colon) = trimmed.strip_prefix(':')
            && after_colon
                .trim_start_matches([' ', '\t', '\r', '\n'])
                .starts_with(&expected)
        {
            return true;
        }
    }
    false
}

fn read(path: &Path, before: &Metadata, requested: Option<&str>) -> Option<Transcript> {
    let file = File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
            return None;
        }
    }
    let size = before.len().max(opened.len());
    if size > DEFAULT_MAX_DECOMPRESSED_BYTES {
        let id = requested?;
        let mut prefix = Vec::new();
        file.take(HEADER_BYTES).read_to_end(&mut prefix).ok()?;
        return prefix_matches_session_id(&prefix, id).then_some(Transcript::Oversized);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).ok()?);
    file.take(DEFAULT_MAX_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return None;
    }
    Some(Transcript::Complete(Bytes::from(bytes)))
}
