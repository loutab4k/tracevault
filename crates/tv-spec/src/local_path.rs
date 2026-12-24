#[cfg(windows)]
use std::path::Prefix;
use std::path::{Component, Path, PathBuf};

/// Returns true if `segment` contains any glob metacharacter supported by `globset`.
#[must_use]
pub fn has_glob_meta(segment: &str) -> bool {
    segment.contains(['*', '?', '[', ']', '{', '}'])
}

/// Returns true if `path` starts with an ASCII Windows drive root (`C:/...`).
#[must_use]
pub fn is_windows_drive_abs(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

/// Returns true if `path` is a bare Windows drive root (`C:` or `C:/`).
#[must_use]
pub fn is_windows_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/')
}

/// Returns true if `path` contains an NTFS Alternate Data Stream colon outside a drive prefix.
#[must_use]
pub fn has_ntfs_ads(path: &str) -> bool {
    let rest = if let Some(after) = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix("//?/"))
    {
        let bytes = after.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            &after[2..]
        } else {
            after
        }
    } else {
        let bytes = path.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            &path[2..]
        } else {
            path
        }
    };
    rest.contains(':')
}

/// Returns true if `segment` resembles an NTFS 8.3 short filename (`PREFIX~1` or `PREFIX~1.EXT`),
/// stripping Win32-ignored trailing dots and spaces first.
#[must_use]
pub fn looks_like_short_8_3_name(segment: &str) -> bool {
    let clean = strip_win32_trailing_dots_spaces(segment);
    let stem = clean.split('.').next().unwrap_or(clean);
    if stem.len() > 8 {
        return false;
    }
    let Some((prefix, suffix)) = stem.rsplit_once('~') else {
        return false;
    };
    !prefix.is_empty() && !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Strips Win32-ignored trailing dots and spaces from a normal path segment.
#[must_use]
pub fn strip_win32_trailing_dots_spaces(segment: &str) -> &str {
    if segment == "." || segment == ".." {
        return segment;
    }
    segment.trim_end_matches(['.', ' '])
}

/// Returns true if `path` is an allowed local-disk absolute path (rejects UNC, `DeviceNS`,
/// non-disk verbatim prefixes, drive-relative `C:foo`, and root-relative `\foo` on Windows).
#[must_use]
pub fn is_allowed_local_disk_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut comps = path.components();
        let Some(Component::Prefix(prefix)) = comps.next() else {
            return false;
        };
        if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
            return false;
        }
        matches!(comps.next(), Some(Component::RootDir))
    }
    #[cfg(not(windows))]
    {
        path.is_absolute() && !path.to_string_lossy().starts_with("//")
    }
}

/// Returns true if `path` contains a `..` segment, including literal `..` or embedded `/`
/// inside a Windows `\\?\` verbatim path where `Path::components` skips normalization.
#[must_use]
pub fn has_parent_dir_segment(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if let Some(after_verbatim) = raw.strip_prefix(r"\\?\")
        && (after_verbatim.contains('/')
            || after_verbatim
                .split('\\')
                .any(|seg| seg == "." || seg == ".."))
    {
        return true;
    }
    path.components().any(|c| {
        matches!(c, Component::ParentDir) || matches!(c, Component::Normal(seg) if seg == "..")
    })
}

/// Returns true if a non-absolute path carries a drive prefix (`C:foo`) or root (`\foo`).
#[must_use]
pub fn has_relative_prefix_or_root(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
}

/// Appends a forward-slash relative path to `base` component-by-component so Windows `\\?\`
/// verbatim prefixes never receive embedded `/` characters inside a single path component.
#[must_use]
pub fn join_rel_components(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for comp in Path::new(rel).components() {
        out.push(comp);
    }
    out
}

#[cfg(windows)]
fn is_reserved_dos_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            upper.as_bytes(),
            [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
        )
}

/// Converts a Windows `\\?\D:\...` verbatim disk path back to `D:\...` when safe for standard
/// Win32 APIs (< 240 UTF-8 bytes, no reserved DOS device names, no trailing dots/spaces).
#[must_use]
pub fn strip_verbatim_disk(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let Some(text) = path.to_str() else {
            return path;
        };
        let Some(rest) = text.strip_prefix(r"\\?\") else {
            return path;
        };
        let bytes = rest.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
            || rest.len() >= 240
        {
            return path;
        }
        let normal_ok = Path::new(rest).components().all(|comp| match comp {
            Component::Normal(seg) => seg
                .to_str()
                .is_some_and(|s| !s.ends_with(['.', ' ']) && !is_reserved_dos_name(s)),
            Component::Prefix(_) | Component::RootDir => true,
            Component::CurDir | Component::ParentDir => false,
        });
        if normal_ok {
            return PathBuf::from(rest);
        }
        path
    }
    #[cfg(not(windows))]
    {
        path
    }
}
