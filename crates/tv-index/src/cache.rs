use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tv_spec::{Blake3Digest, CaseId, HexDigest64, RevisionNumber, SafeRelPath};

use crate::IndexError;
use crate::directory::{MissingDirectory, ensure_directory_component};

pub const DEFAULT_CACHE_MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CACHE_READ_BYTES: u64 = 128 * 1024 * 1024;
const CACHE_TMP_PREFIX: &str = ".tmp-cache-";
static CACHE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct SecureCache {
    root: PathBuf,
    max_bytes: u64,
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), IndexError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| IndexError::Storage(format!("chmod {mode:04o} failed: {e}")))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), IndexError> {
    Ok(())
}

fn ensure_root_0700_non_symlink(root: &Path) -> Result<(), IndexError> {
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(IndexError::Storage(
                "cache root must be a non-symlink directory".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(root)
                .map_err(|err| IndexError::Storage(format!("create cache root failed: {err}")))?;
        }
        Err(e) => return Err(IndexError::Storage(format!("stat cache root failed: {e}"))),
    }
    let meta = fs::symlink_metadata(root)
        .map_err(|e| IndexError::Storage(format!("re-stat cache root failed: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(IndexError::Storage("cache root is a symlink".to_owned()));
    }
    set_mode(root, 0o700)
}

fn ensure_rel_dirs_0700(root: &Path, rel_dir: &Path) -> Result<(), IndexError> {
    let mut cur = root.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(part) = comp else {
            return Err(IndexError::Storage(
                "invalid non-normal component in cache path".to_owned(),
            ));
        };
        cur.push(part);
        ensure_directory_component(&cur, MissingDirectory::CreatePrivate)
            .map_err(|e| IndexError::Storage(format!("ensure cache subdir failed: {e}")))?;
        set_mode(&cur, 0o700)?;
    }
    Ok(())
}

fn reject_symlink_components(root: &Path, rel: &Path) -> Result<PathBuf, IndexError> {
    let mut cur = root.to_path_buf();
    if let Ok(meta) = fs::symlink_metadata(&cur)
        && meta.file_type().is_symlink()
    {
        return Err(IndexError::Storage("cache root is a symlink".to_owned()));
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(IndexError::Storage(format!(
                            "refusing symlink in cache path: {}",
                            cur.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(IndexError::Storage(format!(
                            "stat cache component failed: {e}"
                        )));
                    }
                }
            }
            _ => {
                return Err(IndexError::Storage(
                    "invalid non-normal component in cache path".to_owned(),
                ));
            }
        }
    }
    Ok(cur)
}

fn verify_digests(
    bytes: &[u8],
    expected_blake3: Option<&Blake3Digest>,
    expected_sha256: Option<&HexDigest64>,
) -> Result<(), IndexError> {
    if expected_blake3.is_none() && expected_sha256.is_none() {
        return Err(IndexError::Storage(
            "cache operations require at least one expected digest".to_owned(),
        ));
    }
    if let Some(exp_b3) = expected_blake3 {
        let actual = blake3::hash(bytes).to_hex().to_string();
        if actual != exp_b3.as_str() {
            return Err(IndexError::Storage(format!(
                "cache blake3 mismatch: expected {}, got {actual}",
                exp_b3.as_str()
            )));
        }
    }
    if let Some(exp_sha) = expected_sha256 {
        let digest = Sha256::digest(bytes);
        let mut actual = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut actual, "{b:02x}");
        }
        if actual != exp_sha.as_str() {
            return Err(IndexError::Storage(format!(
                "cache sha256 mismatch: expected {}, got {actual}",
                exp_sha.as_str()
            )));
        }
    }
    Ok(())
}

fn collect_cache_files(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, u64, SystemTime)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_cache_files(root, &path, out);
        } else if meta.is_file() {
            if dir.parent() == Some(root)
                && entry
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(CACHE_TMP_PREFIX.as_bytes())
            {
                continue;
            }
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            out.push((path, meta.len(), mtime));
        }
    }
}

impl SecureCache {
    pub fn new(root: PathBuf, max_bytes: u64) -> Result<Self, IndexError> {
        ensure_root_0700_non_symlink(&root)?;
        Ok(Self { root, max_bytes })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn rel_path_for(case_id: &CaseId, revision: RevisionNumber, rel: &SafeRelPath) -> PathBuf {
        PathBuf::from(case_id.as_str())
            .join(format!("rev-{}", revision.get()))
            .join(rel.as_str())
    }

    pub fn read_verified(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        rel: &SafeRelPath,
        expected_blake3: Option<&Blake3Digest>,
        expected_sha256: Option<&HexDigest64>,
    ) -> Result<Option<Bytes>, IndexError> {
        if !rel.is_agent_readable_layer() {
            return Err(IndexError::Storage(
                "only sanitized/ and distilled/ objects are allowed in cache".to_owned(),
            ));
        }
        if expected_blake3.is_none() && expected_sha256.is_none() {
            return Err(IndexError::Storage(
                "cache read requires at least one expected digest".to_owned(),
            ));
        }
        let rel_pb = Self::rel_path_for(case_id, revision, rel);
        let full = reject_symlink_components(&self.root, &rel_pb)?;
        let lstat = match fs::symlink_metadata(&full) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(IndexError::Storage(
                    "refusing symlink cache entry".to_owned(),
                ));
            }
            Ok(meta) if !meta.is_file() => return Ok(None),
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(IndexError::Storage(format!("stat cache entry: {e}"))),
        };

        let file =
            File::open(&full).map_err(|e| IndexError::Storage(format!("open cache entry: {e}")))?;
        let fstat = file
            .metadata()
            .map_err(|e| IndexError::Storage(format!("fstat cache entry: {e}")))?;
        if !fstat.is_file() {
            return Err(IndexError::Storage(
                "cache entry fd is not a regular file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
                return Err(IndexError::Storage(
                    "cache entry changed between stat and open".to_owned(),
                ));
            }
        }
        if fstat.len() > MAX_CACHE_READ_BYTES {
            return Err(IndexError::Storage(
                "cache entry exceeded 128 MiB read cap".to_owned(),
            ));
        }

        let mut bytes = Vec::new();
        Read::take(file, MAX_CACHE_READ_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| IndexError::Storage(format!("read cache entry: {e}")))?;
        if (bytes.len() as u64) > MAX_CACHE_READ_BYTES {
            return Err(IndexError::Storage(
                "cache entry exceeded 128 MiB read cap".to_owned(),
            ));
        }
        verify_digests(&bytes, expected_blake3, expected_sha256)?;
        Ok(Some(Bytes::from(bytes)))
    }

    pub fn write_verified_atomic(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        rel: &SafeRelPath,
        bytes: &[u8],
        expected_blake3: Option<&Blake3Digest>,
        expected_sha256: Option<&HexDigest64>,
    ) -> Result<PathBuf, IndexError> {
        if !rel.is_agent_readable_layer() {
            return Err(IndexError::Storage(
                "only sanitized/ and distilled/ objects are allowed in cache".to_owned(),
            ));
        }
        verify_digests(bytes, expected_blake3, expected_sha256)?;

        let rel_pb = Self::rel_path_for(case_id, revision, rel);
        let full = reject_symlink_components(&self.root, &rel_pb)?;
        let rel_parent = rel_pb
            .parent()
            .ok_or_else(|| IndexError::Storage("missing cache parent dir".to_owned()))?;
        ensure_rel_dirs_0700(&self.root, rel_parent)?;
        reject_symlink_components(&self.root, &rel_pb)?;

        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = CACHE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .root
            .join(case_id.as_str())
            .join(format!("{CACHE_TMP_PREFIX}{pid}-{nonce}-{seq}"));
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options
            .open(&tmp)
            .map_err(|e| IndexError::Storage(format!("create cache tmp: {e}")))?;
        let result = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            reject_symlink_components(&self.root, &rel_pb).map_err(std::io::Error::other)?;
            fs::rename(&tmp, &full)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(IndexError::Storage(format!("commit cache file: {e}")));
        }

        self.evict_lru();
        Ok(full)
    }

    pub fn purge_case(&self, case_id: &CaseId) -> Result<(), IndexError> {
        let rel = PathBuf::from(case_id.as_str());
        let full = reject_symlink_components(&self.root, &rel)?;
        if full.exists() {
            fs::remove_dir_all(&full)
                .map_err(|e| IndexError::Storage(format!("purge case cache: {e}")))?;
        }
        Ok(())
    }

    fn evict_lru(&self) {
        let mut files = Vec::new();
        collect_cache_files(&self.root, &self.root, &mut files);
        let mut total: u64 = files.iter().map(|(_, len, _)| *len).sum();
        if total <= self.max_bytes {
            return;
        }
        files.sort_by_key(|(_, _, mtime)| *mtime);
        for (path, len, _) in files {
            if total <= self.max_bytes {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
            }
        }
    }
}
