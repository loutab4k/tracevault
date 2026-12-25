mod eviction;

use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tv_spec::{Blake3Digest, CaseId, HexDigest64, RevisionNumber, SafeRelPath};

use crate::IndexError;
use crate::directory::{MissingDirectory, checked_directory, ensure_directory_component};
use eviction::Budget;

pub const DEFAULT_CACHE_MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CACHE_READ_BYTES: u64 = 128 * 1024 * 1024;
const CACHE_TMP_PREFIX: &str = ".tmp-cache-";
static CACHE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct SecureCache {
    root: PathBuf,
    budget: Arc<Budget>,
}

fn private_directory(path: &Path) -> io::Result<()> {
    ensure_directory_component(path, MissingDirectory::CreatePrivate)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.symlink_metadata()?.permissions().mode() & 0o7777 != 0o700 {
            File::open(path)?.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn checked_file(path: &Path) -> io::Result<Option<Metadata>> {
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file() {
        return Err(io::Error::other("expected regular non-symlink cache file"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
        return Err(io::Error::other("refusing hard-linked cache file"));
    }
    Ok(Some(meta))
}

fn open_regular_readonly(path: &Path) -> io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::other("not a regular cache file"));
    }
    Ok(file)
}

fn touch_modified(path: &Path, file: File) {
    #[cfg(unix)]
    {
        let _ = path;
        let _ = file.set_modified(SystemTime::now());
        drop(file);
    }
    #[cfg(not(unix))]
    {
        drop(file);
        let mut opts = fs::OpenOptions::new();
        opts.write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }
        if let Ok(writable) = opts.open(path)
            && writable
                .metadata()
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            let _ = writable.set_modified(SystemTime::now());
        }
    }
}

fn verify_descriptor(file: &File, entry: &Metadata) -> io::Result<u64> {
    let opened = file.metadata()?;
    if !opened.is_file() || !entry.is_file() {
        return Err(io::Error::other("not a regular cache file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != entry.dev() || opened.ino() != entry.ino() || opened.nlink() != 1 {
            return Err(io::Error::other(
                "cache entry changed between stat and open",
            ));
        }
    }
    #[cfg(not(unix))]
    if opened.len() != entry.len() || opened.modified().ok() != entry.modified().ok() {
        return Err(io::Error::other(
            "cache entry changed between stat and open",
        ));
    }
    Ok(opened.len())
}

#[derive(Clone, Copy)]
enum ExpectedDigest<'a> {
    Blake3(&'a Blake3Digest),
    Sha256(&'a HexDigest64),
    Both(&'a Blake3Digest, &'a HexDigest64),
}

impl<'a> ExpectedDigest<'a> {
    fn from_options(
        blake3: Option<&'a Blake3Digest>,
        sha256: Option<&'a HexDigest64>,
    ) -> Result<Self, IndexError> {
        match (blake3, sha256) {
            (Some(b3), Some(sha)) => Ok(Self::Both(b3, sha)),
            (Some(b3), None) => Ok(Self::Blake3(b3)),
            (None, Some(sha)) => Ok(Self::Sha256(sha)),
            (None, None) => Err(IndexError::Storage(
                "cache requires an expected digest".into(),
            )),
        }
    }

    fn verify(self, bytes: &[u8]) -> Result<(), IndexError> {
        match self {
            Self::Blake3(b3) => verify_blake3(bytes, b3),
            Self::Sha256(sha) => verify_sha256(bytes, sha),
            Self::Both(b3, sha) => {
                verify_blake3(bytes, b3)?;
                verify_sha256(bytes, sha)
            }
        }
    }
}

fn verify_blake3(bytes: &[u8], expected: &Blake3Digest) -> Result<(), IndexError> {
    if blake3::hash(bytes).to_hex().as_str() != expected.as_str() {
        return Err(IndexError::Storage("cache blake3 mismatch".into()));
    }
    Ok(())
}

fn verify_sha256(bytes: &[u8], expected: &HexDigest64) -> Result<(), IndexError> {
    use std::fmt::Write as _;
    let mut actual = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(&mut actual, "{byte:02x}");
    }
    if actual != expected.as_str() {
        return Err(IndexError::Storage("cache sha256 mismatch".into()));
    }
    Ok(())
}

impl SecureCache {
    pub fn new(root: impl AsRef<Path>, max_bytes: u64) -> Result<Self, IndexError> {
        let root = checked_directory(root.as_ref(), MissingDirectory::CreatePrivate)?;
        private_directory(&root)?;
        let budget = Arc::new(Budget::new(&root, max_bytes)?);
        Ok(Self { root, budget })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn entry(
        &self,
        id: &CaseId,
        revision: RevisionNumber,
        rel: &SafeRelPath,
    ) -> Result<PathBuf, IndexError> {
        if !rel.is_agent_readable_layer() {
            return Err(IndexError::Storage(
                "only sanitized/ and distilled/ objects are allowed in cache".into(),
            ));
        }
        let mut path = self
            .root
            .join(id.as_str())
            .join(format!("rev-{}", revision.get()));
        for part in Path::new(rel.as_str()).components() {
            let Component::Normal(name) = part else {
                return Err(IndexError::Storage("invalid cache path component".into()));
            };
            path.push(name);
        }
        Ok(path)
    }

    pub fn read_verified(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        rel: &SafeRelPath,
        expected_blake3: Option<&Blake3Digest>,
        expected_sha256: Option<&HexDigest64>,
    ) -> Result<Option<Bytes>, IndexError> {
        let expected = ExpectedDigest::from_options(expected_blake3, expected_sha256)?;
        let path = self.entry(case_id, revision, rel)?;
        let parent = path
            .parent()
            .ok_or_else(|| IndexError::Storage("missing cache parent".into()))?;
        checked_directory(parent, MissingDirectory::Allow)?;
        let Some(meta) = checked_file(&path)? else {
            return Ok(None);
        };
        let file = match open_regular_readonly(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let size = verify_descriptor(&file, &meta)?;
        if size > MAX_CACHE_READ_BYTES {
            self.remove_corrupt(file, parent, &path, size);
            return Err(IndexError::Storage(
                "cache entry exceeded 128 MiB read cap".into(),
            ));
        }
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_CACHE_READ_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CACHE_READ_BYTES {
            self.remove_corrupt(file, parent, &path, size);
            return Err(IndexError::Storage(
                "cache entry exceeded 128 MiB read cap".into(),
            ));
        }
        if let Err(err) = expected.verify(&bytes) {
            self.remove_corrupt(file, parent, &path, size);
            return Err(err);
        }
        touch_modified(&path, file);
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
        let expected = ExpectedDigest::from_options(expected_blake3, expected_sha256)?;
        let path = self.entry(case_id, revision, rel)?;
        expected.verify(bytes)?;
        let case_dir = self.root.join(case_id.as_str());
        let pid = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = CACHE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = case_dir.join(format!("{CACHE_TMP_PREFIX}{pid}-{nonce}-{seq}"));
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = {
            let _guard = self.budget.lock()?;
            checked_directory(&self.root, MissingDirectory::Reject)?;
            private_directory(&case_dir)?;
            options.open(&tmp)?
        };
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            Self::cleanup_temp(file, &tmp, &case_dir);
            return Err(e.into());
        }
        self.publish(file, &tmp, &case_dir, &path, bytes.len() as u64)?;
        Ok(path)
    }

    fn remove_corrupt(&self, file: File, parent: &Path, path: &Path, size: u64) {
        let Ok(_guard) = self.budget.lock() else {
            return;
        };
        let verified = checked_directory(parent, MissingDirectory::Reject).is_ok()
            && checked_file(path)
                .ok()
                .flatten()
                .is_some_and(|meta| verify_descriptor(&file, &meta).is_ok());
        #[cfg(not(unix))]
        drop(file);
        if verified && fs::remove_file(path).is_ok() {
            let _ = self.budget.replace(&self.root, size, 0);
        }
        #[cfg(unix)]
        drop(file);
    }

    fn cleanup_temp(file: File, tmp: &Path, case_dir: &Path) {
        let verified = checked_directory(case_dir, MissingDirectory::Reject).is_ok()
            && checked_file(tmp)
                .ok()
                .flatten()
                .is_some_and(|meta| verify_descriptor(&file, &meta).is_ok());
        drop(file);
        if verified {
            let _ = fs::remove_file(tmp);
        }
    }

    fn publish(
        &self,
        file: File,
        tmp: &Path,
        case_dir: &Path,
        path: &Path,
        size: u64,
    ) -> io::Result<()> {
        let _guard = self.budget.lock()?;
        let precheck = (|| -> io::Result<u64> {
            checked_directory(case_dir, MissingDirectory::Reject)?;
            let mut parent = case_dir.to_path_buf();
            let subdirs = path
                .parent()
                .ok_or_else(|| io::Error::other("missing cache parent"))?
                .strip_prefix(case_dir)
                .map_err(io::Error::other)?;
            for part in subdirs.components() {
                parent.push(part);
                private_directory(&parent)?;
            }
            let old_size = checked_file(path)?.map_or(0, |m| m.len());
            let meta =
                checked_file(tmp)?.ok_or_else(|| io::Error::other("missing cache temporary"))?;
            if verify_descriptor(&file, &meta)? != size {
                return Err(io::Error::other("temporary cache file size changed"));
            }
            Ok(old_size)
        })();
        let old_size = match precheck {
            Ok(old) => old,
            Err(e) => {
                Self::cleanup_temp(file, tmp, case_dir);
                return Err(e);
            }
        };
        #[cfg(not(unix))]
        drop(file);
        if let Err(e) = fs::rename(tmp, path) {
            #[cfg(unix)]
            Self::cleanup_temp(file, tmp, case_dir);
            #[cfg(not(unix))]
            if checked_directory(case_dir, MissingDirectory::Reject).is_ok()
                && checked_file(tmp).ok().flatten().is_some()
            {
                let _ = fs::remove_file(tmp);
            }
            return Err(e);
        }
        self.budget.replace(&self.root, old_size, size)
    }

    pub fn purge_case(&self, case_id: &CaseId) -> Result<(), IndexError> {
        let _guard = self.budget.lock()?;
        let dir = self.root.join(case_id.as_str());
        match checked_directory(&dir, MissingDirectory::Reject) {
            Ok(_) => self
                .budget
                .purge(&self.root, &dir)
                .map_err(IndexError::from),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(all(test, unix))]
#[test]
fn replacing_a_cache_entry_with_another_regular_file_invalidates_the_descriptor() -> io::Result<()>
{
    let dir = tempfile::TempDir::new()?;
    let path = dir.path().join("entry");
    let other = dir.path().join("other");
    fs::write(&path, b"abc")?;
    fs::write(&other, b"abc")?;
    let before = path.symlink_metadata()?;
    let first = File::open(&path)?;
    assert_eq!(verify_descriptor(&first, &before)?, 3);
    fs::rename(&other, &path)?;
    let replacement = File::open(&path)?;
    assert!(verify_descriptor(&replacement, &before).is_err());
    Ok(())
}
