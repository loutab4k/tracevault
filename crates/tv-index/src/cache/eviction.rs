use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use super::{CACHE_TMP_PREFIX, checked_file};
use crate::directory::{MissingDirectory, checked_directory};

const ORPHAN_AGE: Duration = Duration::from_secs(3600);

#[derive(Debug)]
pub(super) struct Budget {
    max_bytes: u64,
    estimated_bytes: AtomicU64,
    mutations: Mutex<()>,
}

impl Budget {
    pub(super) fn new(root: &Path, max_bytes: u64) -> io::Result<Self> {
        Ok(Self {
            max_bytes,
            estimated_bytes: AtomicU64::new(measure(root, root, None)?),
            mutations: Mutex::new(()),
        })
    }

    pub(super) fn lock(&self) -> io::Result<MutexGuard<'_, ()>> {
        self.mutations
            .lock()
            .map_err(|_| io::Error::other("cache lock poisoned"))
    }

    pub(super) fn replace(&self, root: &Path, old: u64, new: u64) -> io::Result<()> {
        let size = self
            .estimated_bytes
            .load(Ordering::Relaxed)
            .saturating_sub(old)
            .saturating_add(new);
        self.estimated_bytes.store(size, Ordering::Relaxed);
        if size > self.max_bytes {
            self.evict_lru(root)?;
        }
        Ok(())
    }

    pub(super) fn purge(&self, root: &Path, dir: &Path) -> io::Result<()> {
        let size = measure(root, dir, None)?;
        fs::remove_dir_all(dir)?;
        self.replace(root, size, 0)
    }

    fn evict_lru(&self, root: &Path) -> io::Result<()> {
        let mut files = Vec::new();
        let mut total = measure(root, root, Some(&mut files))?;
        if total > self.max_bytes {
            files.sort_unstable();
            for (_, path, size) in files {
                if total <= self.max_bytes {
                    break;
                }
                remove(root, &path)?;
                total = total.saturating_sub(size);
            }
        }
        self.estimated_bytes.store(total, Ordering::Relaxed);
        Ok(())
    }
}

type Candidate = (SystemTime, PathBuf, u64);

fn measure(
    root: &Path,
    start: &Path,
    mut eviction: Option<&mut Vec<Candidate>>,
) -> io::Result<u64> {
    let mut total = 0u64;
    let mut dirs = vec![start.to_path_buf()];
    let now = SystemTime::now();
    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        for entry in entries {
            let entry = entry?;
            let meta = match entry.metadata() {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                result => result?,
            };
            if meta.is_dir() {
                dirs.push(entry.path());
            } else if meta.is_file() {
                if (dir == root || dir.parent() == Some(root))
                    && entry
                        .file_name()
                        .as_encoded_bytes()
                        .starts_with(CACHE_TMP_PREFIX.as_bytes())
                {
                    if eviction.is_some() && orphaned(&meta, now) {
                        remove(root, &entry.path())?;
                    }
                    continue;
                }
                let size = meta.len();
                total = total.saturating_add(size);
                if let Some(files) = &mut eviction {
                    files.push((meta.modified()?, entry.path(), size));
                }
            }
        }
    }
    Ok(total)
}

fn orphaned(meta: &Metadata, now: SystemTime) -> bool {
    meta.modified()
        .is_ok_and(|mtime| now.duration_since(mtime).is_ok_and(|age| age > ORPHAN_AGE))
}

fn remove(root: &Path, path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    checked_directory(parent, MissingDirectory::Reject)?;
    if checked_file(path)?.is_some() {
        fs::remove_file(path)?;
    }
    for dir in parent.ancestors() {
        if dir == root || fs::remove_dir(dir).is_err() {
            break;
        }
    }
    Ok(())
}
