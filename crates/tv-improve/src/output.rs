use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use tv_index::directory::{MissingDirectory, checked_directory};
use tv_spec::SafeFilename;

use crate::{ImproveError, ProposalDraft};

fn check_target(path: &Path) -> io::Result<()> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(io::Error::other("expected a regular proposal file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn write_atomic(dir: &Path, path: &Path, data: &[u8]) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let timestamp = chrono::Utc::now().timestamp_micros();
    let tmp = dir.join(format!(
        ".proposal-{}-{timestamp}-{seq}.tmp",
        std::process::id()
    ));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&tmp)?;
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        check_target(path)?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn write_proposal_atomic(
    output_dir: &Path,
    draft: &ProposalDraft,
) -> Result<PathBuf, ImproveError> {
    let id = SafeFilename::parse(&draft.proposal_id)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid proposal ID"))?;
    if id.as_str().starts_with('.')
        || !matches!(
            Path::new(id.as_str()).components().next(),
            Some(Component::Normal(_))
        )
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid proposal ID").into());
    }
    let name = format!("{}.md", id.as_str());
    let dir = checked_directory(output_dir, MissingDirectory::CreatePrivate)?;
    let path = dir.join(&name);
    check_target(&path)?;
    write_atomic(&dir, &path, draft.markdown.as_bytes())?;
    Ok(output_dir.join(name))
}
