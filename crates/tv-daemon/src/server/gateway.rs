use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use bytes::Bytes;
use rmcp::{
    ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, ErrorData, ListToolsResult,
        PaginatedRequestParams, ServerConfig,
    },
    service::{RequestContext, RoleServer},
};
use tokio::runtime::Handle;
use tv_gateway::{AgentReadGateway, GatewayDeps, TraceVaultMcpServer};
use tv_index::{
    DEFAULT_CACHE_MAX_BYTES, IndexError, IndexReader, IndexedCaseSummary, IndexedRevisionRecord,
    ReadOnlySqliteIndex, SearchHit, SearchQuery, SecureCache,
};
use tv_spec::{CaseId, RevisionNumber};
use tv_vault::{AgeSanitizedKeyRing, LocalFsVault, SanitizedKeyRing, VaultError};

use crate::{DaemonError, OpaqueCasStore, paths::checked_file};

use super::BlockingPool;

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_owned();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

fn checked_sidecar(path: &Path, suffix: &str) -> Result<Option<std::fs::Metadata>, IndexError> {
    checked_file(&sidecar_path(path, suffix))
        .map_err(|_| IndexError::Storage("invalid index journal".into()))
}

#[derive(Debug, PartialEq, Eq)]
struct WalStamp {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    len: u64,
    modified: SystemTime,
}

fn wal_stamp(path: &Path) -> Result<Option<WalStamp>, IndexError> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let Some(meta) = checked_sidecar(path, "-wal")? else {
        return Ok(None);
    };
    // An empty 0-byte WAL has zero committed frames; SQLite creates and removes it on read-only
    // open/close without mutating the database.
    if meta.len() == 0 {
        return Ok(None);
    }
    Ok(Some(WalStamp {
        #[cfg(unix)]
        device: meta.dev(),
        #[cfg(unix)]
        inode: meta.ino(),
        len: meta.len(),
        modified: meta.modified()?,
    }))
}

#[derive(Debug, PartialEq, Eq)]
struct FileStamp {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    len: u64,
    modified: SystemTime,
    wal: Option<WalStamp>,
}

impl FileStamp {
    fn read(path: &Path) -> Result<Self, IndexError> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let meta = checked_file(path)
            .map_err(|_| IndexError::Storage("invalid index path".into()))?
            .ok_or_else(|| IndexError::Storage("index missing".into()))?;
        let _ = checked_sidecar(path, "-shm")?;
        let wal = wal_stamp(path)?;
        Ok(Self {
            #[cfg(unix)]
            device: meta.dev(),
            #[cfg(unix)]
            inode: meta.ino(),
            len: meta.len(),
            modified: meta.modified()?,
            wal,
        })
    }

    #[cfg(unix)]
    fn dev_ino(&self) -> (u64, u64) {
        (self.device, self.inode)
    }

    fn verify(&self, path: &Path) -> Result<(), IndexError> {
        if *self != Self::read(path)? {
            return Err(IndexError::Storage("index changed during read".into()));
        }
        Ok(())
    }
}

#[cfg(unix)]
#[derive(Debug)]
struct Snapshot {
    stamp: FileStamp,
    index: ReadOnlySqliteIndex,
}

#[cfg(unix)]
impl Snapshot {
    fn open(path: &Path, stamp: &FileStamp) -> Result<Self, IndexError> {
        let index = ReadOnlySqliteIndex::open(path)?;
        let opened = FileStamp::read(path)?;
        if opened != *stamp {
            return Err(IndexError::Storage("index changed during read".into()));
        }
        Ok(Self {
            stamp: opened,
            index,
        })
    }
}

#[derive(Debug)]
struct ReloadingIndex {
    path: PathBuf,
    #[cfg(unix)]
    snapshot: Mutex<Snapshot>,
    #[cfg(not(unix))]
    guard: Mutex<()>,
}

impl ReloadingIndex {
    fn new(path: &Path) -> Result<Self, IndexError> {
        let stamp = FileStamp::read(path)?;
        #[cfg(unix)]
        {
            let snapshot = Snapshot::open(path, &stamp)?;
            Ok(Self {
                path: path.into(),
                snapshot: Mutex::new(snapshot),
            })
        }
        #[cfg(not(unix))]
        {
            let index = ReadOnlySqliteIndex::open(path)?;
            stamp.verify(path)?;
            drop(index);
            Ok(Self {
                path: path.into(),
                guard: Mutex::new(()),
            })
        }
    }

    fn read<T>(
        &self,
        query: impl FnOnce(&ReadOnlySqliteIndex) -> Result<T, IndexError>,
    ) -> Result<T, IndexError> {
        #[cfg(unix)]
        {
            let mut current = self
                .snapshot
                .lock()
                .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
            let stamp = FileStamp::read(&self.path)?;
            if stamp != current.stamp {
                if stamp.dev_ino() != current.stamp.dev_ino() {
                    self.reject_old_journals()?;
                }
                *current = Snapshot::open(&self.path, &stamp)?;
            }
            let value = query(&current.index)?;
            current.stamp.verify(&self.path)?;
            Ok(value)
        }
        #[cfg(not(unix))]
        {
            let _lock = self
                .guard
                .lock()
                .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
            let stamp = FileStamp::read(&self.path)?;
            let index = ReadOnlySqliteIndex::open(&self.path)?;
            stamp.verify(&self.path)?;
            let value = query(&index)?;
            drop(index);
            stamp.verify(&self.path)?;
            Ok(value)
        }
    }

    #[cfg(unix)]
    fn reject_old_journals(&self) -> Result<(), IndexError> {
        // SQLite locates journals by name. An old WAL must never overlay a new inode.
        for suffix in ["-wal", "-journal"] {
            let path = sidecar_path(&self.path, suffix);
            let meta = checked_file(&path)
                .map_err(|_| IndexError::Storage("invalid index journal".into()))?;
            if meta.is_some_and(|meta| meta.len() != 0) {
                return Err(IndexError::Storage(
                    "index replacement requires a standalone snapshot".into(),
                ));
            }
        }
        Ok(())
    }
}

impl IndexReader for ReloadingIndex {
    fn search_fts(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError> {
        self.read(|index| index.search_fts(query))
    }

    fn get_case(&self, id: &CaseId) -> Result<Option<IndexedCaseSummary>, IndexError> {
        self.read(|index| index.get_case(id))
    }

    fn get_revision(
        &self,
        id: &CaseId,
        rev: Option<RevisionNumber>,
    ) -> Result<Option<IndexedRevisionRecord>, IndexError> {
        self.read(|index| index.get_revision(id, rev))
    }
}

#[derive(Debug)]
struct SharedKeys(Arc<AgeSanitizedKeyRing>);

impl SanitizedKeyRing for SharedKeys {
    fn recipient_string(&self) -> String {
        self.0.recipient_string()
    }

    fn encrypt_sanitized(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.encrypt_sanitized(plaintext)
    }

    fn decrypt_sanitized(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.decrypt_sanitized(ciphertext)
    }

    fn encrypt_sanitized_zstd(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.encrypt_sanitized_zstd(plaintext)
    }

    fn decrypt_sanitized_zstd(&self, ciphertext: &[u8], limit: u64) -> Result<Bytes, VaultError> {
        self.0.decrypt_sanitized_zstd(ciphertext, limit)
    }
}

type Reader = AgentReadGateway<ReloadingIndex, LocalFsVault, SharedKeys>;

#[derive(Debug, Clone)]
pub(super) struct Gateway {
    reader: Arc<Reader>,
    jobs: BlockingPool,
}

impl Gateway {
    pub(super) fn open(
        store: &OpaqueCasStore,
        keys: Arc<AgeSanitizedKeyRing>,
        index: &Path,
        cache: PathBuf,
        jobs: BlockingPool,
    ) -> Result<Self, DaemonError> {
        let deps = GatewayDeps {
            index: ReloadingIndex::new(index)?,
            vault: store.vault.clone(),
            key_ring: SharedKeys(keys),
        };
        let cache = SecureCache::new(cache, DEFAULT_CACHE_MAX_BYTES)?;
        Ok(Self {
            reader: Arc::new(AgentReadGateway::new(deps, cache)),
            jobs,
        })
    }

    fn server(&self) -> TraceVaultMcpServer<Reader> {
        TraceVaultMcpServer::new(Arc::clone(&self.reader))
    }
}

fn read_error() -> ErrorData {
    ErrorData::internal_error("gateway read failed", None)
}

impl ServerHandler for Gateway {
    fn get_info(&self) -> ServerConfig {
        self.server().get_info()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        self.server().list_tools(request, context).await
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        // MCP can return an SSE response before the synchronous search or decryption finishes.
        let gateway = self.clone();
        let runtime = Handle::current();
        self.jobs
            .run(move || {
                let path = &gateway.reader.index().path;
                let stamp = FileStamp::read(path).map_err(|_| read_error())?;
                let result = runtime.block_on(gateway.server().call_tool(request, context))?;
                stamp.verify(path).map_err(|_| read_error())?;
                Ok(result)
            })
            .await
            .map_err(|_| read_error())?
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{FileStamp, sidecar_path};

    #[test]
    fn file_stamp_tracks_wal_sidecar_changes() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let index = dir.path().join("index.sqlite");
        fs::write(&index, b"main")?;
        let wal = sidecar_path(&index, "-wal");

        let without_wal = FileStamp::read(&index)?;
        assert_eq!(without_wal.wal, None);
        without_wal.verify(&index)?;

        fs::write(&wal, b"")?;
        let empty_wal = FileStamp::read(&index)?;
        assert_eq!(empty_wal.wal, None);
        assert_eq!(without_wal, empty_wal);
        without_wal.verify(&index)?;

        fs::write(&wal, b"frame1")?;
        let with_wal = FileStamp::read(&index)?;
        #[cfg(unix)]
        assert_eq!(with_wal.dev_ino(), without_wal.dev_ino());
        assert_eq!(with_wal.wal.as_ref().map(|w| w.len), Some(6));
        assert_ne!(without_wal, with_wal);
        assert!(without_wal.verify(&index).is_err());

        fs::write(&wal, b"frame1frame2")?;
        let grown_wal = FileStamp::read(&index)?;
        assert_eq!(grown_wal.wal.as_ref().map(|w| w.len), Some(12));
        assert_ne!(with_wal, grown_wal);

        fs::write(&wal, b"")?;
        let truncated_wal = FileStamp::read(&index)?;
        assert_eq!(truncated_wal.wal, None);
        assert_ne!(grown_wal, truncated_wal);

        fs::remove_file(&wal)?;
        let cleared_wal = FileStamp::read(&index)?;
        assert_eq!(cleared_wal.wal, None);
        assert_ne!(grown_wal, cleared_wal);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn file_stamp_rejects_symlinked_wal_and_shm_sidecars() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = TempDir::new()?;
        let index = dir.path().join("index.sqlite");
        let target = dir.path().join("outside");
        fs::write(&index, b"main")?;
        fs::write(&target, b"")?;

        let shm = sidecar_path(&index, "-shm");
        std::os::unix::fs::symlink(&target, &shm)?;
        assert!(FileStamp::read(&index).is_err());
        fs::remove_file(&shm)?;

        let wal = sidecar_path(&index, "-wal");
        std::os::unix::fs::symlink(&target, &wal)?;
        assert!(FileStamp::read(&index).is_err());
        Ok(())
    }
}
