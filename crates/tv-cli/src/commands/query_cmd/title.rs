use bytes::Bytes;
use serde::Deserialize;
use tv_index::{IndexedCaseSummary, ReadOnlySqliteIndex};
use tv_spec::{CaseId, SafeRelPath};
use tv_vault::{
    AgeSanitizedKeyRing, DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedVaultReader,
    open_sanitized_object,
};

use crate::backend::Backend;
use crate::commands::{CommandResult, failure, open_primary, revision::indexed_revision, staging};
use crate::paths::VaultPaths;

#[derive(Deserialize)]
struct Header {
    case_id: CaseId,
    title: String,
}

// Explicit owner-only listing reads one authenticated sanitized field. Never cache restricted data.
#[derive(Default)]
pub(super) struct RestrictedTitles {
    primary: Option<(Backend, AgeSanitizedKeyRing)>,
}

impl RestrictedTitles {
    pub(super) async fn read(
        &mut self,
        paths: &VaultPaths,
        index: &ReadOnlySqliteIndex,
        case: &IndexedCaseSummary,
    ) -> CommandResult {
        let record = indexed_revision(index, &case.case_id, Some(case.latest_revision.get()))?;
        let path = SafeRelPath::parse("distilled/card.json").map_err(failure)?;
        let missing = || failure("restricted case has no authenticated card");
        let body = if staging::verified(record.state) {
            if self.primary.is_none() {
                self.primary = Some(open_primary(paths)?);
            }
            let (vault, keys) = self.primary.as_ref().ok_or_else(missing)?;
            let digest = record.sanitized_objects.get(&path).ok_or_else(missing)?;
            let ciphertext = vault.get_sanitized_object(digest).await.map_err(failure)?;
            open_sanitized_object(digest, &ciphertext, keys, DEFAULT_MAX_DECOMPRESSED_BYTES)
                .map_err(failure)?
        } else {
            let dir = staging::required_directory(paths, &record)?;
            let (manifest, _) = staging::read_manifest(&dir, &record)?;
            let digest = manifest.files_blake3().get(&path).ok_or_else(missing)?;
            let body = staging::read_file(&dir, &path)?;
            if blake3::hash(&body).to_hex().as_str() != digest.as_str() {
                return Err(failure("staged card digest mismatch"));
            }
            Bytes::from(body)
        };
        let header: Header = serde_json::from_slice(&body).map_err(|_| missing())?;
        if header.case_id != case.case_id {
            return Err(failure("restricted card belongs to another case"));
        }
        Ok(header.title)
    }
}
