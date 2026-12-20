use std::collections::HashMap;
use std::collections::hash_map::Entry;

#[cfg(feature = "raw-custody")]
use tv_spec::SafeRelPath;
use tv_spec::{Blake3Digest, CaseManifest, HexDigest64, KeyDomain};

use crate::{VaultError, domain_for_staged_path};

#[derive(Clone, Copy)]
pub(crate) struct RevisionObject<'a> {
    pub(crate) domain: KeyDomain,
    pub(crate) digest: &'a Blake3Digest,
    #[cfg(feature = "raw-custody")]
    pub(crate) path: &'a SafeRelPath,
    #[cfg(feature = "raw-custody")]
    pub(crate) sha256: &'a HexDigest64,
}

pub(crate) fn revision_objects(
    manifest: &CaseManifest,
) -> Result<Vec<RevisionObject<'_>>, VaultError> {
    let hashes = manifest.files_blake3();
    if hashes.is_empty() || hashes.keys().ne(manifest.files_sha256().keys()) {
        return Err(VaultError::Backend(
            "empty or inconsistent manifest file digest sets".into(),
        ));
    }
    let mut objects = Vec::with_capacity(hashes.len());
    let mut seen = HashMap::<_, &HexDigest64>::with_capacity(hashes.len());
    for ((path, digest), sha256) in hashes.iter().zip(manifest.files_sha256().values()) {
        let domain = domain_for_staged_path(path)?;
        match seen.entry((domain, digest)) {
            Entry::Occupied(prior) => {
                if *prior.get() != sha256 {
                    return Err(VaultError::IntegrityMismatch {
                        expected: prior.get().as_str().to_owned(),
                        actual: sha256.as_str().to_owned(),
                    });
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(sha256);
                objects.push(RevisionObject {
                    domain,
                    digest,
                    #[cfg(feature = "raw-custody")]
                    path,
                    #[cfg(feature = "raw-custody")]
                    sha256,
                });
            }
        }
    }
    Ok(objects)
}
