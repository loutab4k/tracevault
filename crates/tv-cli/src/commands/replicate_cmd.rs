mod paths;

use std::path::{Path, PathBuf};

use bytes::Bytes;
use clap::Args;
use serde_json::json;
use tv_index::{IndexError, IndexWriter, SqliteIndex};
use tv_spec::{
    ArtifactState, Blake3Digest, CaseId, CaseManifest, KeyDomain, SecondaryReplicationProof,
    SpecError, TransitionGuards,
};
use tv_vault::{
    OpenDalVault, SanitizedVaultReader, VaultBackend, VaultMeta, domain_for_staged_path,
    object_rel_path, ref_rel_path,
};

use self::paths::{check_entry, prepare_destination, separate_destination};
use super::revision::{indexed_revision, verified_meta, verified_ref};
use super::{CommandResult, failure, invalid_argument, json_output, open_primary};
use crate::paths::VaultPaths;

const META: &str = "vault.meta.json";

#[derive(Debug, Args)]
pub struct ReplicateArgs {
    pub case_id: String,
    #[arg(long)]
    pub revision: Option<u32>,
    #[arg(
        long,
        help = "Separate filesystem vault for the verified ciphertext copy"
    )]
    pub secondary_dir: PathBuf,
    #[arg(long, default_value = "secondary")]
    pub secondary_backend_id: String,
}

async fn ensure_secondary_meta(secondary: &OpenDalVault, primary: &VaultMeta) -> CommandResult<()> {
    secondary
        .put_vault_meta_if_absent(primary)
        .await
        .map_err(failure)?;
    let meta = secondary.get_vault_meta().await.map_err(failure)?;
    if &meta != primary {
        return Err(failure(
            "secondary vault.meta.json format or recipients do not match primary",
        ));
    }
    Ok(())
}

struct Replication<'a> {
    primary: &'a OpenDalVault,
    primary_dir: &'a Path,
    secondary: OpenDalVault,
    secondary_dir: &'a Path,
}

impl Replication<'_> {
    async fn copy_object(&self, domain: KeyDomain, digest: &Blake3Digest) -> CommandResult<bool> {
        let path = object_rel_path(domain, digest);
        check_entry(self.primary_dir, &path)?;
        check_entry(self.secondary_dir, &path)?;
        let bytes = self
            .primary
            .get_object(domain, digest)
            .await
            .map_err(failure)?;
        if bytes.is_empty() {
            return Err(failure("empty ciphertext in primary vault"));
        }
        let expected = blake3::hash(&bytes);
        let size = self
            .secondary
            .head_object(domain, digest)
            .await
            .map_err(failure)?;
        let matches = size == Some(bytes.len() as u64)
            && self
                .secondary
                .get_object(domain, digest)
                .await
                .map_err(failure)?
                == bytes;
        if !matches {
            self.secondary
                .put_object(domain, digest, bytes)
                .await
                .map_err(failure)?;
        }
        let read_back = self
            .secondary
            .get_object(domain, digest)
            .await
            .map_err(failure)?;
        if blake3::hash(&read_back) != expected {
            return Err(failure("secondary object ciphertext mismatch"));
        }
        Ok(matches)
    }

    async fn copy_revision(
        &self,
        manifest: &CaseManifest,
        encrypted_ref: Bytes,
    ) -> CommandResult<(SecondaryReplicationProof, usize)> {
        let mut deduplicated = 0;
        let mut verified = 0;
        for (rel, digest) in manifest.files_blake3() {
            let domain = domain_for_staged_path(rel).map_err(failure)?;
            deduplicated += usize::from(self.copy_object(domain, digest).await?);
            verified += 1;
        }
        let id = manifest.case_id();
        let rev = manifest.revision();
        check_entry(self.secondary_dir, &ref_rel_path(id, rev))?;
        let expected = blake3::hash(&encrypted_ref);
        self.secondary
            .put_ref(id, rev, encrypted_ref)
            .await
            .map_err(failure)?;
        let read_back = self.secondary.get_ref(id, rev).await.map_err(failure)?;
        if blake3::hash(&read_back) != expected {
            return Err(failure("secondary ref ciphertext mismatch"));
        }
        let proof = SecondaryReplicationProof::new(
            id.clone(),
            rev,
            self.primary.backend_id(),
            self.secondary.backend_id(),
            verified,
        )
        .map_err(failure)?;
        Ok((proof, deduplicated))
    }
}

fn report(proof: &SecondaryReplicationProof, deduplicated: usize, as_json: bool) -> CommandResult {
    let copied = proof.verified_objects() - deduplicated;
    if as_json {
        return json_output(&json!({
            "case_id": proof.case_id(),
            "revision": proof.revision(),
            "primary_backend_id": proof.primary_backend_id(),
            "secondary_backend_id": proof.secondary_backend_id(),
            "replicated_objects": copied,
            "deduplicated_objects": deduplicated,
            "verified_objects": proof.verified_objects(),
            "state": ArtifactState::ReplicatedSecondary.as_str(),
        }));
    }
    Ok(format!(
        "Replicated {} rev-{} to {} ({copied} copied, {deduplicated} deduplicated, {} verified)",
        proof.case_id(),
        proof.revision().get(),
        proof.secondary_backend_id(),
        proof.verified_objects()
    ))
}

pub(super) async fn run(paths: &VaultPaths, args: &ReplicateArgs, as_json: bool) -> CommandResult {
    let secondary_id = args.secondary_backend_id.trim();
    if secondary_id.is_empty() || secondary_id == "primary" {
        return Err(invalid_argument(
            "--secondary-backend-id must be nonempty and distinct from primary",
        ));
    }
    let id = CaseId::parse(&args.case_id).map_err(invalid_argument)?;
    let dest = separate_destination(&paths.vault_dir, &args.secondary_dir)?;
    let index = SqliteIndex::open(&paths.index_db).map_err(failure)?;
    let record = indexed_revision(&index, &id, args.revision)?;
    let state = index
        .get_revision_state(&id, record.revision)
        .map_err(failure)?
        .ok_or_else(|| failure("revision missing in index"))?;
    if !matches!(
        state,
        ArtifactState::RestoredVerified | ArtifactState::ReplicatedSecondary
    ) {
        return Err(failure(format!(
            "refusing replication from revision state {}",
            state.as_str()
        )));
    }
    let (primary, keys) = open_primary(paths)?;
    check_entry(&paths.vault_dir, META)?;
    let meta = verified_meta(&primary, &keys).await?;
    check_entry(&paths.vault_dir, &ref_rel_path(&id, record.revision))?;
    let (manifest, encrypted_ref) = verified_ref(&primary, &keys, &record).await?;

    let secondary = OpenDalVault::fs(secondary_id, prepare_destination(&dest)?).map_err(failure)?;
    check_entry(&dest, META)?;
    ensure_secondary_meta(&secondary, &meta).await?;
    let replication = Replication {
        primary: &primary,
        primary_dir: &paths.vault_dir,
        secondary,
        secondary_dir: &dest,
    };
    let (proof, deduplicated) = replication.copy_revision(&manifest, encrypted_ref).await?;
    if state == ArtifactState::RestoredVerified {
        match index.transition_revision_state(
            proof.case_id(),
            proof.revision(),
            ArtifactState::ReplicatedSecondary,
            TransitionGuards {
                link_confidence: manifest.link_confidence(),
                restore_verified: true,
                replicated_secondary: true,
                native_delete_supported: false,
            },
        ) {
            Ok(())
            | Err(IndexError::Spec(SpecError::ForbiddenTransition {
                from: ArtifactState::ReplicatedSecondary,
                to: ArtifactState::ReplicatedSecondary,
            })) => {}
            Err(error) => return Err(failure(error)),
        }
    }
    report(&proof, deduplicated, as_json)
}
