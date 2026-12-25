use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Transaction, params};
use tv_spec::{
    ArtifactLifecycle, ArtifactState, Blake3Digest, CaseId, Classification, Distilled,
    LinkConfidence, RestoreProof, RestoredVerified, RevisionNumber, SafeRelPath,
    SecondaryReplicationProof, SnapshotId, SpecError, TransitionGuards, UploadedPrimary,
    check_state_transition,
};

use super::{
    SqliteIndex, classification, data_rights_to_str, fts, link_conf_to_str, sensitivity_to_str,
    str_to_link_conf, str_to_state,
};
use crate::schema::EFFECTIVE_POLICY;
use crate::{DistilledRevisionWrite, IndexError, IndexWriter};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Policy {
    class: Classification,
    allow_export: bool,
}

#[derive(Clone, Copy)]
struct ExistingCase {
    latest: u32,
    stored: Policy,
    effective: Policy,
}

impl ExistingCase {
    fn load(tx: &Transaction<'_>, id: &CaseId) -> Result<Option<Self>, IndexError> {
        let sql = format!(
            "SELECT c.latest_revision, c.data_rights, c.sensitivity, c.allow_export, {EFFECTIVE_POLICY}
             FROM cases c LEFT JOIN revisions h ON h.case_id = c.case_id
             WHERE c.case_id = ?1 GROUP BY c.case_id"
        );
        tx.prepare(&sql)?
            .query_and_then([id.as_str()], |row| {
                Ok(Self {
                    latest: row.get(0)?,
                    stored: Policy {
                        class: classification(row, 1)?,
                        allow_export: row.get(3)?,
                    },
                    effective: Policy {
                        class: classification(row, 4)?,
                        allow_export: row.get::<_, Option<bool>>(6)? == Some(true),
                    },
                })
            })?
            .next()
            .transpose()
    }
}

impl Policy {
    fn ratchet(self, incoming: Classification, allow_export: bool) -> Self {
        let class = self.class.ratchet(incoming);
        Self {
            class,
            allow_export: self.allow_export && allow_export && !class.is_vault_only(),
        }
    }

    fn apply(self, tx: &Transaction<'_>, id: &CaseId) -> Result<(), IndexError> {
        let rights = data_rights_to_str(self.class.data_rights());
        let sensitivity = sensitivity_to_str(self.class.sensitivity());
        let restricted = self.class.is_vault_only();
        tx.execute(
            "UPDATE cases SET data_rights = ?1, sensitivity = ?2, allow_export = ?3,
                title = CASE WHEN ?5 THEN '[vault_only]' ELSE title END,
                card_json = CASE WHEN ?5 THEN '{}' ELSE card_json END,
                error_tags_json = CASE WHEN ?5 THEN '[]' ELSE error_tags_json END,
                sanitized_excerpt = CASE WHEN ?5 THEN '' ELSE sanitized_excerpt END,
                parent_session_id = CASE WHEN ?5 THEN NULL ELSE parent_session_id END
             WHERE case_id = ?4",
            params![
                rights,
                sensitivity,
                self.allow_export,
                id.as_str(),
                restricted
            ],
        )?;
        tx.execute(
            "UPDATE revisions SET data_rights = ?1, sensitivity = ?2, allow_export = ?3,
                original_data_rights = COALESCE(original_data_rights, data_rights),
                original_sensitivity = COALESCE(original_sensitivity, sensitivity)
             WHERE case_id = ?4",
            params![rights, sensitivity, self.allow_export, id.as_str()],
        )?;
        if restricted {
            fts::remove_search_data(tx, id)?;
            tx.execute("INSERT INTO pending_purges DEFAULT VALUES", [])?;
        }
        Ok(())
    }
}

fn save_latest(
    tx: &Transaction<'_>,
    write: &DistilledRevisionWrite,
    policy: Policy,
) -> Result<(), IndexError> {
    let manifest = &write.manifest;
    let id = manifest.case_id();
    let (title, card, tags, excerpt, parent_session_id) = if policy.class.is_vault_only() {
        ("[vault_only]", "{}".to_owned(), "[]".to_owned(), "", None)
    } else {
        (
            write.card.title.as_str(),
            serde_json::to_string(&write.card)?,
            serde_json::to_string(&write.card.error_tags)?,
            write.sanitized_excerpt.as_str(),
            manifest.provenance().parent_session_id.as_deref(),
        )
    };
    tx.execute(
        "INSERT INTO cases (case_id, latest_revision, data_rights, sensitivity, allow_export,
            benchmark_candidate, parent_session_id, link_confidence, repo_id, outcome, title,
            created_at, updated_at, card_json, error_tags_json, sanitized_excerpt)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(case_id) DO UPDATE SET
            latest_revision = excluded.latest_revision,
            benchmark_candidate = excluded.benchmark_candidate,
            parent_session_id = excluded.parent_session_id,
            link_confidence = excluded.link_confidence,
            repo_id = excluded.repo_id, outcome = excluded.outcome, title = excluded.title,
            updated_at = excluded.updated_at, card_json = excluded.card_json,
            error_tags_json = excluded.error_tags_json, sanitized_excerpt = excluded.sanitized_excerpt",
        params![
            id.as_str(), manifest.revision().get(), data_rights_to_str(policy.class.data_rights()),
            sensitivity_to_str(policy.class.sensitivity()), policy.allow_export,
            manifest.signals().benchmark_candidate, parent_session_id,
            link_conf_to_str(manifest.link_confidence()), manifest.project().repo_id,
            write.card.outcome, title, write.created_at, write.updated_at, card, tags, excerpt,
        ],
    )?;
    if !policy.class.is_vault_only() {
        fts::remove_search_data(tx, id)?;
        fts::insert_search_data(tx, write)?;
    }
    Ok(())
}

fn insert_revision(
    tx: &Transaction<'_>,
    write: &DistilledRevisionWrite,
    policy: Policy,
) -> Result<(), IndexError> {
    let manifest = &write.manifest;
    let id = manifest.case_id();
    let rev = manifest.revision();
    let sanitized = manifest
        .files_blake3()
        .iter()
        .filter(|(rel, _)| rel.is_agent_readable_layer())
        .collect::<BTreeMap<_, _>>();
    let inserted = tx.execute(
        "INSERT INTO revisions (case_id, revision, data_rights, sensitivity, allow_export,
            original_data_rights, original_sensitivity, link_confidence, state, manifest_sha256,
            sanitized_objects_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'distilled', ?9, ?10, ?11)
         ON CONFLICT(case_id, revision) DO NOTHING",
        params![
            id.as_str(),
            rev.get(),
            data_rights_to_str(policy.class.data_rights()),
            sensitivity_to_str(policy.class.sensitivity()),
            policy.allow_export,
            data_rights_to_str(manifest.data_rights()),
            sensitivity_to_str(manifest.sensitivity()),
            link_conf_to_str(manifest.link_confidence()),
            write.manifest_sha256.as_str(),
            serde_json::to_string(&sanitized)?,
            write.created_at,
        ],
    )?;
    if inserted == 0 {
        return Err(IndexError::ImmutableRevision(format!(
            "{id} {rev} already recorded"
        )));
    }
    let mut stmt = tx.prepare(
        "INSERT INTO artifacts (artifact_id, case_id, revision, source, storage_kind,
            source_path, raw_sha256, size_bytes, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'distilled')",
    )?;
    for art in manifest.artifacts() {
        stmt.execute(params![
            art.artifact_id,
            id.as_str(),
            rev.get(),
            art.source,
            art.storage_kind,
            art.source_path,
            art.raw_sha256.as_str(),
            i64::try_from(art.size_bytes).map_err(|_| IndexError::Storage(
                "artifact size exceeds SQLite integer range".into()
            ))?
        ])?;
    }
    Ok(())
}

struct Revision<'a> {
    id: &'a CaseId,
    number: RevisionNumber,
    state: ArtifactState,
    confidence: LinkConfidence,
    snapshot_id: Option<SnapshotId>,
    sanitized_objects: BTreeMap<SafeRelPath, Blake3Digest>,
}

impl<'a> Revision<'a> {
    fn load(
        tx: &Transaction<'_>,
        id: &'a CaseId,
        number: RevisionNumber,
    ) -> Result<Self, IndexError> {
        let (state, confidence, snapshot_id, sanitized_json): (
            String,
            String,
            Option<String>,
            String,
        ) = tx
            .query_row(
                "SELECT state, link_confidence, snapshot_id, sanitized_objects_json
                 FROM revisions WHERE case_id = ?1 AND revision = ?2",
                params![id.as_str(), number.get()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or_else(|| IndexError::NotFound(format!("{id} {number}")))?;
        Ok(Self {
            id,
            number,
            state: str_to_state(&state)?,
            confidence: str_to_link_conf(&confidence)?,
            snapshot_id: snapshot_id.map(SnapshotId::parse).transpose()?,
            sanitized_objects: serde_json::from_str(&sanitized_json)?,
        })
    }

    fn update_objects(
        &self,
        tx: &Transaction<'_>,
        objects: &BTreeMap<SafeRelPath, Blake3Digest>,
    ) -> Result<(), IndexError> {
        if objects.keys().any(|path| !path.is_agent_readable_layer()) {
            return Err(IndexError::Storage(
                "non-readable layer in sanitized objects".into(),
            ));
        }
        tx.execute(
            "UPDATE revisions SET sanitized_objects_json = ?1 WHERE case_id = ?2 AND revision = ?3",
            params![
                serde_json::to_string(objects)?,
                self.id.as_str(),
                self.number.get()
            ],
        )?;
        Ok(())
    }

    fn record_metadata(
        &self,
        tx: &Transaction<'_>,
        snapshot_id: &SnapshotId,
        verified_at: &str,
    ) -> Result<(), IndexError> {
        tx.execute(
            "UPDATE revisions SET snapshot_id = ?1, verified_at = ?2 WHERE case_id = ?3 AND revision = ?4",
            params![snapshot_id.as_str(), verified_at, self.id.as_str(), self.number.get()],
        )?;
        Ok(())
    }

    fn advance(
        &mut self,
        tx: &Transaction<'_>,
        target: ArtifactState,
        mut guards: TransitionGuards,
    ) -> Result<(), IndexError> {
        if self.confidence == LinkConfidence::Heuristic {
            guards.link_confidence = self.confidence;
        }
        check_state_transition(self.state, target, guards)?;
        let key = params![target.as_str(), self.id.as_str(), self.number.get()];
        tx.execute(
            "UPDATE revisions SET state = ?1 WHERE case_id = ?2 AND revision = ?3",
            key,
        )?;
        tx.execute(
            "UPDATE artifacts SET state = ?1 WHERE case_id = ?2 AND revision = ?3",
            key,
        )?;
        if target.is_verified() {
            tx.execute(
                "UPDATE cases SET latest_verified_revision = MAX(COALESCE(latest_verified_revision, 0), ?2)
                 WHERE case_id = ?1",
                params![self.id.as_str(), self.number.get()],
            )?;
        }
        self.state = target;
        Ok(())
    }

    fn persist_state(
        &mut self,
        tx: &Transaction<'_>,
        target: ArtifactState,
    ) -> Result<(), IndexError> {
        let key = params![target.as_str(), self.id.as_str(), self.number.get()];
        tx.execute(
            "UPDATE revisions SET state = ?1 WHERE case_id = ?2 AND revision = ?3",
            key,
        )?;
        tx.execute(
            "UPDATE artifacts SET state = ?1 WHERE case_id = ?2 AND revision = ?3",
            key,
        )?;
        if target.is_verified() {
            tx.execute(
                "UPDATE cases SET latest_verified_revision = MAX(COALESCE(latest_verified_revision, 0), ?2)
                 WHERE case_id = ?1",
                params![self.id.as_str(), self.number.get()],
            )?;
        }
        self.state = target;
        Ok(())
    }
}

impl SqliteIndex {
    pub fn update_sanitized_objects(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        objects: &BTreeMap<SafeRelPath, Blake3Digest>,
    ) -> Result<(), IndexError> {
        self.write(|tx| Revision::load(tx, case_id, revision)?.update_objects(tx, objects))
    }

    pub fn record_verification_metadata(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        snapshot_id: &SnapshotId,
        verified_at: &str,
    ) -> Result<(), IndexError> {
        self.write(|tx| {
            Revision::load(tx, case_id, revision)?.record_metadata(tx, snapshot_id, verified_at)
        })
    }

    /// Call after verifying the restored bytes using a bound `RestoreProof`.
    /// Advances via `ArtifactLifecycle<S>`; retries preserve completed verification/replication
    /// and refuse conflicting digests or snapshot IDs.
    pub fn complete_primary_verification(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        sanitized_objects: &BTreeMap<SafeRelPath, Blake3Digest>,
        proof: &RestoreProof,
        verified_at: &str,
    ) -> Result<(), IndexError> {
        if proof.case_id() != case_id || proof.revision() != revision {
            return Err(SpecError::ProofMismatch(
                "restore proof (case_id, revision) does not match target revision",
            )
            .into());
        }
        self.write(|tx| {
            let mut rev = Revision::load(tx, case_id, revision)?;
            match rev.state {
                ArtifactState::Distilled => {
                    rev.update_objects(tx, sanitized_objects)?;
                    let uploaded = ArtifactLifecycle::<Distilled>::resume(
                        rev.state,
                        rev.id.as_str(),
                        rev.id.clone(),
                        rev.number,
                    )?
                    .upload_primary(proof.snapshot_id());
                    rev.persist_state(tx, ArtifactState::UploadedPrimary)?;
                    let verified = uploaded.verify_restore(proof)?;
                    rev.persist_state(tx, verified.state())?;
                    rev.record_metadata(tx, proof.snapshot_id(), verified_at)
                }
                ArtifactState::UploadedPrimary => {
                    rev.update_objects(tx, sanitized_objects)?;
                    let verified = ArtifactLifecycle::<UploadedPrimary>::resume(
                        rev.state,
                        rev.id.as_str(),
                        rev.id.clone(),
                        rev.number,
                    )?
                    .verify_restore(proof)?;
                    rev.persist_state(tx, verified.state())?;
                    rev.record_metadata(tx, proof.snapshot_id(), verified_at)
                }
                ArtifactState::RestoredVerified | ArtifactState::ReplicatedSecondary => {
                    if let Some(existing_snap) = &rev.snapshot_id
                        && existing_snap != proof.snapshot_id()
                    {
                        return Err(IndexError::ImmutableRevision(
                            "verified revision snapshot_id mismatch".into(),
                        ));
                    }
                    if !rev.sanitized_objects.is_empty()
                        && &rev.sanitized_objects != sanitized_objects
                    {
                        return Err(IndexError::ImmutableRevision(
                            "verified revision sanitized_objects mismatch".into(),
                        ));
                    }
                    if rev.sanitized_objects.is_empty() && !sanitized_objects.is_empty() {
                        rev.update_objects(tx, sanitized_objects)?;
                    }
                    if rev.snapshot_id.is_none() {
                        rev.record_metadata(tx, proof.snapshot_id(), verified_at)?;
                    }
                    Ok(())
                }
                from => Err(SpecError::ForbiddenTransition {
                    from,
                    to: ArtifactState::RestoredVerified,
                }
                .into()),
            }
        })
    }

    /// Advance a verified revision to `ReplicatedSecondary` using a bound proof.
    /// Re-applying a matching proof on an already-replicated revision is idempotent.
    pub fn complete_secondary_replication(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        proof: &SecondaryReplicationProof,
    ) -> Result<(), IndexError> {
        if proof.case_id() != case_id || proof.revision() != revision {
            return Err(SpecError::ProofMismatch(
                "secondary replication proof (case_id, revision) does not match target revision",
            )
            .into());
        }
        self.write(|tx| {
            let mut rev = Revision::load(tx, case_id, revision)?;
            match rev.state {
                ArtifactState::RestoredVerified => {
                    let replicated = ArtifactLifecycle::<RestoredVerified>::resume(
                        rev.state,
                        rev.id.as_str(),
                        rev.id.clone(),
                        rev.number,
                    )?
                    .replicate_secondary(proof)?;
                    rev.persist_state(tx, replicated.state())
                }
                ArtifactState::ReplicatedSecondary => Ok(()),
                from => Err(SpecError::ForbiddenTransition {
                    from,
                    to: ArtifactState::ReplicatedSecondary,
                }
                .into()),
            }
        })
    }

    fn update_policy(
        &self,
        id: &CaseId,
        class: Classification,
        allow_export: bool,
        write: Option<&DistilledRevisionWrite>,
    ) -> Result<Classification, IndexError> {
        let (effective, purged) = self.write(|tx| {
            let previous = ExistingCase::load(tx, id)?;
            let policy = if let Some(prior) = previous {
                let next = prior.effective.ratchet(class, allow_export);
                if prior.stored != next {
                    next.apply(tx, id)?;
                }
                next
            } else if write.is_some() {
                Policy {
                    class,
                    allow_export: allow_export && !class.is_vault_only(),
                }
            } else {
                return Err(IndexError::NotFound(id.to_string()));
            };
            if let Some(record) = write {
                if previous.is_none_or(|prior| record.manifest.revision().get() > prior.latest) {
                    save_latest(tx, record, policy)?;
                }
                insert_revision(tx, record, policy)?;
            }
            let purged = policy.class.is_vault_only()
                && previous.is_some_and(|prior| prior.stored != policy || write.is_none());
            Ok((policy.class, purged))
        })?;
        if purged {
            super::checkpoint_purge(&*self.lock_conn()?, false)?;
        }
        Ok(effective)
    }
}

impl IndexWriter for SqliteIndex {
    fn record_distilled_revision(
        &self,
        write: &DistilledRevisionWrite,
    ) -> Result<Classification, IndexError> {
        let manifest = &write.manifest;
        self.update_policy(
            manifest.case_id(),
            manifest.classification(),
            manifest.allow_export(),
            Some(write),
        )
    }

    fn ratchet_classification(
        &self,
        case_id: &CaseId,
        incoming: Classification,
    ) -> Result<Classification, IndexError> {
        self.update_policy(case_id, incoming, true, None)
    }

    fn transition_revision_state(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        target: ArtifactState,
        guards: TransitionGuards,
    ) -> Result<(), IndexError> {
        match target {
            ArtifactState::RestoredVerified => {
                return Err(SpecError::MissingProof {
                    target,
                    requirement: "use complete_primary_verification with a bound RestoreProof",
                }
                .into());
            }
            ArtifactState::ReplicatedSecondary => {
                return Err(SpecError::MissingProof {
                    target,
                    requirement: "use complete_secondary_replication with a bound SecondaryReplicationProof",
                }
                .into());
            }
            _ => {}
        }
        self.write(|tx| Revision::load(tx, case_id, revision)?.advance(tx, target, guards))
    }
}
