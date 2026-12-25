use std::collections::BTreeMap;

use serde_json::json;
use tempfile::TempDir;
use tv_export::VaultTrajectoryExporter;
use tv_index::{DistilledRevisionWrite, IndexWriter, IndexedCaseSummary, SqliteIndex};
use tv_spec::{
    ArtifactState, CaseCard, CaseId, CaseManifest, Classification, DataRights, HexDigest64,
    KeyDomain, SafeRelPath, Sensitivity, SnapshotId,
};
use tv_vault::{AgeSanitizedKeyRing, OpenDalVault, VaultBackend, blake3_of, seal_sanitized_object};

pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
type Exporter = VaultTrajectoryExporter<SqliteIndex, OpenDalVault, AgeSanitizedKeyRing>;

pub const OPEN: &str = "case-open";
pub const PRIVATE: &str = "case-private";
pub const NDA: &str = "nda-canary";
pub const SECRET: &str = "secret-canary";

fn example_events(id: &str) -> String {
    let mut event = json!({
        "case_id":id, "seq":1, "span_id":"first", "parent_span_id":null,
        "ts":"2026-12-03T09:00:00Z", "source":"t3", "actor":"user",
        "type":"message", "tool_name":null, "exit_code":null, "tokens":null,
        "duration_ms":null, "content":id, "blob_ref":null
    });
    let first = event.to_string();
    event["seq"] = json!(2);
    event["span_id"] = json!("second");
    event["parent_span_id"] = json!("first");
    event["actor"] = json!("assistant");
    event["tokens"] = json!(42);
    event["reasoning"] = json!(format!("trace {id}"));
    format!("{first}\n{event}\n")
}

pub struct Seed<'a> {
    pub id: &'a str,
    pub rights: DataRights,
    pub sensitivity: Sensitivity,
    pub revision: u32,
    pub verified: bool,
    pub allow_export: bool,
    pub events: String,
    pub what_worked: Vec<String>,
    pub dead_ends: Vec<String>,
    pub outcome: &'a str,
}

impl<'a> Seed<'a> {
    pub fn open(id: &'a str) -> Self {
        Self {
            id,
            rights: DataRights::OwnOpen,
            sensitivity: Sensitivity::Normal,
            revision: 1,
            verified: true,
            allow_export: true,
            events: example_events(id),
            what_worked: vec![format!("use {id}")],
            dead_ends: vec!["retry".into()],
            outcome: "success",
        }
    }
}

pub struct Fixture {
    pub index: SqliteIndex,
    pub vault: OpenDalVault,
    pub keys: AgeSanitizedKeyRing,
}

impl Fixture {
    pub fn empty(dir: &TempDir) -> Result<Self> {
        Ok(Self {
            index: SqliteIndex::open(&dir.path().join("index.sqlite"))?,
            vault: OpenDalVault::memory("exports")?,
            keys: AgeSanitizedKeyRing::generate(),
        })
    }

    pub async fn new(dir: &TempDir) -> Result<Self> {
        let fixture = Self::empty(dir)?;
        for seed in [
            Seed::open(OPEN),
            Seed {
                rights: DataRights::OwnPrivate,
                outcome: "failure",
                ..Seed::open(PRIVATE)
            },
            Seed {
                rights: DataRights::ClientNda,
                sensitivity: Sensitivity::Secret,
                ..Seed::open(NDA)
            },
            Seed {
                sensitivity: Sensitivity::Secret,
                ..Seed::open(SECRET)
            },
        ] {
            fixture.seed(seed).await?;
        }
        Ok(fixture)
    }

    pub async fn seed(&self, seed: Seed<'_>) -> Result {
        let Seed {
            id,
            rights,
            sensitivity,
            revision,
            verified,
            allow_export,
            events,
            what_worked,
            dead_ends,
            outcome,
        } = seed;
        let card: CaseCard = serde_json::from_value(json!({
            "case_id":id, "title":format!("Fix {id}"), "repo_id":id, "stack":[],
            "goal":id, "outcome":outcome,"what_worked":what_worked,
            "dead_ends":dead_ends, "error_tags":["timeout"], "verification_commands":["cargo test"],
            "metrics":{"event_count":events.lines().count(),"tool_calls":0,"duration_sec":1,"models":[]}
        }))?;
        let mut objects = BTreeMap::new();
        let sha = HexDigest64::parse("sha256", "a".repeat(64))?;
        let mut hashes = BTreeMap::new();
        for (path, data) in [
            ("distilled/card.json", serde_json::to_vec(&card)?),
            ("sanitized/events.jsonl", events.into_bytes()),
        ] {
            let digest = if verified {
                let (digest, cipher) = seal_sanitized_object(&data, &self.keys)?;
                self.vault
                    .put_object(KeyDomain::Sanitized, &digest, cipher)
                    .await?;
                digest
            } else {
                blake3_of(&data)?
            };
            objects.insert(SafeRelPath::parse(path)?, digest);
            hashes.insert(SafeRelPath::parse(path)?, sha.clone());
        }
        let manifest: CaseManifest = serde_json::from_value(json!({
            "schema_version":"0.2","case_id":id,"revision":revision,"allow_export":allow_export,"data_rights":rights,
            "sensitivity":sensitivity,"link_confidence":"exact","project":{"repo_id":id},
            "provenance":{"clients":["t3"]}, "signals":{"outcome":outcome,"verification_ran":true,
            "tests_passed":outcome=="success","human_corrections":0,"benchmark_candidate":false},
            "artifacts":[], "files_sha256":hashes,"files_blake3":objects
        }))?;
        let write = DistilledRevisionWrite {
            manifest,
            manifest_sha256: sha,
            card,
            sanitized_excerpt: id.to_owned(),
            created_at: "2026-12-03T09:00:00Z".to_owned(),
            updated_at: "2026-12-03T09:01:00Z".to_owned(),
        };
        self.index.record_distilled_revision(&write)?;
        if verified {
            let proof = tv_spec::RestoreProof::new(
                write.manifest.case_id().clone(),
                write.manifest.revision(),
                SnapshotId::parse("1234abcd")?,
                write.manifest.files_blake3().len().max(1),
            )?;
            self.index.complete_primary_verification(
                write.manifest.case_id(),
                write.manifest.revision(),
                write.manifest.files_blake3(),
                &proof,
                "2026-12-03T09:02:00Z",
            )?;
        }
        Ok(())
    }

    pub fn exporter(self) -> Result<(Exporter, Vec<IndexedCaseSummary>)> {
        let cases = self.index.list_cases(100)?;
        Ok((
            VaultTrajectoryExporter::new(self.index, self.vault, self.keys),
            cases,
        ))
    }
}

pub enum Veto {
    SecretCase,
    SecretRevision,
    SecretOriginal,
    CasePolicy,
    RevisionPolicy,
    MissingProof,
    NotRestored,
}

pub struct SplitIndex {
    pub index: SqliteIndex,
    pub veto: Veto,
}

impl tv_index::IndexReader for SplitIndex {
    fn search_fts(
        &self,
        query: &tv_index::SearchQuery,
    ) -> std::result::Result<Vec<tv_index::SearchHit>, tv_index::IndexError> {
        self.index.search_fts(query)
    }

    fn get_case(
        &self,
        id: &CaseId,
    ) -> std::result::Result<Option<IndexedCaseSummary>, tv_index::IndexError> {
        let mut case = self.index.get_case(id)?;
        if let Some(record) = &mut case {
            match self.veto {
                Veto::SecretCase => {
                    record.classification =
                        Classification::new(DataRights::OwnOpen, Sensitivity::Secret);
                }
                Veto::CasePolicy => record.allow_export = false,
                _ => {}
            }
        }
        Ok(case)
    }

    fn get_revision(
        &self,
        id: &CaseId,
        revision: Option<tv_spec::RevisionNumber>,
    ) -> std::result::Result<Option<tv_index::IndexedRevisionRecord>, tv_index::IndexError> {
        let mut rev = self.index.get_revision(id, revision)?;
        if let Some(record) = &mut rev {
            match self.veto {
                Veto::SecretRevision => {
                    record.classification =
                        Classification::new(DataRights::OwnOpen, Sensitivity::Secret);
                }
                Veto::SecretOriginal => {
                    record.original_classification =
                        Classification::new(DataRights::OwnOpen, Sensitivity::Secret);
                }
                Veto::RevisionPolicy => record.allow_export = false,
                Veto::MissingProof => record.verified_at = None,
                Veto::NotRestored => record.state = ArtifactState::UploadedPrimary,
                _ => {}
            }
        }
        Ok(rev)
    }
}

pub struct EscalatingKeys {
    pub keys: AgeSanitizedKeyRing,
    pub index: SqliteIndex,
    pub id: CaseId,
}

impl tv_vault::SanitizedKeyRing for EscalatingKeys {
    fn encrypt_sanitized(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<bytes::Bytes, tv_vault::VaultError> {
        self.keys.encrypt_sanitized(bytes)
    }

    fn decrypt_sanitized(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<bytes::Bytes, tv_vault::VaultError> {
        let classification = Classification::new(DataRights::OwnOpen, Sensitivity::Secret);
        self.index
            .ratchet_classification(&self.id, classification)
            .map_err(|e| tv_vault::VaultError::Backend(e.to_string()))?;
        self.keys.decrypt_sanitized(bytes)
    }
}
