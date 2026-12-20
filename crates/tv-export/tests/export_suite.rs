use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use arrow_array::{Array, StringArray, UInt32Array, UInt64Array};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use serde_json::{Value, json};
use tempfile::TempDir;
use tv_export::{
    ExportError, ExportFilter, ExportFormat, ExportRequest, TrajectoryExporter,
    VaultTrajectoryExporter,
};
use tv_index::{DistilledRevisionWrite, IndexWriter, IndexedCaseSummary, SqliteIndex};
use tv_spec::{
    CaseCard, CaseId, CaseManifest, DataRights, HexDigest64, KeyDomain, SafeRelPath, Sensitivity,
};
use tv_vault::{AgeSanitizedKeyRing, OpenDalVault, VaultBackend, seal_sanitized_object};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
type Exporter = VaultTrajectoryExporter<SqliteIndex, OpenDalVault, AgeSanitizedKeyRing>;

const OPEN: &str = "case-open";
const PRIVATE: &str = "case-private";
const NDA: &str = "nda-canary";
const SECRET: &str = "secret-canary";

fn enabled() -> ExportFilter {
    ExportFilter {
        policy_allow_export: true,
        ..ExportFilter::default()
    }
}

fn request(dir: &TempDir, format: ExportFormat) -> ExportRequest {
    ExportRequest {
        format,
        output_path: dir.path().join("export"),
        allowed_rights: vec![DataRights::OwnOpen, DataRights::OwnPrivate],
    }
}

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

struct Fixture {
    index: SqliteIndex,
    vault: OpenDalVault,
    keys: AgeSanitizedKeyRing,
}

impl Fixture {
    async fn new(dir: &TempDir) -> Result<Self> {
        let fixture = Self {
            index: SqliteIndex::open(&dir.path().join("index.sqlite"))?,
            vault: OpenDalVault::memory("exports")?,
            keys: AgeSanitizedKeyRing::generate(),
        };
        for (id, rights, sensitivity) in [
            (OPEN, DataRights::OwnOpen, Sensitivity::Normal),
            (PRIVATE, DataRights::OwnPrivate, Sensitivity::Normal),
            (NDA, DataRights::ClientNda, Sensitivity::Secret),
            (SECRET, DataRights::OwnOpen, Sensitivity::Secret),
        ] {
            fixture
                .seed(id, rights, sensitivity, example_events(id))
                .await?;
        }
        Ok(fixture)
    }

    async fn seed(
        &self,
        id: &str,
        rights: DataRights,
        sensitivity: Sensitivity,
        events: String,
    ) -> Result {
        let outcome = if id == PRIVATE { "failure" } else { "success" };
        let card: CaseCard = serde_json::from_value(json!({
            "case_id":id, "title":format!("Fix {id}"), "repo_id":id, "stack":[],
            "goal":id, "outcome":outcome,"what_worked":[format!("use {id}")],
            "dead_ends":["retry"], "error_tags":["timeout"], "verification_commands":["cargo test"],
            "metrics":{"event_count":events.lines().count(),"tool_calls":0,"duration_sec":1,"models":[]}
        }))?;
        let mut objects = BTreeMap::new();
        let sha = HexDigest64::parse("sha256", "a".repeat(64))?;
        let mut hashes = BTreeMap::new();
        for (path, data) in [
            ("distilled/card.json", serde_json::to_vec(&card)?),
            ("sanitized/events.jsonl", events.into_bytes()),
        ] {
            let (digest, cipher) = seal_sanitized_object(&data, &self.keys)?;
            self.vault
                .put_object(KeyDomain::Sanitized, &digest, cipher)
                .await?;
            objects.insert(SafeRelPath::parse(path)?, digest);
            hashes.insert(SafeRelPath::parse(path)?, sha.clone());
        }
        let manifest: CaseManifest = serde_json::from_value(json!({
            "schema_version":"0.2","case_id":id,"revision":1,"data_rights":rights,
            "sensitivity":sensitivity,"link_confidence":"exact","project":{"repo_id":id},
            "provenance":{"clients":["t3"]}, "signals":{"outcome":outcome,"verification_ran":true,
            "tests_passed":outcome=="success","human_corrections":0,"benchmark_candidate":false},
            "artifacts":[], "files_sha256":hashes,"files_blake3":objects
        }))?;
        self.index
            .record_distilled_revision(&DistilledRevisionWrite {
                manifest,
                manifest_sha256: sha,
                card,
                sanitized_excerpt: id.to_owned(),
                created_at: "2026-12-03T09:00:00Z".to_owned(),
                updated_at: "2026-12-03T09:01:00Z".to_owned(),
            })?;
        Ok(())
    }

    fn exporter(self) -> Result<(Exporter, Vec<IndexedCaseSummary>)> {
        let cases = self.index.list_cases(100)?;
        Ok((
            VaultTrajectoryExporter::new(self.index, self.vault, self.keys),
            cases,
        ))
    }
}

#[tokio::test]
async fn refuses_invalid_rights_and_disabled_policy_before_io() -> Result {
    let dir = TempDir::new()?;
    let (exporter, cases) = Fixture::new(&dir).await?.exporter()?;
    let mut req = request(&dir, ExportFormat::AtifJson);
    req.output_path = dir.path().join("missing/export");
    assert!(matches!(
        exporter.export(&req).await,
        Err(ExportError::RightsViolation)
    ));
    req.allowed_rights.push(DataRights::ClientNda);
    assert!(matches!(
        exporter.export_filtered(&req, &cases, &enabled()).await,
        Err(ExportError::RightsViolation)
    ));
    req.allowed_rights.clear();
    assert!(matches!(
        exporter
            .export_filtered(&req, &cases, &ExportFilter::default())
            .await,
        Err(ExportError::EmptyRightsFilter)
    ));
    assert!(!req.output_path.exists());
    Ok(())
}

#[tokio::test]
async fn explicit_denials_cannot_be_hidden_by_limit_or_metadata_filters() -> Result {
    let dir = TempDir::new()?;
    let (exporter, cases) = Fixture::new(&dir).await?.exporter()?;
    let mut req = request(&dir, ExportFormat::SftJsonl);
    req.allowed_rights = vec![DataRights::OwnOpen];
    for id in [NDA, SECRET, PRIVATE] {
        let filter = ExportFilter {
            case_ids: vec![CaseId::parse(OPEN)?, CaseId::parse(id)?],
            repo_id: Some(OPEN.into()),
            limit: Some(1),
            ..enabled()
        };
        assert!(matches!(
            exporter.export_filtered(&req, &cases, &filter).await,
            Err(ExportError::RightsViolation)
        ));
        assert!(!req.output_path.exists());
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn refuses_dangling_output_link_and_linked_parent() -> Result {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new()?;
    let (exporter, cases) = Fixture::new(&dir).await?.exporter()?;
    let mut req = request(&dir, ExportFormat::Parquet);
    let target = dir.path().join("target");
    symlink(&target, &req.output_path)?;
    assert!(
        exporter
            .export_filtered(&req, &cases, &enabled())
            .await
            .is_err()
    );
    assert!(req.output_path.is_symlink());
    assert!(!target.exists());
    let link = dir.path().join("linked");
    symlink(dir.path(), &link)?;
    req.output_path = link.join("target");
    assert!(
        exporter
            .export_filtered(&req, &cases, &enabled())
            .await
            .is_err()
    );
    assert!(!target.exists());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn refuses_intermediate_symlink_to_a_separate_directory() -> Result {
    let dir = TempDir::new()?;
    let external = TempDir::new()?;
    fs::create_dir(external.path().join("sub"))?;
    std::os::unix::fs::symlink(external.path(), dir.path().join("link"))?;
    let (exporter, cases) = Fixture::new(&dir).await?.exporter()?;
    let mut req = request(&dir, ExportFormat::SftJsonl);
    req.output_path = dir.path().join("link/sub/out.jsonl");
    let result = exporter.export_filtered(&req, &cases, &enabled()).await;
    assert!(matches!(result, Err(ExportError::Io(_))));
    assert_eq!(fs::read_dir(external.path().join("sub"))?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn rejects_empty_output_before_reading_the_vault() -> Result {
    let dir = TempDir::new()?;
    let mut fixture = Fixture::new(&dir).await?;
    fixture.vault = OpenDalVault::memory("missing-objects")?;
    let (exporter, cases) = fixture.exporter()?;
    let mut req = request(&dir, ExportFormat::SftJsonl);
    req.output_path.clear();
    let result = exporter.export_filtered(&req, &cases, &enabled()).await;
    assert!(matches!(result, Err(ExportError::Io(_))));
    Ok(())
}

#[tokio::test]
async fn refuses_parent_components_even_when_the_parent_exists() -> Result {
    let dir = TempDir::new()?;
    fs::create_dir(dir.path().join("real"))?;
    let (exporter, cases) = Fixture::new(&dir).await?.exporter()?;
    let mut req = request(&dir, ExportFormat::SftJsonl);
    req.output_path = dir.path().join("real/../out.jsonl");
    let result = exporter.export_filtered(&req, &cases, &enabled()).await;
    assert!(matches!(result, Err(ExportError::Io(_))));
    assert!(!dir.path().join("out.jsonl").exists());
    Ok(())
}

#[tokio::test]
async fn parquet_round_trips_zero_selected_cases_and_a_case_without_events() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    fixture
        .seed(
            "no-events",
            DataRights::OwnOpen,
            Sensitivity::Normal,
            String::new(),
        )
        .await?;
    let (exporter, cases) = fixture.exporter()?;
    let empty_selection = ExportFilter {
        limit: Some(0),
        ..enabled()
    };
    let no_events = ExportFilter {
        case_ids: vec![CaseId::parse("no-events")?],
        ..enabled()
    };
    for (filter, count) in [(empty_selection, 0), (no_events, 1)] {
        let mut req = request(&dir, ExportFormat::Parquet);
        req.output_path = dir.path().join(format!("empty-{count}.parquet"));
        let report = exporter.export_filtered(&req, &cases, &filter).await?;
        assert_eq!((report.exported_cases, report.exported_events), (count, 0));
        let builder = ParquetRecordBatchReaderBuilder::try_new(fs::File::open(&req.output_path)?)?;
        assert_eq!(builder.metadata().file_metadata().num_rows(), 0);
        assert_eq!(builder.schema().fields().len(), 20);
        for batch in builder.build()? {
            assert_eq!(batch?.num_rows(), 0);
        }
    }
    Ok(())
}

fn check_parquet(path: &Path) -> Result {
    let builder = ParquetRecordBatchReaderBuilder::try_new(fs::File::open(path)?)?;
    assert_eq!(builder.metadata().file_metadata().num_rows(), 4);
    let fields = builder.schema().fields();
    let names = fields.iter().map(|f| f.name().as_str()).collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            "case_id",
            "revision",
            "data_rights",
            "repo_id",
            "outcome",
            "title",
            "seq",
            "span_id",
            "parent_span_id",
            "ts",
            "source",
            "actor",
            "event_type",
            "tool_name",
            "exit_code",
            "tokens",
            "duration_ms",
            "content",
            "reasoning",
            "blob_ref"
        ]
    );
    for group in builder.metadata().row_groups() {
        for column in group.columns() {
            assert!(matches!(
                column.compression(),
                parquet::basic::Compression::ZSTD(_)
            ));
        }
    }
    let mut ids = Vec::new();
    for batch in builder.build()? {
        let batch = batch?;
        let strings = |n: usize| {
            batch
                .column(n)
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or("missing string column")
        };
        let revisions = batch
            .column(1)
            .as_any()
            .downcast_ref::<UInt32Array>()
            .ok_or("revision")?;
        let sequences = batch
            .column(6)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .ok_or("seq")?;
        for col in batch.columns() {
            if let Some(text) = col.as_any().downcast_ref::<StringArray>() {
                for value in text.iter().flatten() {
                    assert!(!value.contains(SECRET) && !value.contains(NDA));
                }
            }
        }
        for row in 0..batch.num_rows() {
            let id = strings(0)?.value(row);
            ids.push(id.to_owned());
            assert_eq!(revisions.value(row), 1);
            assert_eq!(
                strings(2)?.value(row),
                if id == OPEN {
                    "own_open"
                } else {
                    "own_private"
                }
            );
            assert_eq!(strings(10)?.value(row), "t3");
            assert_eq!(strings(17)?.value(row), id);
            if sequences.value(row) == 1 {
                assert!(strings(18)?.is_null(row));
                assert_eq!(strings(11)?.value(row), "user");
            } else {
                assert_eq!(sequences.value(row), 2);
                assert_eq!(strings(8)?.value(row), "first");
                assert_eq!(strings(18)?.value(row), format!("trace {id}"));
            }
        }
    }
    ids.sort();
    assert_eq!(ids, [OPEN, OPEN, PRIVATE, PRIVATE]);
    Ok(())
}

fn check_json(path: &Path, format: ExportFormat) -> Result {
    let text = fs::read_to_string(path)?;
    assert!(!text.contains(NDA) && !text.contains(SECRET));
    let mut rows: Vec<Value> = if format == ExportFormat::AtifJson {
        serde_json::from_str(&text)?
    } else {
        text.lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<_, _>>()?
    };
    assert_eq!(rows.len(), 2);
    let key = if format == ExportFormat::SweBench {
        "instance_id"
    } else {
        "case_id"
    };
    rows.sort_by(|a, b| a[key].as_str().cmp(&b[key].as_str()));
    assert_eq!(rows[0][key], OPEN);
    assert_eq!(rows[1][key], PRIVATE);
    let row = &rows[0];
    match format {
        ExportFormat::AtifJson => {
            assert_eq!(row["steps"][1]["reasoning"], "trace case-open");
            assert_eq!(row["steps"][1]["step_id"], 2);
            assert_eq!(row["steps"][1]["role"], "assistant");
            assert_eq!(row["data_rights"], "own_open");
        }
        ExportFormat::SftJsonl => {
            assert_eq!(
                row["messages"],
                json!([
                    {"role":"user","content":OPEN},
                    {"role":"assistant","content":OPEN,"reasoning":"trace case-open"}
                ])
            );
        }
        ExportFormat::DpoJsonl => {
            assert_eq!(row["prompt"], OPEN);
            assert_eq!(row["chosen"], "use case-open");
            assert_eq!(row["rejected"], "retry");
        }
        ExportFormat::RlvrJsonl => {
            assert_eq!(row["reward"], 1.0);
            assert_eq!(rows[1]["reward"], 0.0);
            assert_eq!(row["verification_commands"], json!(["cargo test"]));
            assert_eq!(row["steps"][0]["content"], OPEN);
        }
        ExportFormat::SweBench => {
            assert_eq!(row["problem_statement"], OPEN);
            assert_eq!(row["repo"], OPEN);
            assert_eq!(row["patch_hints"], json!(["use case-open"]));
            assert_eq!(row["error_tags"], json!(["timeout"]));
        }
        ExportFormat::Parquet => return Err("unexpected Parquet".into()),
    }
    Ok(())
}

#[tokio::test]
async fn all_formats_only_include_eligible_cases() -> Result {
    let dir = TempDir::new()?;
    let (exporter, mut cases) = Fixture::new(&dir).await?.exporter()?;
    for case in &mut cases {
        case.classification = tv_spec::Classification::default();
    }
    for format in [
        ExportFormat::Parquet,
        ExportFormat::AtifJson,
        ExportFormat::SftJsonl,
        ExportFormat::DpoJsonl,
        ExportFormat::RlvrJsonl,
        ExportFormat::SweBench,
    ] {
        let req = request(&dir, format);
        let report = exporter.export_filtered(&req, &cases, &enabled()).await?;
        assert_eq!(report.format, format);
        assert_eq!(report.output_path, req.output_path);
        assert_eq!(report.exported_cases, 2);
        assert_eq!(report.exported_events, 4);
        assert_eq!(report.skipped_cases, 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&req.output_path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        if format == ExportFormat::Parquet {
            check_parquet(&req.output_path)?;
        } else {
            check_json(&req.output_path, format)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn sqlite_export_and_filters_use_current_classification() -> Result {
    let dir = TempDir::new()?;
    let (exporter, cases) = Fixture::new(&dir).await?.exporter()?;
    let mut req = request(&dir, ExportFormat::AtifJson);
    let exporter = exporter.with_filter(enabled());
    assert_eq!(exporter.export(&req).await?, 2);
    check_json(&req.output_path, req.format)?;
    req.allowed_rights = vec![DataRights::OwnOpen];
    let report = exporter.export_filtered(&req, &cases, &enabled()).await?;
    assert_eq!((report.exported_cases, report.skipped_cases), (1, 3));
    req.allowed_rights.push(DataRights::OwnPrivate);
    let filter = ExportFilter {
        repo_id: Some(PRIVATE.into()),
        outcome: Some("failure".into()),
        limit: Some(1),
        ..enabled()
    };
    let report = exporter.export_filtered(&req, &cases, &filter).await?;
    assert_eq!(report.exported_cases, 1);
    let rows: Vec<Value> = serde_json::from_slice(&fs::read(&req.output_path)?)?;
    assert_eq!(rows[0]["case_id"], PRIVATE);
    let filter = ExportFilter {
        limit: Some(0),
        ..enabled()
    };
    assert_eq!(exporter.with_filter(filter).export(&req).await?, 0);
    assert_eq!(fs::read(&req.output_path)?, b"[]");
    Ok(())
}

#[tokio::test]
async fn corrupt_second_case_preserves_old_output_and_leaves_no_temporary_file() -> Result {
    use tv_index::IndexReader;
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    let rev = fixture
        .index
        .get_revision(&CaseId::parse(PRIVATE)?, None)?
        .ok_or("missing revision")?;
    let digest = rev
        .sanitized_objects
        .get(&SafeRelPath::parse("sanitized/events.jsonl")?)
        .ok_or("missing events")?;
    let (_, cipher) = seal_sanitized_object(b"replaced", &fixture.keys)?;
    fixture
        .vault
        .put_object(KeyDomain::Sanitized, digest, cipher)
        .await?;
    let (exporter, mut cases) = fixture.exporter()?;
    cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    let out = TempDir::new()?;
    let req = request(&out, ExportFormat::SftJsonl);
    fs::write(&req.output_path, b"previous")?;
    let result = exporter.export_filtered(&req, &cases, &enabled()).await;
    assert!(matches!(
        result,
        Err(ExportError::Vault(
            tv_vault::VaultError::IntegrityMismatch { .. }
        ))
    ));
    assert_eq!(fs::read(&req.output_path)?, b"previous");
    assert_eq!(fs::read_dir(out.path())?.count(), 1);
    Ok(())
}

struct SplitIndex {
    index: SqliteIndex,
    secret_on_case: bool,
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
        if let Some(record) = &mut case
            && self.secret_on_case
        {
            record.classification =
                tv_spec::Classification::new(DataRights::OwnOpen, Sensitivity::Secret);
        }
        Ok(case)
    }

    fn get_revision(
        &self,
        id: &CaseId,
        revision: Option<tv_spec::RevisionNumber>,
    ) -> std::result::Result<Option<tv_index::IndexedRevisionRecord>, tv_index::IndexError> {
        let mut rev = self.index.get_revision(id, revision)?;
        if let Some(record) = &mut rev
            && !self.secret_on_case
        {
            record.classification =
                tv_spec::Classification::new(DataRights::OwnOpen, Sensitivity::Secret);
        }
        Ok(rev)
    }
}

#[tokio::test]
async fn either_case_or_revision_can_veto_explicit_export() -> Result {
    for secret_on_case in [true, false] {
        let dir = TempDir::new()?;
        let fixture = Fixture::new(&dir).await?;
        let candidates = fixture.index.list_cases(100)?;
        let index = SplitIndex {
            index: fixture.index,
            secret_on_case,
        };
        let exporter = VaultTrajectoryExporter::new(index, fixture.vault, fixture.keys);
        let filter = ExportFilter {
            case_ids: vec![CaseId::parse(OPEN)?],
            ..enabled()
        };
        let req = request(&dir, ExportFormat::SftJsonl);
        let result = exporter.export_filtered(&req, &candidates, &filter).await;
        assert!(matches!(result, Err(ExportError::RightsViolation)));
        assert!(!req.output_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn valid_objects_bound_to_another_case_are_rejected() -> Result {
    use tv_index::IndexReader;
    for path in ["distilled/card.json", "sanitized/events.jsonl"] {
        let dir = TempDir::new()?;
        let fixture = Fixture::new(&dir).await?;
        let index = &fixture.index;
        let mut open = index
            .get_revision(&CaseId::parse(OPEN)?, None)?
            .ok_or("missing case")?;
        let secret = index
            .get_revision(&CaseId::parse(SECRET)?, None)?
            .ok_or("missing case")?;
        let rel = SafeRelPath::parse(path)?;
        let digest = secret.sanitized_objects.get(&rel).ok_or("missing object")?;
        open.sanitized_objects.insert(rel, digest.clone());
        index.update_sanitized_objects(&open.case_id, open.revision, &open.sanitized_objects)?;
        let (exporter, cases) = fixture.exporter()?;
        let req = request(&dir, ExportFormat::AtifJson);
        let result = exporter.export_filtered(&req, &cases, &enabled()).await;
        assert!(matches!(result, Err(ExportError::InvalidTrajectory(_))));
        assert!(!req.output_path.exists());
    }
    Ok(())
}

struct EscalatingKeys {
    keys: AgeSanitizedKeyRing,
    index: SqliteIndex,
    id: CaseId,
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
        let classification = tv_spec::Classification::new(DataRights::OwnOpen, Sensitivity::Secret);
        self.index
            .ratchet_classification(&self.id, classification)
            .map_err(|e| tv_vault::VaultError::Backend(e.to_string()))?;
        self.keys.decrypt_sanitized(bytes)
    }
}

#[tokio::test]
async fn rights_escalation_during_read_blocks_publication() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    let cases = fixture.index.list_cases(100)?;
    let id = CaseId::parse(OPEN)?;
    let filter = ExportFilter {
        case_ids: vec![id.clone()],
        ..enabled()
    };
    let keys = EscalatingKeys {
        keys: fixture.keys,
        index: fixture.index,
        id,
    };
    let reader = SqliteIndex::open_readonly(&dir.path().join("index.sqlite"))?;
    let exporter = VaultTrajectoryExporter::new(reader, fixture.vault, keys);
    let req = request(&dir, ExportFormat::AtifJson);
    assert!(matches!(
        exporter.export_filtered(&req, &cases, &filter).await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!req.output_path.exists());
    Ok(())
}
