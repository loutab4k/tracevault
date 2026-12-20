use std::fs;
use std::path::Path;

use arrow_array::{Array, StringArray, UInt32Array, UInt64Array};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::file::metadata::RowGroupMetaData;
use serde_json::{Value, json};
use tempfile::TempDir;
use tv_export::{
    ATIF_SCHEMA_VERSION, ExportError, ExportFilter, ExportFormat, ExportRequest,
    TrajectoryExporter, VaultTrajectoryExporter,
};
use tv_index::{IndexReader, SqliteIndex};
use tv_spec::{CaseId, DataRights, KeyDomain, SafeRelPath};
use tv_vault::{OpenDalVault, VaultBackend, seal_sanitized_object};

mod support;
use support::{
    EscalatingKeys, Fixture, NDA, OPEN, PRIVATE, Result, SECRET, Seed, SplitIndex, Veto,
};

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

fn explicit(id: &str) -> Result<ExportFilter> {
    Ok(ExportFilter {
        case_ids: vec![CaseId::parse(id)?],
        ..enabled()
    })
}

#[tokio::test]
async fn bulk_skips_distilled_and_denied_cases_without_reading_missing_objects() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    fixture
        .seed(Seed {
            verified: false,
            ..Seed::open("pending")
        })
        .await?;
    fixture
        .seed(Seed {
            allow_export: false,
            ..Seed::open("denied")
        })
        .await?;
    let (exporter, cases) = fixture.exporter()?;
    let exporter = exporter.with_filter(enabled());
    let req = request(&dir, ExportFormat::SftJsonl);
    for report in [
        exporter.export_report(&req).await?,
        exporter.export_filtered(&req, &cases, &enabled()).await?,
    ] {
        assert_eq!(
            (
                report.exported_cases,
                report.exported_events,
                report.skipped_cases
            ),
            (1, 2, 2)
        );
    }
    let row: Value = serde_json::from_slice(&fs::read(&req.output_path)?)?;
    assert_eq!(row["case_id"], OPEN);
    Ok(())
}

#[tokio::test]
async fn bulk_scans_past_a_full_page_of_unverified_cases() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for i in 0..500 {
        fixture
            .seed(Seed {
                verified: false,
                ..Seed::open(&format!("pending-{i}"))
            })
            .await?;
    }
    fixture.seed(Seed::open("verified")).await?;
    let (exporter, _) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::SftJsonl);
    let report = exporter.with_filter(enabled()).export_report(&req).await?;
    assert_eq!((report.exported_cases, report.skipped_cases), (1, 500));
    let row: Value = serde_json::from_slice(&fs::read(req.output_path)?)?;
    assert_eq!(row["case_id"], "verified");
    Ok(())
}

#[tokio::test]
async fn explicit_case_distinguishes_unverified_from_unknown_even_with_zero_limit() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture
        .seed(Seed {
            verified: false,
            ..Seed::open("pending")
        })
        .await?;
    let (mut exporter, cases) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::AtifJson);
    for id in ["unknown", "pending"] {
        let filter = ExportFilter {
            limit: Some(0),
            ..explicit(id)?
        };
        exporter = exporter.with_filter(filter.clone());
        for result in [
            exporter.export_report(&req).await,
            exporter.export_filtered(&req, &cases, &filter).await,
        ] {
            match result {
                Err(ExportError::CaseNotFound(missing)) if id == "unknown" => {
                    assert_eq!(missing.as_str(), id);
                }
                Err(ExportError::UnverifiedRevision(pending)) if id == "pending" => {
                    assert_eq!(pending.as_str(), id);
                }
                other => return Err(format!("wrong result for {id}: {other:?}").into()),
            }
            assert!(!req.output_path.exists());
        }
    }
    Ok(())
}

#[tokio::test]
async fn explicit_own_open_grant_cannot_override_persisted_denial() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for (id, verified) in [("blocked", true), ("pending", false)] {
        fixture
            .seed(Seed {
                allow_export: false,
                verified,
                ..Seed::open(id)
            })
            .await?;
    }
    let (mut exporter, mut cases) = fixture.exporter()?;
    let mut req = request(&dir, ExportFormat::SftJsonl);
    req.allowed_rights = vec![DataRights::OwnOpen];
    for case in &mut cases {
        assert!(!case.allow_export);
        case.allow_export = true;
    }
    for id in ["blocked", "pending"] {
        let filter = explicit(id)?;
        exporter = exporter.with_filter(filter.clone());
        assert!(matches!(
            exporter.export_report(&req).await,
            Err(ExportError::RightsViolation)
        ));
        assert!(matches!(
            exporter.export_filtered(&req, &cases, &filter).await,
            Err(ExportError::RightsViolation)
        ));
        assert!(!req.output_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn new_distilled_veto_blocks_an_earlier_verified_revision_even_with_stale_candidates()
-> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let stale = fixture.index.list_cases(1)?;
    assert!(stale[0].allow_export);
    fixture
        .seed(Seed {
            revision: 2,
            verified: false,
            allow_export: false,
            ..Seed::open(OPEN)
        })
        .await?;
    let (exporter, _) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::AtifJson);
    assert!(matches!(
        exporter
            .export_filtered(&req, &stale, &explicit(OPEN)?)
            .await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!req.output_path.exists());
    let report = exporter.with_filter(enabled()).export_report(&req).await?;
    assert_eq!((report.exported_cases, report.skipped_cases), (0, 1));
    assert_eq!(fs::read(req.output_path)?, b"[]");
    Ok(())
}

#[tokio::test]
async fn exports_latest_verified_revision_while_newer_revision_is_distilled() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    fixture
        .seed(Seed {
            revision: 2,
            outcome: "failure",
            ..Seed::open(OPEN)
        })
        .await?;
    fixture
        .seed(Seed {
            revision: 3,
            verified: false,
            ..Seed::open(OPEN)
        })
        .await?;
    let (exporter, cases) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::AtifJson);
    let exporter = exporter.with_filter(enabled());
    for report in [
        exporter.export_report(&req).await?,
        exporter
            .export_filtered(
                &req,
                &cases,
                &ExportFilter {
                    outcome: Some("failure".into()),
                    ..explicit(OPEN)?
                },
            )
            .await?,
    ] {
        assert_eq!((report.exported_cases, report.skipped_cases), (1, 0));
    }
    let rows: Vec<Value> = serde_json::from_slice(&fs::read(req.output_path)?)?;
    assert_eq!(rows[0]["revision"], 2);
    assert_eq!(rows[0]["outcome"], "failure");
    Ok(())
}

#[tokio::test]
async fn dpo_skips_empty_or_blank_pairs_and_counts_only_written_events() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for seed in [
        Seed {
            what_worked: vec![],
            ..Seed::open("bad-chosen")
        },
        Seed {
            dead_ends: vec![],
            ..Seed::open("bad-rejected")
        },
        Seed {
            what_worked: vec![String::new(), "  ".into()],
            ..Seed::open("blank-chosen")
        },
        Seed {
            dead_ends: vec!["\t".into()],
            ..Seed::open("blank-rejected")
        },
        Seed::open(OPEN),
    ] {
        fixture.seed(seed).await?;
    }
    let (exporter, _) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::DpoJsonl);
    let exporter = exporter.with_filter(ExportFilter {
        limit: Some(1),
        ..enabled()
    });
    let report = exporter.export_report(&req).await?;
    assert_eq!(
        (
            report.exported_cases,
            report.exported_events,
            report.skipped_cases
        ),
        (1, 2, 4)
    );
    let row: Value = serde_json::from_slice(&fs::read(&req.output_path)?)?;
    assert_eq!(row["case_id"], OPEN);
    let report = exporter
        .with_filter(explicit("bad-chosen")?)
        .export_report(&req)
        .await?;
    assert_eq!(
        (
            report.exported_cases,
            report.exported_events,
            report.skipped_cases
        ),
        (0, 0, 1)
    );
    assert_eq!(fs::metadata(req.output_path)?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn parquet_limits_row_groups_and_preserves_every_event() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let mut seed = Seed::open("second-case");
    seed.events = seed.events.repeat(2048);
    fixture.seed(seed).await?;
    let (exporter, _) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::Parquet);
    let report = exporter.with_filter(enabled()).export_report(&req).await?;
    assert_eq!(report.exported_events, 4098);
    let builder = ParquetRecordBatchReaderBuilder::try_new(fs::File::open(req.output_path)?)?;
    let groups = builder.metadata().row_groups();
    assert_eq!(
        groups
            .iter()
            .map(RowGroupMetaData::num_rows)
            .collect::<Vec<_>>(),
        [4096, 2]
    );
    let mut count = 0;
    for batch in builder.build()? {
        let batch = batch?;
        let content = batch
            .column(17)
            .as_any()
            .downcast_ref::<StringArray>()
            .ok_or("content")?;
        for value in content {
            assert_eq!(value, Some(if count < 2 { OPEN } else { "second-case" }));
            count += 1;
        }
    }
    assert_eq!(count, 4098);
    Ok(())
}

#[tokio::test]
async fn jsonl_stream_keeps_escaped_content_and_an_unterminated_final_event() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    let mut seed = Seed::open(OPEN);
    let mut event: Value = serde_json::from_str(seed.events.lines().nth(1).ok_or("event")?)?;
    let content = "line\n\"quoted\" \\ \t✓";
    event["content"] = json!(content);
    seed.events = format!(
        "{}\r\n\r\n{event}",
        seed.events.lines().next().ok_or("event")?
    );
    fixture.seed(seed).await?;
    let (exporter, _) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::SftJsonl);
    let report = exporter.with_filter(enabled()).export_report(&req).await?;
    assert_eq!((report.exported_cases, report.exported_events), (1, 2));
    let text = fs::read_to_string(req.output_path)?;
    assert_eq!(text.lines().count(), 1);
    let row: Value = serde_json::from_str(&text)?;
    assert_eq!(row["messages"][1]["content"], content);
    Ok(())
}

#[tokio::test]
async fn parquet_budgets_both_content_and_reasoning_before_compression() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    let mut seed = Seed::open(OPEN);
    let mut event: Value = serde_json::from_str(seed.events.lines().nth(1).ok_or("event")?)?;
    event["content"] = json!("a".repeat(4096));
    event["reasoning"] = json!("b".repeat(4096));
    seed.events = format!("{event}\n").repeat(1100);
    fixture.seed(seed).await?;
    let (exporter, _) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::Parquet);
    exporter.with_filter(enabled()).export_report(&req).await?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(fs::File::open(req.output_path)?)?;
    let groups = builder.metadata().row_groups();
    assert_eq!(builder.metadata().file_metadata().num_rows(), 1100);
    assert!(
        groups
            .iter()
            .all(|group| (1..1024).contains(&group.num_rows()))
    );
    Ok(())
}

#[tokio::test]
async fn malformed_tail_after_a_full_batch_never_replaces_existing_output() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    let mut seed = Seed::open(OPEN);
    seed.events = seed.events.repeat(2049) + "{";
    fixture.seed(seed).await?;
    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter.with_filter(enabled());
    let out = TempDir::new()?;
    for format in [
        ExportFormat::Parquet,
        ExportFormat::SftJsonl,
        ExportFormat::AtifJson,
    ] {
        let req = request(&out, format);
        fs::write(&req.output_path, b"old")?;
        assert!(matches!(
            exporter.export_report(&req).await,
            Err(ExportError::InvalidTrajectory("event JSON"))
        ));
        assert_eq!(fs::read(req.output_path)?, b"old");
        assert_eq!(fs::read_dir(out.path())?.count(), 1);
    }
    Ok(())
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
        .seed(Seed {
            events: String::new(),
            ..Seed::open("no-events")
        })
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
async fn json_exports_match_snapshots() -> Result {
    let dir = TempDir::new()?;
    let (exporter, _) = Fixture::new(&dir).await?.exporter()?;
    let exporter = exporter.with_filter(enabled());
    for (name, format) in [
        ("atif_v1_6", ExportFormat::AtifJson),
        ("sft", ExportFormat::SftJsonl),
        ("dpo", ExportFormat::DpoJsonl),
        ("rlvr", ExportFormat::RlvrJsonl),
        ("swe_bench", ExportFormat::SweBench),
    ] {
        let req = request(&dir, format);
        assert_eq!(exporter.export(&req).await?, 2);
        let text = fs::read_to_string(req.output_path)?;
        let snapshot = if format == ExportFormat::AtifJson {
            let rows: Vec<Value> = serde_json::from_str(&text)?;
            assert_eq!(rows.len(), 2);
            assert_eq!(ATIF_SCHEMA_VERSION, "ATIF-v1.6");
            assert!(
                rows.iter()
                    .all(|row| row["schema_version"] == ATIF_SCHEMA_VERSION)
            );
            serde_json::to_string_pretty(&rows)?
        } else {
            assert_eq!(text.lines().count(), 2);
            assert!(text.ends_with('\n'));
            text
        };
        insta::assert_snapshot!(name, snapshot);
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

#[tokio::test]
async fn either_case_or_revision_can_veto_explicit_export() -> Result {
    for veto in [
        Veto::SecretCase,
        Veto::SecretRevision,
        Veto::SecretOriginal,
        Veto::CasePolicy,
        Veto::RevisionPolicy,
    ] {
        let dir = TempDir::new()?;
        let fixture = Fixture::new(&dir).await?;
        let candidates = fixture.index.list_cases(100)?;
        let index = SplitIndex {
            index: fixture.index,
            veto,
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
async fn verification_pointer_requires_both_restored_state_and_timestamp() -> Result {
    for veto in [Veto::MissingProof, Veto::NotRestored] {
        let dir = TempDir::new()?;
        let fixture = Fixture::empty(&dir)?;
        fixture.seed(Seed::open(OPEN)).await?;
        let cases = fixture.index.list_cases(1)?;
        let index = SplitIndex {
            index: fixture.index,
            veto,
        };
        let exporter = VaultTrajectoryExporter::new(index, fixture.vault, fixture.keys);
        let req = request(&dir, ExportFormat::SftJsonl);
        let result = exporter
            .export_filtered(&req, &cases, &explicit(OPEN)?)
            .await;
        assert!(matches!(result, Err(ExportError::UnverifiedRevision(id)) if id.as_str() == OPEN));
        assert!(!req.output_path.exists());
        let report = exporter.export_filtered(&req, &cases, &enabled()).await?;
        assert_eq!((report.exported_cases, report.skipped_cases), (0, 1));
        assert_eq!(fs::metadata(req.output_path)?.len(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn valid_objects_bound_to_another_case_are_rejected() -> Result {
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
    fs::write(&req.output_path, b"previous")?;
    assert!(matches!(
        exporter.export_filtered(&req, &cases, &filter).await,
        Err(ExportError::RightsViolation)
    ));
    assert_eq!(fs::read(req.output_path)?, b"previous");
    Ok(())
}
