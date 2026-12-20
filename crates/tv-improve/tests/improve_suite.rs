use std::fs;

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tv_improve::{
    FailureCluster, FixLadderLevel, HoldoutConfig, HoldoutReport, ImproveError, ProposalEngine,
    SqliteProposalEngine, evaluate_holdout, write_proposal_atomic,
};
use tv_index::{DistilledRevisionWrite, IndexWriter, SqliteIndex};
use tv_spec::{
    CaseCard, CaseId, CaseManifest, CaseManifestInit, Classification, DataRights, HexDigest64,
    Sensitivity,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample(
    id: &str,
    repo: Option<&str>,
    tags: &[&str],
) -> Result<DistilledRevisionWrite, Box<dyn std::error::Error>> {
    let mut init: CaseManifestInit = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/manifest.json"
    ))?;
    let mut card: CaseCard = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/card.json"
    ))?;
    init.case_id = CaseId::parse(id)?;
    init.project.repo_id = repo.map(str::to_owned);
    init.artifacts.clear();
    card.case_id = init.case_id.clone();
    card.repo_id.clone_from(&init.project.repo_id);
    card.outcome = "resolved".into();
    card.error_tags = tags.iter().map(|s| (*s).to_owned()).collect();
    card.what_worked = vec![format!("fix {id}")];
    card.dead_ends = vec!["retry".into()];
    card.verification_commands = vec!["cargo test".into()];
    Ok(DistilledRevisionWrite {
        manifest: CaseManifest::new(init)?,
        manifest_sha256: HexDigest64::parse("sha256", "a".repeat(64))?,
        card,
        sanitized_excerpt: String::new(),
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: if id == "ccc" {
            "2026-01-02T00:00:00Z"
        } else {
            "2026-01-01T00:00:00Z"
        }
        .into(),
    })
}

fn insert(index: &SqliteIndex, id: &str, repo: Option<&str>, tags: &[&str]) -> TestResult {
    index.record_distilled_revision(&sample(id, repo, tags)?)?;
    Ok(())
}

#[test]
fn analytics_include_every_searchable_case_beyond_the_list_limit() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    for n in (0..501).rev() {
        insert(&index, &format!("case-{n:03}"), None, &["lint"])?;
    }
    let engine = SqliteProposalEngine::new(&index);
    let clusters = engine.cluster_failures(501)?;
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].case_ids.len(), 501);
    assert_eq!(clusters[0].case_ids[500].as_str(), "case-500");
    let report = evaluate_holdout(&index, &HoldoutConfig::default())?;
    assert_eq!(report.total_searchable_cases, 501);
    Ok(())
}

#[test]
fn newer_restricted_cases_cannot_displace_searchable_evidence() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "older", None, &["lint"])?;
    let engine = SqliteProposalEngine::new(&index);
    let baseline = engine.cluster_failures(1)?;
    let report = evaluate_holdout(&index, &HoldoutConfig::default())?;
    for n in 0..505 {
        let mut write = sample(&format!("restricted-{n}"), None, &["hidden"])?;
        write.updated_at = "2026-02-01T00:00:00Z".into();
        let rights = if n % 2 == 0 {
            DataRights::ClientNda
        } else {
            DataRights::OwnPrivate
        };
        index.record_distilled_revision(&write)?;
        index.ratchet_classification(
            write.manifest.case_id(),
            Classification::new(rights, Sensitivity::Secret),
        )?;
    }
    assert_eq!(index.stats()?.vault_only_cases, 505);
    assert_eq!(engine.cluster_failures(1)?, baseline);
    assert_eq!(evaluate_holdout(&index, &HoldoutConfig::default())?, report);
    Ok(())
}

fn assert_evaluation_failure(index: &SqliteIndex) -> TestResult {
    let engine = SqliteProposalEngine::new(index);
    let cluster = FailureCluster {
        error_tag: "lint".into(),
        case_ids: vec![CaseId::parse("evidence")?],
        summary: String::new(),
    };
    assert!(matches!(
        engine.draft_proposal(&cluster),
        Err(ImproveError::EvalFailed(_))
    ));
    assert!(matches!(
        engine.cluster_failures(1),
        Err(ImproveError::EvalFailed(_))
    ));
    assert!(matches!(
        evaluate_holdout(index, &HoldoutConfig::default()),
        Err(ImproveError::EvalFailed(_))
    ));
    Ok(())
}

#[test]
fn mismatched_card_is_an_evaluation_failure() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let mut write = sample("evidence", None, &["lint"])?;
    write.card.case_id = CaseId::parse("other-case")?;
    index.record_distilled_revision(&write)?;
    assert_evaluation_failure(&index)
}

#[test]
fn corrupt_card_json_is_an_evaluation_failure() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    insert(&index, "evidence", None, &["lint"])?;
    let id = CaseId::parse("evidence")?;
    let json = index.get_card_json(&id)?.ok_or("missing fixture card")?;
    drop(index);
    let mut db = fs::read(&path)?;
    let offset = db
        .windows(json.len())
        .position(|window| window == json.as_bytes())
        .ok_or("missing stored card")?;
    db[offset] = b'!';
    fs::write(&path, db)?;
    let index = SqliteIndex::open_readonly(&path)?;
    assert!(index.integrity_check()?);
    assert!(
        index
            .get_card_json(&id)?
            .is_some_and(|s| s.starts_with('!'))
    );
    assert_evaluation_failure(&index)
}

#[test]
fn missing_sqlite_schema_is_an_evaluation_failure() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("empty.sqlite");
    fs::File::create(&path)?;
    assert_evaluation_failure(&SqliteIndex::open_readonly(&path)?)
}

#[test]
fn every_evidence_card_must_support_the_selected_tag() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "first", None, &[" lint "])?;
    insert(&index, "second", None, &["other"])?;
    let engine = SqliteProposalEngine::new(&index);
    let mut cluster = engine.cluster_failures(1)?.remove(0);
    assert_eq!(engine.draft_proposal(&cluster)?.error_tag, "lint");
    cluster.case_ids.push(CaseId::parse("second")?);
    assert!(matches!(
        engine.draft_proposal(&cluster),
        Err(ImproveError::InsufficientEvidence(_))
    ));
    Ok(())
}

#[test]
fn proposal_ids_distinguish_ambiguous_evidence_boundaries() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    for id in ["abc", "defghi", "abcdef", "ghi"] {
        insert(&index, id, None, &["lint"])?;
    }
    let engine = SqliteProposalEngine::new(&index);
    let mut cluster = engine.cluster_failures(1)?.remove(0);
    cluster.case_ids = vec![CaseId::parse("abc")?, CaseId::parse("defghi")?];
    let first = engine.draft_proposal(&cluster)?;
    cluster.case_ids = vec![CaseId::parse("abcdef")?, CaseId::parse("ghi")?];
    assert_ne!(
        first.proposal_id,
        engine.draft_proposal(&cluster)?.proposal_id
    );
    Ok(())
}

#[test]
fn clusters_trim_deduplicate_order_and_filter() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "ccc", Some("app"), &[" z ", "z", "", "  ", "b"])?;
    insert(
        &index,
        "bbb",
        Some("core"),
        &["z", "a", "b", "rare", "rare"],
    )?;
    insert(&index, "aaa", Some("app"), &["z", "a"])?;
    let engine = SqliteProposalEngine::new(&index);
    assert!(matches!(
        engine.cluster_failures(0),
        Err(ImproveError::InsufficientEvidence(_))
    ));
    let clusters = engine.cluster_failures(2)?;
    assert_eq!(clusters, engine.cluster_failures(2)?);
    let groups: Vec<_> = clusters
        .iter()
        .map(|c| {
            (
                c.error_tag.as_str(),
                c.case_ids.iter().map(CaseId::as_str).collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        groups,
        [
            ("z", vec!["aaa", "bbb", "ccc"]),
            ("a", vec!["aaa", "bbb"]),
            ("b", vec!["bbb", "ccc"])
        ]
    );
    assert_eq!(
        clusters[0].summary,
        "3 cases. Repos: app, core. Outcomes: resolved."
    );
    assert_eq!(engine.draft_proposal(&clusters[0])?.target_repo, "app");
    assert_eq!(engine.cluster_failures(1)?.len(), 4);
    assert_eq!(engine.cluster_failures(4)?, Vec::<FailureCluster>::new());
    Ok(())
}

#[test]
fn rechecks_rights_and_discards_stale_evidence() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "open", None, &["lint"])?;
    let engine = SqliteProposalEngine::new(&index);
    let baseline = engine.cluster_failures(1)?;
    let proposal = engine.draft_proposal(&baseline[0])?;
    assert_eq!(proposal.target_repo, "shared");
    let report = evaluate_holdout(&index, &HoldoutConfig::default())?;
    for (id, rights) in [
        ("nda", DataRights::ClientNda),
        ("secret", DataRights::OwnPrivate),
    ] {
        insert(&index, id, Some("forbidden"), &["lint", "hidden"])?;
        let stale = engine.cluster_failures(2)?.remove(0);
        index.ratchet_classification(
            &CaseId::parse(id)?,
            Classification::new(rights, Sensitivity::Secret),
        )?;
        let err = engine
            .draft_proposal(&stale)
            .err()
            .ok_or("accepted restricted evidence")?;
        assert!(matches!(err, ImproveError::InsufficientEvidence(_)));
        assert!(!err.to_string().contains(id));
        assert_eq!(engine.cluster_failures(1)?, baseline);
        assert_eq!(evaluate_holdout(&index, &HoldoutConfig::default())?, report);
        let mut forged = baseline[0].clone();
        forged.summary = stale.summary;
        assert_eq!(engine.draft_proposal(&forged)?, proposal);
    }
    Ok(())
}

#[test]
fn ladder_and_invalid_evidence() -> TestResult {
    use FixLadderLevel::{ProjectRule, PromptHint, SharedPolicy, TestLinterHook, ToolOrCliGuard};
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let levels = [
        ("Clippy_lint", TestLinterHook),
        ("build-timeout", TestLinterHook),
        ("tls_protocol_error", ToolOrCliGuard),
        ("sql_migration", ProjectRule),
        ("auth_redaction", SharedPolicy),
        ("client_nda", SharedPolicy),
        ("ambiguous", PromptHint),
    ];
    insert(&index, "aaa", None, &levels.map(|(tag, _)| tag))?;
    let engine = SqliteProposalEngine::new(&index);
    let clusters = engine.cluster_failures(1)?;
    for (tag, level) in levels {
        let c = clusters
            .iter()
            .find(|c| c.error_tag == tag)
            .ok_or("missing tag")?;
        assert_eq!(engine.draft_proposal(c)?.fix_ladder_level, level);
    }
    for (tag, ids) in [
        ("  ", vec![CaseId::parse("aaa")?]),
        ("lint", vec![]),
        ("lint", vec![CaseId::parse("absent")?]),
    ] {
        let cluster = FailureCluster {
            error_tag: tag.into(),
            case_ids: ids,
            summary: String::new(),
        };
        assert!(matches!(
            engine.draft_proposal(&cluster),
            Err(ImproveError::InsufficientEvidence(_))
        ));
    }
    Ok(())
}

#[test]
fn proposal_is_stable_and_only_uses_verified_cards() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "case-01", Some("zeta"), &["tls-timeout"])?;
    insert(&index, "case-02", Some("alpha"), &["tls-timeout"])?;
    let engine = SqliteProposalEngine::new(&index);
    let mut cluster = engine.cluster_failures(2)?.remove(0);
    let draft = engine.draft_proposal(&cluster)?;
    cluster.case_ids.reverse();
    cluster.case_ids.push(CaseId::parse("case-02")?);
    cluster.summary = "forged".into();
    assert_eq!(draft, engine.draft_proposal(&cluster)?);
    let digest = Sha256::digest(b"tls-timeout\0case-01\0case-02");
    let suffix = u32::from_be_bytes(digest[..4].try_into()?);
    assert_eq!(draft.proposal_id, format!("prop-tls-timeout-{suffix:08x}"));
    assert_eq!(draft.target_repo, "alpha");
    assert_eq!(
        draft.markdown,
        format!(
            "# Fix Ladder proposal for `tls-timeout`

**Manual Review Required (Never Auto-Applied)**

- Proposal ID: `{}`
- Fix Ladder level: `ToolOrCliGuard`
- Target repo: `alpha`

## Evidence case IDs

- `case-01`
- `case-02`

## Observed summary

`2 cases. Repos: alpha, zeta. Outcomes: resolved.`

## Root Cause

Confirm the cause of `tls-timeout` against the evidence before changing the repository.

## Proposed Change

Check the failing prerequisite before invoking the tool and report how to correct it.

## What worked

- `fix case-01`
- `fix case-02`

## Dead ends

- `retry`

## Verification Plan

Reproduce the trigger, check a held-out case, then run regression checks.
Review the recorded commands before running any of them.

### Verification commands

- `cargo test`
",
            draft.proposal_id
        )
    );
    Ok(())
}

#[test]
fn atomic_output_replaces_content_and_rejects_traversal() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "aaa", None, &["TLS / Timeout!"])?;
    let engine = SqliteProposalEngine::new(&index);
    let mut draft = engine.draft_proposal(&engine.cluster_failures(1)?[0])?;
    assert!(draft.proposal_id.starts_with("prop-tls-timeout-"));
    let out = dir.path().join("new/proposals");
    let file = write_proposal_atomic(&out, &draft)?;
    assert_eq!(file, out.join(format!("{}.md", draft.proposal_id)));
    assert_eq!(fs::read_to_string(&file)?, draft.markdown);
    let original = dir.path().join("original");
    fs::hard_link(&file, &original)?;
    draft.markdown = "updated".into();
    write_proposal_atomic(&out, &draft)?;
    assert_eq!(fs::read_to_string(&file)?, "updated");
    assert_ne!(fs::read_to_string(&original)?, "updated");
    assert_eq!(fs::read_dir(&out)?.count(), 1);
    draft.proposal_id = "../escape".into();
    assert!(write_proposal_atomic(&out, &draft).is_err());
    assert!(!dir.path().join("new/escape.md").exists());
    for id in ["", ".", "..", ".hidden", "dir/name"] {
        draft.proposal_id = id.into();
        let unused = dir.path().join("unused");
        assert!(write_proposal_atomic(&unused, &draft).is_err(), "{id:?}");
        assert!(!unused.exists());
    }
    Ok(())
}

#[test]
fn proposal_traversal_is_rejected_before_creating_any_directory() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "aaa", None, &["lint"])?;
    let engine = SqliteProposalEngine::new(&index);
    let draft = engine.draft_proposal(&engine.cluster_failures(1)?[0])?;
    let out = dir.path().join("new/../proposals");
    assert!(write_proposal_atomic(&out, &draft).is_err());
    assert!(!dir.path().join("new").exists());
    assert!(!dir.path().join("proposals").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn private_modes_and_symlink_refusal() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "aaa", None, &["lint"])?;
    let engine = SqliteProposalEngine::new(&index);
    let mut draft = engine.draft_proposal(&engine.cluster_failures(1)?[0])?;
    let parent = dir.path().join("new");
    let out = parent.join("proposals");
    let file = write_proposal_atomic(&out, &draft)?;
    assert_eq!(fs::metadata(&parent)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&out)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
    let link = dir.path().join("link");
    symlink(&out, &link)?;
    assert!(write_proposal_atomic(&link, &draft).is_err());
    let outside = TempDir::new()?;
    let other_link = dir.path().join("outside");
    symlink(outside.path(), &other_link)?;
    assert!(write_proposal_atomic(&other_link.join("nested"), &draft).is_err());
    assert_eq!(fs::read_dir(outside.path())?.count(), 0);
    draft.proposal_id = "redirect".into();
    let external = dir.path().join("external");
    symlink(&external, out.join("redirect.md"))?;
    assert!(write_proposal_atomic(&out, &draft).is_err());
    assert!(!external.exists());
    assert!(out.join("redirect.md").is_symlink());
    Ok(())
}

#[test]
fn holdout_counts_cases_once_and_reports_all_distinct_tags() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "abc", None, &["a", "b", "rare", "rare"])?;
    insert(&index, "case-02", None, &["a", " b "])?;
    insert(&index, "foo", None, &["b", "a", "extra"])?;
    insert(&index, "hello", None, &["rare", "rare"])?;
    insert(&index, "abc123", None, &[" "])?;
    let config = HoldoutConfig {
        holdout_ratio_pct: 50,
        min_cases_per_cluster: 2,
    };
    let expected = HoldoutReport {
        total_searchable_cases: 5,
        train_cases: 2,
        holdout_cases: 3,
        train_clusters: 2,
        holdout_covered_cases: 1,
        holdout_total_tagged_cases: 2,
        coverage_bps: 5000,
        matched_tags: vec!["a".into(), "b".into()],
        uncovered_holdout_tags: vec!["extra".into(), "rare".into()],
    };
    assert_eq!(evaluate_holdout(&index, &config)?, expected);
    assert_eq!(evaluate_holdout(&index, &config)?, expected);
    let threshold = HoldoutConfig {
        holdout_ratio_pct: 39,
        ..config
    };
    assert_eq!(evaluate_holdout(&index, &threshold)?.holdout_cases, 1);
    let above = HoldoutConfig {
        holdout_ratio_pct: 40,
        ..config
    };
    assert_eq!(evaluate_holdout(&index, &above)?.holdout_cases, 2);
    Ok(())
}

#[test]
fn holdout_validates_config_and_handles_empty_index() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let config = HoldoutConfig::default();
    assert_eq!(
        (config.holdout_ratio_pct, config.min_cases_per_cluster),
        (20, 2)
    );
    assert_eq!(evaluate_holdout(&index, &config)?.coverage_bps, 0);
    for (holdout_ratio_pct, min_cases_per_cluster) in [(0, 2), (51, 2), (20, 0)] {
        let invalid = HoldoutConfig {
            holdout_ratio_pct,
            min_cases_per_cluster,
        };
        assert!(matches!(
            evaluate_holdout(&index, &invalid),
            Err(ImproveError::EvalFailed(_))
        ));
    }
    Ok(())
}
