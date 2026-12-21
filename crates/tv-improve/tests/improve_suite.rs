use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tv_improve::{
    CardProposalEngine, FailureCluster, FixLadderLevel, HoldoutConfig, HoldoutReport, ImproveError,
    ImproveFilter, ProposalEngine, SqliteProposalEngine, evaluate_holdout, write_proposal_atomic,
};
use tv_index::{
    DistilledRevisionWrite, IndexError, IndexWriter, SearchableCardRecord, SearchableCardSource,
    SqliteIndex,
};
use tv_spec::{
    CaseCard, CaseId, CaseManifest, CaseManifestInit, Classification, DataRights, HexDigest64,
    Sensitivity,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const DEMO: &str = "github.com/acme/demo";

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

fn insert(index: &dyn IndexWriter, id: &str, repo: Option<&str>, tags: &[&str]) -> TestResult {
    index.record_distilled_revision(&sample(id, repo, tags)?)?;
    Ok(())
}

#[derive(Default)]
struct MemoryCards {
    rows: Vec<DistilledRevisionWrite>,
    reads: AtomicUsize,
    lookup_override: Option<CaseId>,
}

impl SearchableCardSource for MemoryCards {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.rows
            .iter()
            .filter(|row| {
                let class = row.manifest.classification();
                !class.is_vault_only()
                    && allowed_rights.is_none_or(|rights| rights.contains(&class.data_rights()))
                    && repo_id
                        .is_none_or(|id| row.manifest.project().repo_id.as_deref() == Some(id))
            })
            .map(|row| {
                Ok(SearchableCardRecord {
                    case_id: row.manifest.case_id().clone(),
                    card_json: serde_json::to_string(&row.card)?,
                })
            })
            .collect()
    }

    fn get_searchable_card(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
    ) -> Result<Option<SearchableCardRecord>, IndexError> {
        let lookup = self.lookup_override.as_ref().unwrap_or(case_id);
        Ok(self
            .list_searchable_cards(allowed_rights, None)?
            .into_iter()
            .find(|row| &row.case_id == lookup))
    }
}

#[test]
fn in_memory_source_supports_clustering_drafting_and_evaluation() -> TestResult {
    let source = MemoryCards {
        rows: vec![
            sample("foo", Some(DEMO), &["lint"])?,
            sample("case-02", Some(DEMO), &["lint"])?,
            sample("abc", Some(DEMO), &["lint"])?,
        ],
        ..MemoryCards::default()
    };
    let engine = CardProposalEngine::new(&source);
    let clusters = engine.cluster_failures(3)?;
    assert_eq!(clusters.len(), 1);
    let cluster = &clusters[0];
    assert_eq!(
        cluster
            .case_ids
            .iter()
            .map(CaseId::as_str)
            .collect::<Vec<_>>(),
        ["abc", "case-02", "foo"]
    );
    let draft = engine.draft_proposal(cluster)?;
    assert_eq!(draft.target_repo, DEMO);
    assert_eq!(draft.fix_ladder_level, FixLadderLevel::TestLinterHook);
    let config = HoldoutConfig {
        holdout_ratio_pct: 50,
        min_cases_per_cluster: 2,
    };
    let report = evaluate_holdout(&source, &config)?;
    assert_eq!((report.train_cases, report.holdout_cases), (2, 1));
    assert_eq!(report.matched_tags, ["lint"]);
    assert_eq!(report.coverage_bps, 10_000);

    let source: &dyn SearchableCardSource = &source;
    let filter = ImproveFilter {
        allowed_rights: Some(vec![DataRights::OwnOpen]),
        repo_id: Some(DEMO.into()),
        include_subagents: false,
    };
    assert_eq!(tv_improve::cluster_failures(source, 3, &filter)?, clusters);
    assert_eq!(tv_improve::draft_proposal(source, cluster, &filter)?, draft);
    assert_eq!(
        tv_improve::evaluate_holdout_filtered(source, &config, &filter)?,
        report
    );
    Ok(())
}

#[test]
fn a_valid_card_for_the_wrong_id_cannot_replace_the_requested_evidence() -> TestResult {
    let source = MemoryCards {
        rows: vec![sample("substitute", None, &["lint"])?],
        lookup_override: Some(CaseId::parse("substitute")?),
        ..MemoryCards::default()
    };
    let cluster = FailureCluster {
        error_tag: "lint".into(),
        case_ids: vec![CaseId::parse("requested")?],
        summary: String::new(),
    };
    assert!(matches!(
        CardProposalEngine::new(&source).draft_proposal(&cluster),
        Err(ImproveError::InsufficientEvidence(_))
    ));
    Ok(())
}

#[test]
fn open_only_rechecks_rights_before_drafting_and_before_the_holdout_split() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let engine = CardProposalEngine::new(&index).with_filter(ImproveFilter {
        allowed_rights: Some(vec![DataRights::OwnOpen]),
        repo_id: None,
        include_subagents: false,
    });
    for id in ["abc", "case-02", "foo"] {
        insert(&index, id, Some(DEMO), &["lint"])?;
    }
    let config = HoldoutConfig {
        holdout_ratio_pct: 50,
        min_cases_per_cluster: 2,
    };
    let baseline = engine.cluster_failures(1)?;
    let draft = engine.draft_proposal(&baseline[0])?;
    let report = engine.evaluate_holdout(&config)?;
    assert_eq!(report.total_searchable_cases, 3);

    insert(&index, "hello", Some("internal"), &["lint", "internal-tag"])?;
    let stale = engine.cluster_failures(4)?.remove(0);
    index.ratchet_classification(
        &CaseId::parse("hello")?,
        Classification::new(DataRights::OwnPrivate, Sensitivity::Normal),
    )?;
    let all = CardProposalEngine::new(&index);
    assert_eq!(all.cluster_failures(4)?, std::slice::from_ref(&stale));
    assert_eq!(all.evaluate_holdout(&config)?.total_searchable_cases, 4);
    assert!(all.draft_proposal(&stale)?.markdown.contains("internal"));

    assert_eq!(engine.cluster_failures(1)?, baseline);
    assert_eq!(engine.cluster_failures(4)?, []);
    assert_eq!(engine.evaluate_holdout(&config)?, report);
    let denied = engine
        .draft_proposal(&stale)
        .err()
        .ok_or("accepted private evidence")?;
    assert!(matches!(denied, ImproveError::InsufficientEvidence(_)));
    assert!(!denied.to_string().contains("hello"));
    assert!(!denied.to_string().contains("internal"));
    let mut forged = baseline[0].clone();
    forged.summary = stale.summary;
    assert_eq!(engine.draft_proposal(&forged)?, draft);
    Ok(())
}

#[test]
fn repo_scope_uses_the_index_even_if_a_foreign_card_claims_the_selected_repo() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "abc", Some(DEMO), &["lint"])?;
    insert(
        &index,
        "other",
        Some("github.com/acme/demo-tools"),
        &["lint"],
    )?;
    insert(&index, "unbound", None, &["lint"])?;
    let mut foreign = sample("foreign", Some("elsewhere"), &["lint"])?;
    foreign.card.repo_id = Some(DEMO.into());
    index.record_distilled_revision(&foreign)?;

    let engine = CardProposalEngine::new(&index).with_filter(ImproveFilter {
        repo_id: Some(DEMO.into()),
        ..ImproveFilter::default()
    });
    let clusters = engine.cluster_failures(1)?;
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].case_ids, [CaseId::parse("abc")?]);
    let draft = engine.draft_proposal(&clusters[0])?;
    assert_eq!(draft.target_repo, DEMO);
    assert_eq!(
        engine
            .evaluate_holdout(&HoldoutConfig::default())?
            .total_searchable_cases,
        1
    );
    for id in ["other", "unbound", "foreign"] {
        assert!(!draft.markdown.contains(id));
        let mut forged = clusters[0].clone();
        forged.case_ids.push(CaseId::parse(id)?);
        assert!(matches!(
            engine.draft_proposal(&forged),
            Err(ImproveError::InsufficientEvidence(_))
        ));
    }
    Ok(())
}

#[test]
fn scoped_reads_reject_card_metadata_that_disagrees_with_the_index() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let mut row = sample("evidence", Some(DEMO), &["lint"])?;
    row.card.repo_id = Some("private-repo".into());
    index.record_distilled_revision(&row)?;
    let engine = CardProposalEngine::new(&index).with_filter(ImproveFilter {
        repo_id: Some(DEMO.into()),
        ..ImproveFilter::default()
    });
    assert_evaluation_failure(&engine)
}

#[test]
fn open_repo_proposal_excludes_private_secret_and_foreign_evidence() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    insert(&index, "abc", Some(DEMO), &["lint"])?;
    insert(&index, "case-02", Some(DEMO), &["lint"])?;
    insert(&index, "other", Some("elsewhere"), &["lint"])?;
    for (id, rights, sensitivity) in [
        ("internal", DataRights::OwnPrivate, Sensitivity::Normal),
        ("secret", DataRights::OwnOpen, Sensitivity::Secret),
        ("nda", DataRights::ClientNda, Sensitivity::Secret),
    ] {
        insert(&index, id, Some(DEMO), &["lint"])?;
        index.ratchet_classification(
            &CaseId::parse(id)?,
            Classification::new(rights, sensitivity),
        )?;
    }
    let engine = CardProposalEngine::new(&index).with_filter(ImproveFilter {
        allowed_rights: Some(vec![DataRights::OwnOpen]),
        repo_id: Some(DEMO.into()),
        include_subagents: false,
    });
    let clusters = engine.cluster_failures(2)?;
    assert_eq!(clusters.len(), 1);
    assert_eq!(
        clusters[0].case_ids,
        [CaseId::parse("abc")?, CaseId::parse("case-02")?]
    );
    let draft = engine.draft_proposal(&clusters[0])?;
    assert_eq!(draft.target_repo, DEMO);
    assert!(!draft.markdown.contains("internal"));
    assert!(!draft.markdown.contains("elsewhere"));
    insta::assert_snapshot!("fix_ladder_own_open_repo", draft.markdown);
    assert_eq!(
        engine
            .evaluate_holdout(&HoldoutConfig::default())?
            .total_searchable_cases,
        2
    );
    for id in ["internal", "secret", "nda", "other"] {
        let mut forged = clusters[0].clone();
        forged.case_ids.push(CaseId::parse(id)?);
        assert!(matches!(
            engine.draft_proposal(&forged),
            Err(ImproveError::InsufficientEvidence(_))
        ));
    }

    let private = CardProposalEngine::new(&index).with_filter(ImproveFilter {
        allowed_rights: Some(vec![DataRights::OwnPrivate]),
        repo_id: Some(DEMO.into()),
        include_subagents: false,
    });
    let clusters = private.cluster_failures(1)?;
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].case_ids, [CaseId::parse("internal")?]);
    Ok(())
}

#[test]
fn empty_rights_never_fall_back_to_all_searchable_cards() -> TestResult {
    let source = MemoryCards {
        rows: vec![sample("abc", None, &["lint"])?],
        ..MemoryCards::default()
    };
    let clusters = CardProposalEngine::new(&source).cluster_failures(1)?;
    let empty = CardProposalEngine::new(&source).with_filter(ImproveFilter {
        allowed_rights: Some(Vec::new()),
        repo_id: None,
        include_subagents: false,
    });
    assert_eq!(empty.cluster_failures(1)?, []);
    assert_eq!(
        empty
            .evaluate_holdout(&HoldoutConfig::default())?
            .total_searchable_cases,
        0
    );
    assert!(matches!(
        empty.draft_proposal(&clusters[0]),
        Err(ImproveError::InsufficientEvidence(_))
    ));
    Ok(())
}

#[test]
fn client_nda_is_rejected_before_any_card_read() -> TestResult {
    let source = MemoryCards::default();
    let cluster = FailureCluster {
        error_tag: "lint".into(),
        case_ids: vec![CaseId::parse("abc")?],
        summary: String::new(),
    };
    for rights in [
        vec![DataRights::ClientNda],
        vec![DataRights::OwnOpen, DataRights::ClientNda],
    ] {
        let engine = CardProposalEngine::new(&source).with_filter(ImproveFilter {
            allowed_rights: Some(rights),
            repo_id: None,
            include_subagents: false,
        });
        assert!(matches!(
            engine.cluster_failures(1),
            Err(ImproveError::ClientNdaNotAllowed)
        ));
        assert!(matches!(
            engine.draft_proposal(&cluster),
            Err(ImproveError::ClientNdaNotAllowed)
        ));
        assert!(matches!(
            engine.evaluate_holdout(&HoldoutConfig::default()),
            Err(ImproveError::ClientNdaNotAllowed)
        ));
    }
    assert_eq!(source.reads.load(Ordering::Relaxed), 0);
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

fn assert_evaluation_failure(engine: &CardProposalEngine<'_>) -> TestResult {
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
        engine.evaluate_holdout(&HoldoutConfig::default()),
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
    assert_evaluation_failure(&CardProposalEngine::new(&index))
}

#[test]
fn corrupt_card_json_is_an_evaluation_failure() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    insert(&index, "evidence", None, &["lint"])?;
    let id = CaseId::parse("evidence")?;
    let json = index
        .get_searchable_card(&id, None)?
        .ok_or("missing fixture card")?
        .card_json;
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
            .get_searchable_card(&id, None)?
            .is_some_and(|row| row.card_json.starts_with('!'))
    );
    assert_evaluation_failure(&CardProposalEngine::new(&index))
}

#[test]
fn missing_sqlite_schema_is_an_evaluation_failure() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("empty.sqlite");
    fs::File::create(&path)?;
    let index = SqliteIndex::open_readonly(&path)?;
    assert_evaluation_failure(&CardProposalEngine::new(&index))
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
    insta::assert_snapshot!("fix_ladder_multi_repo", draft.markdown);
    assert!(draft.markdown.ends_with('\n'));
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

#[test]
fn subagent_cards_are_excluded_from_clusters_and_eval_by_default() -> TestResult {
    let mut parent = sample("parent-1", Some(DEMO), &["lint"])?;
    parent.card.parent_session_id = None;
    let mut sub_a = sample("sub-1", Some(DEMO), &["lint", "sub_noise"])?;
    sub_a.card.parent_session_id = Some("t3:parent-1".into());
    let mut sub_b = sample("sub-2", Some(DEMO), &["lint", "sub_noise"])?;
    sub_b.card.parent_session_id = Some("t3:parent-1".into());

    let source = MemoryCards {
        rows: vec![parent, sub_a, sub_b],
        ..MemoryCards::default()
    };

    let default_engine = CardProposalEngine::new(&source);
    let clusters = default_engine.cluster_failures(1)?;
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].error_tag, "lint");
    assert_eq!(clusters[0].case_ids, [CaseId::parse("parent-1")?]);
    let forged_sub = FailureCluster {
        error_tag: "sub_noise".into(),
        case_ids: vec![CaseId::parse("sub-1")?],
        summary: String::new(),
    };
    assert!(matches!(
        default_engine.draft_proposal(&forged_sub),
        Err(ImproveError::InsufficientEvidence(_))
    ));
    let scoped_default = CardProposalEngine::new(&source).with_filter(ImproveFilter {
        allowed_rights: None,
        repo_id: Some(DEMO.into()),
        include_subagents: false,
    });
    assert!(matches!(
        scoped_default.draft_proposal(&forged_sub),
        Err(ImproveError::InsufficientEvidence(_))
    ));
    assert_eq!(
        default_engine
            .evaluate_holdout(&HoldoutConfig {
                holdout_ratio_pct: 50,
                min_cases_per_cluster: 1,
            })?
            .total_searchable_cases,
        1
    );

    let with_subagents = CardProposalEngine::new(&source).with_filter(ImproveFilter {
        allowed_rights: None,
        repo_id: None,
        include_subagents: true,
    });
    let all_clusters = with_subagents.cluster_failures(2)?;
    assert!(all_clusters.iter().any(|c| c.error_tag == "sub_noise"));
    assert_eq!(
        with_subagents
            .evaluate_holdout(&HoldoutConfig {
                holdout_ratio_pct: 50,
                min_cases_per_cluster: 1,
            })?
            .total_searchable_cases,
        3
    );
    Ok(())
}
