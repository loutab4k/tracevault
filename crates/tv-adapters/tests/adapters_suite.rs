use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use rusqlite::Connection;
use tempfile::TempDir;
use tv_adapters::{
    AdapterError, ClaudeAdapter, CodexAdapter, OpenCodeAdapter, PluginAdapter, RawAdapterEvent,
    RawArtifactPayload, SourceAdapter, SourceSession, StageOptions, StagedCase, T3Adapter,
    link_sessions, make_case_id, normalize_repo_id, stage_case, with_readonly_sqlite_snapshot,
};
use tv_redact::RedactionEngine;
use tv_spec::{
    Actor, ArchivePolicy, CaseCard, CaseManifest, CaseManifestInit, Classification, DataRights,
    EventSpan, EventType, HexDigest64, LinkConfidence, RevisionNumber, SafeFilename, Sensitivity,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[path = "adapters_suite/clients.rs"]
mod clients;
#[path = "adapters_suite/distiller.rs"]
mod distiller;
#[path = "adapters_suite/edge_cases.rs"]
mod edge_cases;
#[path = "adapters_suite/pre_flight.rs"]
mod pre_flight;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

fn assert_portable_manifest(staged: &StagedCase, fixture: &std::path::Path) -> TestResult {
    let golden = fs::read_to_string(fixture.join("expected/manifest.json"))?;
    let actual = fs::read(staged.stage_dir.join("manifest.json"))?;
    let mut portable: CaseManifestInit = serde_json::from_slice(&actual)?;
    assert_eq!(CaseManifest::new(portable.clone())?, staged.manifest);
    assert_eq!(portable.schema_version, tv_spec::OTF_SCHEMA_VERSION);
    assert_eq!(portable.files_sha256.len(), portable.files_blake3.len());
    for (name, digest) in &portable.files_sha256 {
        let bytes = fs::read(staged.stage_dir.join(name.as_str()))?;
        assert_eq!(&tv_adapters::hash::sha256_digest(&bytes)?, digest);
        assert_eq!(
            portable.files_blake3.get(name),
            Some(&tv_adapters::hash::blake3_digest(&bytes)?)
        );
    }
    let canonical_fixture = tv_spec::strip_verbatim_disk(fs::canonicalize(fixture)?);
    for artifact in &mut portable.artifacts {
        let src_path = std::path::Path::new(&artifact.source_path);
        let normalized_src = fs::canonicalize(src_path).map_or_else(
            |_| tv_spec::strip_verbatim_disk(src_path.to_path_buf()),
            tv_spec::strip_verbatim_disk,
        );
        let rel = normalized_src
            .strip_prefix(&canonical_fixture)
            .or_else(|_| src_path.strip_prefix(fixture))?;
        artifact.source_path = rel.to_string_lossy().replace('\\', "/");
    }
    "0.1".clone_into(&mut portable.schema_version);
    portable.files_blake3.clear();
    let normalized = CaseManifest::new(portable)?;
    assert_eq!(normalized, serde_json::from_str::<CaseManifest>(&golden)?);
    assert_eq!(
        format!("{}\n", serde_json::to_string_pretty(&normalized)?),
        golden
    );
    Ok(())
}

#[test]
fn golden_fixture_parity_matches_manifest_events_card_and_blobs() -> TestResult {
    let fixture = workspace_root().join("fixtures/t3-codex-basic");
    let t3_db = fixture.join("inputs/t3/statev2.sqlite");
    let codex_dir = fixture.join("inputs/codex");

    let t3 = T3Adapter::new(t3_db.clone());
    let codex = CodexAdapter::new(codex_dir.clone());

    let t3_session = t3.load_session("t3:fixture-0001")?;
    assert_eq!(
        t3_session.linked_native_ids,
        vec![(
            "codex".to_owned(),
            "00000000-0000-4000-8000-000000000001".to_owned()
        )]
    );
    let codex_session = codex.load_session("00000000-0000-4000-8000-000000000001")?;
    assert_eq!(codex_session.outcome, "success");
    let linked = link_sessions(t3_session, vec![codex_session], LinkConfidence::Exact)?;

    let tmp = TempDir::new()?;
    let redactor = RedactionEngine::default_engine()?;
    let policy = ArchivePolicy::parse_toml(
        "schema_version = \"0.2\"\ndata_rights = \"own_open\"\ndefault_sensitivity = \"normal\"\n",
    )?;
    let staged = stage_case(
        &linked,
        &redactor,
        None,
        &StageOptions {
            staging_root: tmp.path(),
            revision: RevisionNumber::new(1)?,
            repo_policy: None,
            user_policy: Some(&policy),
            cli_data_rights: None,
            cli_sensitivity: None,
            existing_classification: None,
            existing_allow_export: None,
            home_rules_sha: None,
            dotfiles_sha: None,
            refuse_existing_stage_dir: false,
        },
    )?;

    let exp_dir = fixture.join("expected");
    let exp_card: CaseCard = serde_json::from_str(&fs::read_to_string(exp_dir.join("card.json"))?)?;
    let exp_counts: BTreeMap<String, usize> =
        serde_json::from_str(&fs::read_to_string(exp_dir.join("redaction_counts.json"))?)?;
    let exp_events: Vec<EventSpan> = fs::read_to_string(exp_dir.join("events.jsonl"))?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;

    assert_portable_manifest(&staged, &fixture)?;
    assert_eq!(staged.card, exp_card);
    assert_eq!(staged.events, exp_events);
    assert_eq!(staged.redaction_counts, exp_counts);
    assert_eq!(
        format!(
            "{}\n",
            serde_json::to_string_pretty(&staged.redaction_counts)?
        ),
        fs::read_to_string(exp_dir.join("redaction_counts.json"))?
    );

    for (staged_name, golden_name) in [
        ("sanitized/events.jsonl", "events.jsonl"),
        ("distilled/card.json", "card.json"),
    ] {
        assert_eq!(
            fs::read_to_string(staged.stage_dir.join(staged_name))?,
            fs::read_to_string(exp_dir.join(golden_name))?
        );
    }

    let blob_name = "ffbb66f3904fba22930b7d2d6439c131e35de658420b3d56bb994faf7336912f";
    let exp_blob = fs::read(exp_dir.join(format!("blobs/{blob_name}.txt")))?;
    let staged_blob = fs::read(
        staged
            .stage_dir
            .join(format!("sanitized/blobs/{blob_name}.txt")),
    )?;
    assert_eq!(staged_blob, exp_blob);
    assert!(!t3_db.with_extension("sqlite-shm").exists());
    assert!(!codex_dir.join("state_5.sqlite-shm").exists());
    Ok(())
}

#[test]
fn normalize_repo_id_strips_adversarial_credentials_and_fails_closed() {
    let valid_cases = [
        "https://my_secret_token#foo@github.com/org/repo.git",
        "https://my_secret_token?x=1@github.com/org/repo.git",
        "https://user:p@ss#word@github.com/org/repo.git",
        "user:pass/slash@github.com:org/repo.git",
        "user:pass@extra@github.com:org/repo.git",
        "git@github.com:org/repo.git",
    ];
    for raw in valid_cases {
        assert_eq!(
            normalize_repo_id(Some(raw)).as_deref(),
            Some("github.com/org/repo"),
            "failed for {raw}"
        );
    }

    let malformed = [
        "https://user:pass/slash@github.com/org/repo.git",
        "https://user:pass#a/b@github.com/org/repo.git",
        "https://user:pass?a=1/2@github.com/org/repo.git",
        concat!("https://gh", "p_secret/slash@github.com/org/repo.git"),
        "user:pass@https://github.com/org/repo.git",
        "git@github.com:org/repo?token=SECRET",
        "git@github.com:org/repo#frag",
        "secret_token@not_an_scp_url",
        "plain_token_not_a_repo_url",
    ];
    for raw in malformed {
        assert_eq!(
            normalize_repo_id(Some(raw)),
            None,
            "should fail closed for {raw}"
        );
    }
}

#[test]
fn readonly_sqlite_snapshot_preserves_wal_and_creates_no_sidecars_on_idle_db() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("client.sqlite");

    let live_conn = Connection::open(&db_path)?;
    live_conn.pragma_update(None, "journal_mode", "WAL")?;
    live_conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)", [])?;
    live_conn.execute("INSERT INTO items VALUES (1, 'committed_live')", [])?;

    let live_val: String = with_readonly_sqlite_snapshot(&db_path, 64 * 1024 * 1024, |c| {
        c.query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))
            .map_err(|e| tv_adapters::AdapterError::SourceIo(e.to_string()))
    })?;
    assert_eq!(live_val, "committed_live");
    drop(live_conn);

    let shm = tmp.path().join("client.sqlite-shm");
    assert!(!shm.exists());
    let idle_val: String = with_readonly_sqlite_snapshot(&db_path, 64 * 1024 * 1024, |c| {
        c.query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))
            .map_err(|e| tv_adapters::AdapterError::SourceIo(e.to_string()))
    })?;
    assert_eq!(idle_val, "committed_live");
    assert!(!shm.exists());
    Ok(())
}

#[test]
fn claude_opencode_and_plugin_adapters_load_sessions_and_respect_monotonic_classification()
-> TestResult {
    let tmp = TempDir::new()?;

    let claude_proj = tmp.path().join("claude/proj-a");
    fs::create_dir_all(&claude_proj)?;
    let claude_jsonl = [
        r#"{"type":"user","uuid":"u1","cwd":"/tmp/demo","gitBranch":"main","timestamp":"2026-12-03T10:00:00Z","message":{"role":"user","content":"Check auth bug"}}"#,
        r#"{"type":"assistant","uuid":"a1","timestamp":"2026-12-03T10:00:05Z","message":{"role":"assistant","model":"claude-sonnet-4","content":[{"type":"thinking","thinking":"Inspecting token flow"},{"type":"text","text":"Fixed auth flow"}]}}"#,
    ]
    .join("\n");
    fs::write(claude_proj.join("sess-1.jsonl"), claude_jsonl)?;
    let claude = ClaudeAdapter::new(tmp.path().join("claude"));
    assert_eq!(claude.discover()?.len(), 1);
    let claude_sess = claude.load_session("sess-1")?;
    assert_eq!(claude_sess.events.len(), 3);
    assert_eq!(
        claude_sess.events[1].reasoning.as_deref(),
        Some("Inspecting token flow")
    );

    let oc_db = tmp.path().join("opencode.db");
    let conn = Connection::open(&oc_db)?;
    conn.execute_batch(
        "CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, title TEXT, model TEXT, time_created INTEGER, time_updated INTEGER);
         CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
         CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
         INSERT INTO session VALUES ('oc-1','p1','/tmp/demo','OC Demo','gemini-4',1764756000000,1764756060000);
         INSERT INTO message VALUES ('m1','oc-1',1764756000000,1764756000000,'{\"role\":\"user\"}');
         INSERT INTO part VALUES ('pt1','m1','oc-1',1764756000000,1764756000000,'{\"type\":\"text\",\"text\":\"Hello OC\"}');",
    )?;
    drop(conn);
    let oc = OpenCodeAdapter::new(oc_db);
    assert_eq!(oc.discover()?.len(), 1);
    let oc_sess = oc.load_session("oc-1")?;
    assert_eq!(oc_sess.events.len(), 1);
    assert_eq!(oc_sess.events[0].raw_content, "Hello OC");

    #[cfg(unix)]
    let plugin_bin = {
        use std::os::unix::fs::PermissionsExt;
        let bin = tmp.path().join("tracevault-adapter-demo");
        let script = "#!/bin/sh\nif [ \"$1\" = \"discover\" ]; then\n  printf '{\"native_id\":\"p1\",\"title\":\"Demo Plugin\",\"updated_at\":\"2026-12-03T10:00:00Z\"}\\n'\nelse\n  printf '{\"native_id\":\"p1\",\"title\":\"Demo Plugin\",\"created_at\":\"2026-12-03T10:00:00Z\",\"events\":[{\"span_id\":\"demo:1\",\"ts\":\"2026-12-03T10:00:00Z\",\"actor\":\"user\",\"type\":\"message\",\"content\":\"Hi from plugin\"}]}'\nfi\n";
        fs::write(&bin, script)?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
        bin
    };
    #[cfg(windows)]
    let plugin_bin = {
        let bin = tmp.path().join("tracevault-adapter-demo.cmd");
        let script = "@echo off\r\nif \"%~1\"==\"discover\" (\r\n  echo {\"native_id\":\"p1\",\"title\":\"Demo Plugin\",\"updated_at\":\"2026-12-03T10:00:00Z\"}\r\n) else (\r\n  echo {\"native_id\":\"p1\",\"title\":\"Demo Plugin\",\"created_at\":\"2026-12-03T10:00:00Z\",\"events\":[{\"span_id\":\"demo:1\",\"ts\":\"2026-12-03T10:00:00Z\",\"actor\":\"user\",\"type\":\"message\",\"content\":\"Hi from plugin\"}]}\r\n)\r\n";
        fs::write(&bin, script)?;
        bin
    };
    let plugin = PluginAdapter::new("demo", plugin_bin)?;
    assert_eq!(plugin.discover()?.len(), 1);
    let plugin_sess = plugin.load_session("p1")?;
    let linked = link_sessions(plugin_sess, vec![], LinkConfidence::Exact)?;

    let staged = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions {
            staging_root: tmp.path(),
            revision: RevisionNumber::new(1)?,
            repo_policy: None,
            user_policy: Some(&ArchivePolicy::default()),
            cli_data_rights: None,
            cli_sensitivity: None,
            existing_classification: Some(Classification::new(
                DataRights::ClientNda,
                Sensitivity::Normal,
            )),
            existing_allow_export: None,
            home_rules_sha: None,
            dotfiles_sha: None,
            refuse_existing_stage_dir: true,
        },
    )?;
    assert_eq!(staged.manifest.data_rights(), DataRights::ClientNda);
    assert_eq!(staged.manifest.sensitivity(), Sensitivity::Secret);
    Ok(())
}

#[test]
fn make_case_id_handles_utf8_created_at_and_large_db_live_wal_and_plugin_hardening() -> TestResult {
    let utf8_session = SourceSession {
        source: "t3".to_owned(),
        native_id: "thread-utf8".to_owned(),
        title: "UTF-8 Date".to_owned(),
        cwd: None,
        repo_id: None,
        branch: None,
        base_commit: None,
        final_commit: None,
        created_at: "🎉Привет-2026".to_owned(),
        updated_at: "2026-12-03T10:00:00Z".to_owned(),
        models: Vec::new(),
        linked_native_ids: Vec::new(),
        parent_session_id: None,
        first_user_text: String::new(),
        outcome: "unknown".to_owned(),
        raw_artifact: RawArtifactPayload {
            artifact_id: "t3:utf8".to_owned(),
            source: "t3".to_owned(),
            storage_kind: "sqlite_export".to_owned(),
            source_path: PathBuf::from("/tmp/none"),
            raw_filename: SafeFilename::parse("t3_utf8.json")?,
            raw_bytes: bytes::Bytes::from_static(b"{}"),
            raw_sha256: HexDigest64::parse("sha256", "a".repeat(64))?,
        },
        events: Vec::new(),
    };
    let cid = make_case_id(&utf8_session)?;
    assert!(cid.as_str().starts_with("1970-01-01_t3_"));

    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("big.sqlite");
    let live_conn = Connection::open(&db_path)?;
    live_conn.pragma_update(None, "journal_mode", "WAL")?;
    live_conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)", [])?;
    live_conn.execute("INSERT INTO items VALUES (1, 'live_wal_ok')", [])?;
    let val: String = with_readonly_sqlite_snapshot(&db_path, 1, |c| {
        c.query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))
            .map_err(|e| tv_adapters::AdapterError::SourceIo(e.to_string()))
    })?;
    assert_eq!(val, "live_wal_ok");
    drop(live_conn);

    fs::write(tmp.path().join("big.sqlite-wal"), b"uncheckpointed")?;
    let idle_with_wal: Result<String, _> = with_readonly_sqlite_snapshot(&db_path, 1, |c| {
        c.query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))
            .map_err(|e| tv_adapters::AdapterError::SourceIo(e.to_string()))
    });
    assert!(idle_with_wal.is_err());

    assert!(PluginAdapter::new("../evil", tmp.path().join("bin")).is_err());

    #[cfg(unix)]
    let hang_bin = {
        use std::os::unix::fs::PermissionsExt;
        let bin = tmp.path().join("tracevault-adapter-hang");
        fs::write(&bin, "#!/bin/sh\n(sleep 5) &\nsleep 5\n")?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
        bin
    };
    #[cfg(windows)]
    let hang_bin = {
        let bin = tmp.path().join("tracevault-adapter-hang.cmd");
        fs::write(&bin, "@echo off\r\nping -n 6 127.0.0.1 >nul\r\n")?;
        bin
    };
    let started = Instant::now();
    let plugin = PluginAdapter::new("hang", hang_bin)?.with_timeout(Duration::from_millis(200));
    assert!(plugin.discover().is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    Ok(())
}

#[test]
fn live_wal_large_db_snapshot_is_isolated_and_packager_refuses_existing_stage_dir() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("iso.sqlite");
    let writer = Connection::open(&db_path)?;
    writer.pragma_update(None, "journal_mode", "WAL")?;
    writer.execute("CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT)", [])?;
    writer.execute("INSERT INTO kv VALUES (1, 'v1')", [])?;

    let (first_val, second_val): (String, String) =
        with_readonly_sqlite_snapshot(&db_path, 1, |conn| {
            let v1: String = conn
                .query_row("SELECT v FROM kv WHERE k = 1", [], |r| r.get(0))
                .map_err(|e| tv_adapters::AdapterError::SourceIo(e.to_string()))?;
            writer
                .execute("UPDATE kv SET v = 'v2' WHERE k = 1", [])
                .map_err(|e| tv_adapters::AdapterError::SourceIo(e.to_string()))?;
            let v2: String = conn
                .query_row("SELECT v FROM kv WHERE k = 1", [], |r| r.get(0))
                .map_err(|e| tv_adapters::AdapterError::SourceIo(e.to_string()))?;
            Ok((v1, v2))
        })?;
    assert_eq!(first_val, "v1");
    assert_eq!(second_val, "v1");
    drop(writer);

    let idle_val: String = with_readonly_sqlite_snapshot(&db_path, 1, |conn| {
        conn.query_row("SELECT v FROM kv WHERE k = 1", [], |r| r.get(0))
            .map_err(|e| tv_adapters::AdapterError::SourceIo(e.to_string()))
    })?;
    assert_eq!(idle_val, "v2");

    let oc_db = tmp.path().join("oc_err.db");
    let conn = Connection::open(&oc_db)?;
    conn.execute_batch(
        "CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, title TEXT, model TEXT, time_created INTEGER, time_updated INTEGER);
         CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
         CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
         INSERT INTO session VALUES ('oc-err','p1','/tmp/demo','OC Err','gemini-4',1764756000000,1764756060000);
         INSERT INTO message VALUES ('m1','oc-err',1764756000000,1764756000000,'{\"role\":\"assistant\"}');
         INSERT INTO part VALUES ('pt1','m1','oc-err',1764756000000,1764756000000,'{\"type\":\"tool\",\"tool\":\"bash\",\"state\":{\"status\":\"error\",\"input\":{},\"output\":\"\",\"error\":\"boom\"}}');",
    )?;
    drop(conn);
    let oc_sess = OpenCodeAdapter::new(oc_db).load_session("oc-err")?;
    assert_eq!(oc_sess.outcome, "failed");
    assert!(oc_sess.events.iter().any(|e| e.raw_content == "boom"));

    let linked = link_sessions(oc_sess, vec![], LinkConfidence::Exact)?;
    let stage_root = tmp.path().join("staging");
    let opts = StageOptions {
        staging_root: &stage_root,
        revision: RevisionNumber::new(1)?,
        repo_policy: None,
        user_policy: None,
        cli_data_rights: None,
        cli_sensitivity: None,
        existing_classification: None,
        existing_allow_export: None,
        home_rules_sha: None,
        dotfiles_sha: None,
        refuse_existing_stage_dir: true,
    };
    let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
    let sentinel = staged.stage_dir.join("sentinel.txt");
    fs::write(&sentinel, b"keep")?;
    assert!(stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts).is_err());
    assert!(sentinel.exists());
    Ok(())
}

fn sample_session() -> Result<SourceSession, tv_spec::SpecError> {
    Ok(SourceSession {
        source: "demo".into(),
        native_id: "sample".into(),
        title: "Test session".into(),
        cwd: Some(PathBuf::from("/work/demo")),
        repo_id: None,
        branch: None,
        base_commit: None,
        final_commit: None,
        created_at: "2026-12-03T08:55:00Z".into(),
        updated_at: String::new(),
        models: Vec::new(),
        linked_native_ids: Vec::new(),
        parent_session_id: None,
        first_user_text: String::new(),
        outcome: "success".into(),
        raw_artifact: RawArtifactPayload {
            artifact_id: "demo:sample".into(),
            source: "demo".into(),
            storage_kind: "file".into(),
            source_path: PathBuf::from("sample.json"),
            raw_filename: SafeFilename::parse("sample.json")?,
            raw_bytes: bytes::Bytes::from_static(b"{}"),
            raw_sha256: tv_adapters::hash::sha256_digest(b"{}")?,
        },
        events: Vec::new(),
    })
}

fn tool_event(id: &str, content: &str) -> RawAdapterEvent {
    RawAdapterEvent {
        span_id: id.into(),
        parent_span_id: None,
        ts: "2026-12-03T08:55:00Z".into(),
        source: "demo".into(),
        actor: Actor::Tool,
        event_type: EventType::ToolResult,
        tool_name: None,
        exit_code: None,
        tokens: None,
        duration_ms: None,
        raw_content: content.into(),
        reasoning: None,
    }
}

proptest! {
    #[test]
    fn credentials_never_reach_repository_ids(
        credentials in ".{0,80}",
        host in "[a-z0-9]{1,16}",
        repo in "[a-z0-9]{1,16}",
    ) {
        let expected = format!("{host}.invalid/org/{repo}");
        for input in [
            format!("https://test-user:{credentials}@{host}.invalid/org/{repo}.git"),
            format!("ssh://{credentials}@{host}.invalid:22/org/{repo}.git"),
            format!("test-user:{credentials}@{host}.invalid:org/{repo}.git"),
        ] {
            let normalized = normalize_repo_id(Some(&input));
            prop_assert!(normalized.is_none() || normalized == Some(expected.clone()));
        }
        let encoded: String = url::form_urlencoded::byte_serialize(credentials.as_bytes()).collect();
        let valid = format!("https://user:{encoded}@{host}.invalid/org/{repo}.git");
        prop_assert_eq!(normalize_repo_id(Some(&valid)), Some(expected));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn chronological_events_respect_precision_offsets_and_undated_order(
        nanos in 1_u32..500_000_000,
        positions in any::<[u32; 4]>(),
    ) {
        let mut sample = sample_session()?;
        let records = [
            ("half", "2026-12-03T08:55:00.500Z".to_owned()),
            ("whole", "2026-12-03T08:55:00Z".to_owned()),
            ("offset", "2026-12-03T16:54:59+08:00".to_owned()),
            ("nanos", format!("2026-12-03T16:55:00.{nanos:09}+08:00")),
        ].map(|(id, ts)| {
            let mut event = tool_event(id, "output");
            event.ts = ts;
            event
        });
        let mut indices = [0_usize, 1, 2, 3];
        indices.sort_by_key(|&index| positions[index]);
        for index in indices {
            sample.events.push(records[index].clone());
            if index == 0 {
                for (id, ts) in [("missing", ""), ("malformed", "bad")] {
                    let mut event = tool_event(id, "output");
                    ts.clone_into(&mut event.ts);
                    sample.events.push(event);
                }
            }
        }
        let tmp = TempDir::new()?;
        let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
        let staged = stage_case(
            &linked,
            &RedactionEngine::default_engine()?,
            None,
            &StageOptions::new(tmp.path(), RevisionNumber::new(1)?),
        )?;
        let ids = staged.events.iter().map(|event| event.span_id.as_str()).collect::<Vec<_>>();
        prop_assert_eq!(ids, ["offset", "whole", "nanos", "half", "missing", "malformed"]);
    }
}

#[test]
fn policy_axes_and_export_veto_survive_staging() -> TestResult {
    let linked = link_sessions(sample_session()?, vec![], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    let redactor = RedactionEngine::default_engine()?;
    let policy = ArchivePolicy::parse_toml("redact_extra_patterns = ['private']")?;
    let allow = ArchivePolicy::parse_toml("allow_export = true")?;
    let veto = ArchivePolicy::parse_toml("allow_export = false")?;
    for (revision, repo, existing, sensitivity, expected) in [
        (1, None, None, Sensitivity::Normal, true),
        (2, Some(&veto), Some(true), Sensitivity::Normal, false),
        (3, Some(&allow), Some(false), Sensitivity::Normal, false),
        (4, Some(&allow), None, Sensitivity::Secret, false),
        (5, Some(&allow), None, Sensitivity::Normal, true),
        (6, Some(&policy), None, Sensitivity::Normal, true),
        (7, Some(&veto), None, Sensitivity::Normal, false),
        (8, Some(&policy), Some(false), Sensitivity::Normal, false),
    ] {
        let opts = StageOptions {
            cli_data_rights: Some(DataRights::OwnOpen),
            user_policy: Some(&policy),
            repo_policy: repo,
            existing_allow_export: existing,
            cli_sensitivity: Some(sensitivity),
            ..StageOptions::new(tmp.path(), RevisionNumber::new(revision)?)
        };
        let staged = stage_case(&linked, &redactor, None, &opts)?;
        let manifest: CaseManifest =
            serde_json::from_slice(&fs::read(staged.stage_dir.join("manifest.json"))?)?;
        assert_eq!(manifest.data_rights(), DataRights::OwnOpen);
        assert_eq!(manifest.sensitivity(), sensitivity);
        assert_eq!(manifest.allow_export(), expected, "revision {revision}");
    }
    Ok(())
}

#[test]
fn excluded_secondary_cwd_and_invalid_policy_block_publication() -> TestResult {
    let primary = sample_session()?;
    let mut other = sample_session()?;
    other.cwd = Some("/work/restricted/client".into());
    other.raw_artifact.raw_filename = SafeFilename::parse("other.json")?;
    let linked = link_sessions(primary, vec![other], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    let redactor = RedactionEngine::default_engine()?;
    let mut opts = StageOptions::new(tmp.path(), RevisionNumber::new(1)?);
    let invalid = ArchivePolicy::parse_toml("exclude_paths = ['[private']")?;
    opts.repo_policy = Some(&invalid);
    let result = stage_case(&linked, &redactor, None, &opts);
    assert!(
        matches!(result, Err(AdapterError::InvalidPolicy(ref message))
        if message.contains("exclude_paths") && !message.contains("private"))
    );
    let blocked = ArchivePolicy::parse_toml("exclude_paths = ['/work/restricted/**']")?;
    opts.repo_policy = None;
    opts.user_policy = Some(&blocked);
    assert!(matches!(
        stage_case(&linked, &redactor, None, &opts),
        Err(AdapterError::ExcludedPath(_))
    ));
    assert!(!tmp.path().join("cases").exists());
    Ok(())
}

#[test]
fn excluded_tools_are_replaced_before_offload_and_force_vault_only() -> TestResult {
    let mut sample = sample_session()?;
    let mut read = tool_event("read", r#"{"args":[{"file_path":"./secrets/a.txt"}]}"#);
    read.event_type = EventType::ToolCall;
    read.actor = Actor::Assistant;
    read.reasoning = Some("private context".to_owned());
    let mut output = tool_event("read-result", &"private data".repeat(1024));
    output.parent_span_id = Some(read.span_id.clone());
    let mut failure = tool_event(
        "failure",
        "--- a/secrets/old.txt\t2026\n+++ b/src/file\nprivate",
    );
    failure.event_type = EventType::Error;
    sample.events = vec![
        read,
        output,
        failure,
        tool_event(
            "json",
            r#"{"path":"/work/demo/secrets/key","text":"private"}"#,
        ),
        tool_event("target", r#"{"target":"keys/secret","text":"private"}"#),
        tool_event("file", r#"{"file":"src/../.env.local","data":"private"}"#),
        tool_event("diff", "--- /dev/null\n+++ b/secrets/new.txt\n+private"),
        tool_event(
            "json-diff",
            r#"{"patch":"--- a/src/file\n+++ b/secrets/note\n+private"}"#,
        ),
        tool_event("cwd-relative", r#"{"path":"private_keys/x"}"#),
        tool_event("safe", r#"{"path":"src/visible.rs"}"#),
    ];
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    let repo =
        ArchivePolicy::parse_toml("allow_export = true\nexclude_paths = ['secrets/**', '.env*']")?;
    let user =
        ArchivePolicy::parse_toml("exclude_paths = ['keys/**', '/work/demo/private_keys/**']")?;
    let opts = StageOptions {
        repo_policy: Some(&repo),
        user_policy: Some(&user),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
    assert_eq!(staged.manifest.sensitivity(), Sensitivity::Secret);
    assert!(!staged.manifest.allow_export());
    assert!(staged.blobs.is_empty());
    assert_eq!(staged.events.len(), 10);
    for event in &staged.events[..9] {
        assert_eq!(
            event.content, "[REDACTED:EXCLUDED_PATH]",
            "{}",
            event.span_id
        );
        assert_eq!(event.reasoning, None);
    }
    assert_eq!(staged.events[9].content, r#"{"path":"src/visible.rs"}"#);
    assert_eq!(staged.redaction_counts.get("EXCLUDED_PATH"), Some(&9));
    Ok(())
}

#[test]
fn metadata_is_redacted_before_distillation_and_publication() -> TestResult {
    let mut sample = sample_session()?;
    let marker = "sensitive_value";
    sample.models = vec![marker.into()];
    sample.outcome = marker.into();
    let mut event = tool_event("id", "visible");
    event.tool_name = Some(marker.into());
    sample.events.push(event);
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    let redactor = RedactionEngine::new(&[marker.to_owned()])?;
    let opts = StageOptions::new(tmp.path(), RevisionNumber::new(1)?);
    let staged = stage_case(&linked, &redactor, None, &opts)?;
    for name in [
        "sanitized/events.jsonl",
        "distilled/card.json",
        "manifest.json",
    ] {
        let body = fs::read_to_string(staged.stage_dir.join(name))?;
        assert!(!body.contains(marker));
        assert!(body.contains("[REDACTED:"));
    }
    assert_eq!(
        staged.card.metrics.models,
        staged
            .manifest
            .provenance()
            .models
            .clone()
            .unwrap_or_default()
    );
    assert_eq!(staged.card.outcome, staged.manifest.signals().outcome);
    assert_eq!(staged.redaction_counts.values().sum::<usize>(), 3);
    Ok(())
}

#[test]
fn oversized_raw_data_is_refused_before_staging() -> TestResult {
    let mut sample = sample_session()?;
    sample.raw_artifact.raw_bytes = bytes::Bytes::from(vec![0; 128 * 1024 * 1024 + 1]);
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    let result = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(tmp.path(), RevisionNumber::new(1)?),
    );
    assert!(
        matches!(result, Err(AdapterError::MalformedRecord(ref reason)) if reason.contains("128 MiB"))
    );
    assert!(!tmp.path().join("cases").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn published_directories_and_files_are_private() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let mut sample = sample_session()?;
    sample
        .events
        .push(tool_event("file", &"word ".repeat(2048)));
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    let staged = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(tmp.path(), RevisionNumber::new(1)?),
    )?;
    for directory in ["", "raw", "sanitized", "sanitized/blobs", "distilled"] {
        let metadata = fs::symlink_metadata(staged.stage_dir.join(directory))?;
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    }
    for file in staged
        .files_content
        .keys()
        .map(tv_spec::SafeRelPath::as_str)
        .chain(["manifest.json"])
    {
        let metadata = fs::symlink_metadata(staged.stage_dir.join(file))?;
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_deadline_covers_orphans_holding_either_pipe() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    for redirection in ["", ">/dev/null", "2>/dev/null"] {
        let tmp = TempDir::new()?;
        let binary = tmp.path().join("tracevault-adapter-fork");
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = probe ] && exit 0\nsleep 3 {redirection} &\nprintf '%s' \"$!\" > \"$0.pid\"\nexit 0\n"
        );
        fs::write(&binary, script)?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
        assert!(Command::new(&binary).arg("probe").status()?.success());
        let plugin =
            PluginAdapter::new("fork", binary.clone())?.with_timeout(Duration::from_millis(500));
        let started = Instant::now();
        let result = plugin.discover();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            matches!(result, Err(AdapterError::PluginProtocol(ref msg)) if msg.contains("timed out"))
        );
        let pid = fs::read_to_string(binary.with_extension("pid"))?.parse::<u32>()?;
        let is_running = || -> std::io::Result<bool> {
            let status = Command::new("/bin/ps")
                .args(["-p", &pid.to_string(), "-o", "stat="])
                .stderr(Stdio::null())
                .output()?;
            Ok(status.status.success()
                && !String::from_utf8_lossy(&status.stdout)
                    .trim_start()
                    .starts_with('Z'))
        };
        while started.elapsed() < Duration::from_secs(1) && is_running()? {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!is_running()?, "descendant survived the plugin deadline");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_verbose_stderr_over_capture_cap_succeeds_without_epipe() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new()?;
    let binary = tmp.path().join("tracevault-adapter-noisy");
    let script = "#!/bin/sh\n\
        i=0\n\
        line='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n\
        while [ \"$i\" -lt 4096 ]; do\n\
          printf '%s\\n' \"$line\" >&2 || exit 19\n\
          i=$((i + 1))\n\
        done\n\
        printf '{\"native_id\":\"n1\",\"title\":\"Noisy OK\",\"updated_at\":\"2026-12-03T10:00:00Z\"}\\n'\n";
    fs::write(&binary, script)?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;

    let plugin = PluginAdapter::new("noisy", binary)?.with_timeout(Duration::from_secs(5));
    let sessions = plugin.discover()?;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].native_id, "n1");
    assert_eq!(sessions[0].title, "Noisy OK");
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_timeout_does_not_deadlock_when_setsid_grandchild_holds_pipe_open() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new()?;
    let binary = tmp.path().join("tracevault-adapter-escaped");
    // Spawn a child in a new session that keeps stdout open for 2s so PGID kill cannot reach it.
    let script = "#!/bin/sh\n\
         python3 -c 'import subprocess; subprocess.Popen([\"sleep\", \"2\"], start_new_session=True)'\n\
         sleep 2\n";
    fs::write(&binary, script)?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;

    let plugin = PluginAdapter::new("escaped", binary)?.with_timeout(Duration::from_millis(150));
    let started = Instant::now();
    let err = plugin.discover().err().ok_or("expected plugin timeout")?;
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "run_plugin deadlocked waiting for escaped grandchild pipe reader: {:?}",
        started.elapsed()
    );
    Ok(())
}
