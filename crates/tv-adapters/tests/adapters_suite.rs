use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use tempfile::TempDir;
use tv_adapters::{
    ClaudeAdapter, CodexAdapter, OpenCodeAdapter, PluginAdapter, RawArtifactPayload, SourceAdapter,
    SourceSession, StageOptions, T3Adapter, link_sessions, make_case_id, normalize_repo_id,
    stage_case, with_readonly_sqlite_snapshot,
};
use tv_redact::RedactionEngine;
use tv_spec::{
    ArchivePolicy, CaseCard, CaseManifest, Classification, DataRights, EventSpan, HexDigest64,
    LinkConfidence, RevisionNumber, SafeFilename, Sensitivity,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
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
            home_rules_sha: None,
            dotfiles_sha: None,
            refuse_existing_stage_dir: false,
        },
    )?;

    let exp_dir = fixture.join("expected");
    let exp_manifest: CaseManifest =
        serde_json::from_str(&fs::read_to_string(exp_dir.join("manifest.json"))?)?;
    let exp_card: CaseCard = serde_json::from_str(&fs::read_to_string(exp_dir.join("card.json"))?)?;
    let exp_counts: BTreeMap<String, usize> =
        serde_json::from_str(&fs::read_to_string(exp_dir.join("redaction_counts.json"))?)?;
    let exp_events: Vec<EventSpan> = fs::read_to_string(exp_dir.join("events.jsonl"))?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;

    assert_eq!(staged.manifest.case_id(), exp_manifest.case_id());
    assert_eq!(staged.manifest.data_rights(), exp_manifest.data_rights());
    assert_eq!(staged.manifest.sensitivity(), exp_manifest.sensitivity());
    assert_eq!(
        staged.manifest.link_confidence(),
        exp_manifest.link_confidence()
    );
    assert_eq!(staged.manifest.project(), exp_manifest.project());
    assert_eq!(staged.manifest.provenance(), exp_manifest.provenance());
    assert_eq!(staged.manifest.signals(), exp_manifest.signals());
    assert_eq!(staged.card, exp_card);
    assert_eq!(staged.events, exp_events);
    assert_eq!(staged.redaction_counts, exp_counts);

    for (rel, exp_sha) in exp_manifest.files_sha256() {
        if rel.as_str() == "sanitized/events.jsonl" {
            continue;
        }
        assert_eq!(
            staged.manifest.files_sha256().get(rel),
            Some(exp_sha),
            "sha256 mismatch for {}",
            rel.as_str()
        );
    }
    assert_eq!(
        staged.manifest.files_sha256().len(),
        staged.manifest.files_blake3().len()
    );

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
        "https://ghp_secret/slash@github.com/org/repo.git",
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

    let plugin_bin = tmp.path().join("tracevault-adapter-demo");
    let script = "#!/bin/sh\nif [ \"$1\" = \"discover\" ]; then\n  printf '{\"native_id\":\"p1\",\"title\":\"Demo Plugin\",\"updated_at\":\"2026-12-03T10:00:00Z\"}\\n'\nelse\n  printf '{\"native_id\":\"p1\",\"title\":\"Demo Plugin\",\"created_at\":\"2026-12-03T10:00:00Z\",\"events\":[{\"span_id\":\"demo:1\",\"ts\":\"2026-12-03T10:00:00Z\",\"actor\":\"user\",\"type\":\"message\",\"content\":\"Hi from plugin\"}]}'\nfi\n";
    fs::write(&plugin_bin, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&plugin_bin, fs::Permissions::from_mode(0o700))?;
    }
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

    let hang_bin = tmp.path().join("tracevault-adapter-hang");
    fs::write(&hang_bin, "#!/bin/sh\n(sleep 5) &\nsleep 5\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hang_bin, fs::Permissions::from_mode(0o700))?;
    }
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
