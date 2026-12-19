use std::fs;
use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::Value;
use tempfile::TempDir;
use tv_cli::gc::evaluate_gc_dry_run;
use tv_cli::paths::VaultPaths;
use tv_cli::run_from_args;
use tv_cli::tui::{DetailTab, TuiApp, render_app};
use tv_gateway::{AgentReadGateway, Gateway, GatewayDeps};
use tv_index::{DEFAULT_CACHE_MAX_BYTES, SearchQuery, SecureCache, SqliteIndex};
use tv_vault::{AgeSanitizedKeyRing, OpenDalVault};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

#[tokio::test]
async fn end_to_end_cli_pipeline_collect_upload_read_doctor_gc_and_headless_tui() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("vault-home");
    let home_s = home.to_string_lossy().into_owned();
    let fixture = workspace_root().join("fixtures/t3-codex-basic");
    let t3_db = fixture.join("inputs/t3/statev2.sqlite");
    let codex_dir = fixture.join("inputs/codex");

    let init = run_from_args(["tracevault", "--vault-home", &home_s, "--json", "init"]).await;
    assert_eq!(init.exit_code, 0, "stderr: {}", init.stderr);

    let collect = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "collect",
        "--t3-thread",
        "t3:fixture-0001",
        "--t3-db",
        &t3_db.to_string_lossy(),
        "--codex-dir",
        &codex_dir.to_string_lossy(),
        "--data-rights",
        "own-open",
    ])
    .await;
    assert_eq!(collect.exit_code, 0, "stderr: {}", collect.stderr);
    let col_val: Value = serde_json::from_str(&collect.stdout)?;
    assert_eq!(col_val["case_id"], "2026-12-03_t3_c7407531");
    assert_eq!(col_val["data_rights"], "own_open");
    assert_eq!(col_val["sensitivity"], "normal");
    assert_eq!(col_val["artifacts"], 2);
    assert_eq!(col_val["blobs"], 1);

    let upload = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "upload-and-verify",
        "2026-12-03_t3_c7407531",
    ])
    .await;
    assert_eq!(upload.exit_code, 0, "stderr: {}", upload.stderr);
    let up_val: Value = serde_json::from_str(&upload.stdout)?;
    assert_eq!(up_val["verified_objects"], 5);

    let scrub = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "scrub",
        "2026-12-03_t3_c7407531",
    ])
    .await;
    assert_eq!(scrub.exit_code, 0, "stderr: {}", scrub.stderr);

    let doctor = run_from_args(["tracevault", "--vault-home", &home_s, "--json", "doctor"]).await;
    assert_eq!(doctor.exit_code, 0, "stdout: {}", doctor.stdout);
    let doc_val: Value = serde_json::from_str(&doctor.stdout)?;
    assert_eq!(doc_val["healthy"], true);

    let search = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "search",
        "TLS",
        "--error-tag",
        "tuf_provenance_error",
    ])
    .await;
    assert_eq!(search.exit_code, 0, "stderr: {}", search.stderr);
    let hits: Value = serde_json::from_str(&search.stdout)?;
    assert_eq!(hits.as_array().map(Vec::len), Some(1));

    verify_reads_and_gc(&home_s).await?;
    verify_headless_tui(&home).await
}

async fn verify_reads_and_gc(home_s: &str) -> TestResult {
    let read_miss = run_from_args([
        "tracevault",
        "--vault-home",
        home_s,
        "--json",
        "read",
        "2026-12-03_t3_c7407531",
        "--view",
        "card",
    ])
    .await;
    assert_eq!(read_miss.exit_code, 0, "stderr: {}", read_miss.stderr);
    let miss_json: Value = serde_json::from_str(&read_miss.stdout)?;
    assert_eq!(miss_json["fetch_source"], "VaultObject");

    let read_hit = run_from_args([
        "tracevault",
        "--vault-home",
        home_s,
        "--json",
        "read",
        "2026-12-03_t3_c7407531",
        "--view",
        "card",
    ])
    .await;
    assert_eq!(read_hit.exit_code, 0);
    let hit_json: Value = serde_json::from_str(&read_hit.stdout)?;
    assert_eq!(hit_json["fetch_source"], "CacheHit");

    let read_blob = run_from_args([
        "tracevault",
        "--vault-home",
        home_s,
        "read",
        "2026-12-03_t3_c7407531",
        "--view",
        "blob",
        "--blob-ref",
        "ffbb66f3904fba22930b7d2d6439c131e35de658420b3d56bb994faf7336912f",
    ])
    .await;
    assert_eq!(read_blob.exit_code, 0, "stderr: {}", read_blob.stderr);
    assert!(read_blob.stdout.contains("[REDACTED:URL_CRED]"));
    assert!(read_blob.stdout.contains("<untrusted_case_data "));

    let gc_dry = run_from_args([
        "tracevault",
        "--vault-home",
        home_s,
        "--json",
        "gc",
        "--dry-run",
    ])
    .await;
    assert_eq!(gc_dry.exit_code, 0);
    let gc_val: Value = serde_json::from_str(&gc_dry.stdout)?;
    assert_eq!(gc_val["delete_locked"], true);
    assert_eq!(gc_val["reclaimable_bytes"], 0);
    assert_eq!(gc_val["candidate_count"], 2);

    let gc_no_flag = run_from_args(["tracevault", "--vault-home", home_s, "gc"]).await;
    assert_eq!(gc_no_flag.exit_code, 2);

    let gc_exec = run_from_args(["tracevault", "--vault-home", home_s, "gc", "--execute"]).await;
    assert_eq!(gc_exec.exit_code, 2);
    Ok(())
}

async fn verify_headless_tui(home: &std::path::Path) -> TestResult {
    let paths = VaultPaths::resolve(Some(home), None);
    let idx = SqliteIndex::open_readonly(&paths.index_db)?;
    let stats = idx.stats()?;
    let gc_rep = evaluate_gc_dry_run(&idx)?;
    let vault = OpenDalVault::fs("primary", paths.vault_dir.clone())?;
    let keys = AgeSanitizedKeyRing::load_file(&paths.sanitized_key)?;
    let cache = SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES)?;
    let gw = AgentReadGateway::new(
        GatewayDeps {
            index: idx,
            vault,
            key_ring: keys,
        },
        cache,
    );
    let initial = gw.search_cases(&SearchQuery::default())?;
    let mut app = TuiApp::new(stats, gc_rep, initial);
    app.refresh_detail(&gw).await;

    let mut term = Terminal::new(TestBackend::new(120, 30))?;
    term.draw(|f| render_app(f, &app))?;
    let buf_text = buffer_to_string(term.backend());
    assert!(buf_text.contains("Fix TLS 1.3 provenance check"));
    assert!(buf_text.contains("1 Card"));

    app.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
    assert_eq!(app.tab, DetailTab::GcDryRun);
    app.refresh_detail(&gw).await;
    term.draw(|f| render_app(f, &app))?;
    let gc_buf = buffer_to_string(term.backend());
    assert!(gc_buf.contains("\"delete_locked\": true"));
    app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    term.draw(|f| render_app(f, &app))?;
    let gc_scrolled = buffer_to_string(term.backend());
    assert!(gc_scrolled.contains("dry_run_mode_v0.2"));

    app.handle_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
    assert!(app.show_help);
    term.draw(|f| render_app(f, &app))?;
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.show_help);
    app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
    assert!(app.should_quit);
    Ok(())
}

fn buffer_to_string(backend: &TestBackend) -> String {
    let buf = backend.buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn corrupt_one_sanitized_object(home: &std::path::Path) -> TestResult {
    let san_objects_dir = home.join("vault/objects/sanitized");
    for prefix_entry in fs::read_dir(&san_objects_dir)? {
        let prefix_path = prefix_entry?.path();
        if prefix_path.is_dir() {
            for obj_entry in fs::read_dir(prefix_path)? {
                let obj_path = obj_entry?.path();
                if obj_path.is_file() {
                    fs::write(&obj_path, b"corrupted-ciphertext-bytes")?;
                    return Ok(());
                }
            }
        }
    }
    Err("no sanitized object found to corrupt".into())
}

#[tokio::test]
async fn cli_enforces_repo_policy_exclusive_flags_corrupt_cas_recovery_and_tampered_ref_check()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("vault-home");
    let home_s = home.to_string_lossy().into_owned();
    let repo_dir = tmp.path().join("client-repo");
    fs::create_dir_all(&repo_dir)?;
    fs::write(
        repo_dir.join(".archive-policy.toml"),
        "schema_version = \"0.2\"\ndata_rights = \"client_nda\"\n",
    )?;

    let claude_proj = tmp.path().join("claude/client-proj");
    fs::create_dir_all(&claude_proj)?;
    let claude_jsonl = format!(
        "{{\"type\":\"user\",\"uuid\":\"u1\",\"cwd\":\"{}\",\"timestamp\":\"2026-12-03T10:00:00Z\",\"message\":{{\"role\":\"user\",\"content\":\"NDA workflow check\"}}}}\n",
        repo_dir.display()
    );
    fs::write(claude_proj.join("sess-nda.jsonl"), claude_jsonl)?;

    let both_sources = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "collect",
        "--t3-thread",
        "t1",
        "--claude-session",
        "sess-nda",
    ])
    .await;
    assert_eq!(both_sources.exit_code, 2);

    let collect_nda = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "collect",
        "--claude-session",
        "sess-nda",
        "--claude-dir",
        &tmp.path().join("claude").to_string_lossy(),
        "--data-rights",
        "own-open",
    ])
    .await;
    assert_eq!(collect_nda.exit_code, 0, "stderr: {}", collect_nda.stderr);
    let nda_val: Value = serde_json::from_str(&collect_nda.stdout)?;
    assert_eq!(nda_val["data_rights"], "client_nda");
    assert_eq!(nda_val["sensitivity"], "secret");
    let nda_cid = nda_val["case_id"]
        .as_str()
        .ok_or("missing case_id")?
        .to_owned();

    let up1 = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "upload-and-verify",
        &nda_cid,
    ])
    .await;
    assert_eq!(up1.exit_code, 0, "stderr: {}", up1.stderr);

    let up2 = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "upload-and-verify",
        &nda_cid,
    ])
    .await;
    assert_eq!(up2.exit_code, 0, "stderr: {}", up2.stderr);

    corrupt_one_sanitized_object(&home)?;

    let scrub_fail =
        run_from_args(["tracevault", "--vault-home", &home_s, "scrub", &nda_cid]).await;
    assert_ne!(scrub_fail.exit_code, 0);

    let up_heal = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "upload-and-verify",
        &nda_cid,
    ])
    .await;
    assert_eq!(up_heal.exit_code, 0, "stderr: {}", up_heal.stderr);

    let scrub_ok = run_from_args(["tracevault", "--vault-home", &home_s, "scrub", &nda_cid]).await;
    assert_eq!(scrub_ok.exit_code, 0, "stderr: {}", scrub_ok.stderr);

    let ref_path = home
        .join("vault/refs")
        .join(&nda_cid)
        .join("rev-1.json.age");
    let san_keys = AgeSanitizedKeyRing::load_file(&home.join("keys/sanitized.agekey"))?;
    let fake_ct = tv_vault::SanitizedKeyRing::encrypt_sanitized(&san_keys, b"{}")?;
    fs::write(&ref_path, fake_ct)?;

    let scrub_tampered =
        run_from_args(["tracevault", "--vault-home", &home_s, "scrub", &nda_cid]).await;
    assert_ne!(scrub_tampered.exit_code, 0);
    assert!(scrub_tampered.stderr.contains("sha256 mismatch"));

    let read_nda = run_from_args(["tracevault", "--vault-home", &home_s, "read", &nda_cid]).await;
    assert_ne!(read_nda.exit_code, 0);
    Ok(())
}

#[tokio::test]
async fn collect_escalation_purges_cache_and_upload_rejects_intermediate_staging_symlink()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("vault-home");
    let home_s = home.to_string_lossy().into_owned();
    assert_eq!(
        run_from_args(["tracevault", "--vault-home", &home_s, "init"])
            .await
            .exit_code,
        0
    );

    let claude_proj = tmp.path().join("claude/proj");
    fs::create_dir_all(&claude_proj)?;
    fs::write(
        claude_proj.join("sess-esc.jsonl"),
        "{\"type\":\"user\",\"uuid\":\"u1\",\"timestamp\":\"2026-12-03T10:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"Cache purge check\"}}\n",
    )?;
    let c1 = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "--json",
        "collect",
        "--claude-session",
        "sess-esc",
        "--claude-dir",
        &tmp.path().join("claude").to_string_lossy(),
        "--data-rights",
        "own-open",
    ])
    .await;
    assert_eq!(c1.exit_code, 0, "stderr: {}", c1.stderr);
    let cid = serde_json::from_str::<Value>(&c1.stdout)?["case_id"]
        .as_str()
        .ok_or("missing case_id")?
        .to_owned();
    assert_eq!(
        run_from_args([
            "tracevault",
            "--vault-home",
            &home_s,
            "upload-and-verify",
            &cid
        ])
        .await
        .exit_code,
        0
    );
    assert_eq!(
        run_from_args([
            "tracevault",
            "--vault-home",
            &home_s,
            "read",
            &cid,
            "--view",
            "card"
        ])
        .await
        .exit_code,
        0
    );
    assert!(home.join("cache").join(&cid).exists());

    let c2 = run_from_args([
        "tracevault",
        "--vault-home",
        &home_s,
        "collect",
        "--claude-session",
        "sess-esc",
        "--claude-dir",
        &tmp.path().join("claude").to_string_lossy(),
        "--sensitivity",
        "secret",
    ])
    .await;
    assert_eq!(c2.exit_code, 0, "stderr: {}", c2.stderr);
    assert!(!home.join("cache").join(&cid).exists());

    #[cfg(unix)]
    {
        let case_stage = home.join("staging/cases").join(&cid);
        let moved_stage = tmp.path().join("moved-stage");
        fs::rename(&case_stage, &moved_stage)?;
        std::os::unix::fs::symlink(&moved_stage, &case_stage)?;
        let up_symlink = run_from_args([
            "tracevault",
            "--vault-home",
            &home_s,
            "upload-and-verify",
            &cid,
            "--revision",
            "2",
        ])
        .await;
        assert_ne!(up_symlink.exit_code, 0);
        assert!(up_symlink.stderr.contains("symlink"));
    }
    Ok(())
}

#[tokio::test]
async fn doctor_and_init_reject_uninitialized_broad_perms_corrupt_meta_and_duplicate_keys()
-> TestResult {
    let tmp = TempDir::new()?;
    let uninit = tmp.path().join("uninitialized-home");
    let uninit_s = uninit.to_string_lossy().into_owned();
    let doc_uninit =
        run_from_args(["tracevault", "--vault-home", &uninit_s, "--json", "doctor"]).await;
    assert_ne!(doc_uninit.exit_code, 0);
    assert!(!uninit.exists());

    let home = tmp.path().join("vault-home");
    let home_s = home.to_string_lossy().into_owned();
    assert_eq!(
        run_from_args(["tracevault", "--vault-home", &home_s, "init"])
            .await
            .exit_code,
        0
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(home.join("keys"), fs::Permissions::from_mode(0o755))?;
        let doc_broad =
            run_from_args(["tracevault", "--vault-home", &home_s, "--json", "doctor"]).await;
        assert_ne!(doc_broad.exit_code, 0);
    }

    let bad_meta = tmp.path().join("bad-meta-home");
    let bad_meta_s = bad_meta.to_string_lossy().into_owned();
    assert_eq!(
        run_from_args(["tracevault", "--vault-home", &bad_meta_s, "init"])
            .await
            .exit_code,
        0
    );
    fs::write(bad_meta.join("vault/vault.meta.json"), b"{corrupt-json")?;
    let init_corrupt = run_from_args(["tracevault", "--vault-home", &bad_meta_s, "init"]).await;
    assert_ne!(init_corrupt.exit_code, 0);

    let same_key_home = tmp.path().join("same-key-home");
    let same_key_s = same_key_home.to_string_lossy().into_owned();
    assert_eq!(
        run_from_args(["tracevault", "--vault-home", &same_key_s, "init"])
            .await
            .exit_code,
        0
    );
    fs::copy(
        same_key_home.join("keys/sanitized.agekey"),
        same_key_home.join("keys/raw.agekey"),
    )?;
    let init_dup = run_from_args(["tracevault", "--vault-home", &same_key_s, "init"]).await;
    assert_ne!(init_dup.exit_code, 0);
    Ok(())
}
