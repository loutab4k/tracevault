mod replication;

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

async fn upload_nda(home: &str, id: &str) {
    let output = run_from_args([
        "tracevault",
        "--vault-home",
        home,
        "--json",
        "upload-and-verify",
        id,
    ])
    .await;
    assert_eq!(output.exit_code, 0, "stderr: {}", output.stderr);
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

    upload_nda(&home_s, &nda_cid).await;
    upload_nda(&home_s, &nda_cid).await;
    corrupt_one_sanitized_object(&home)?;

    let scrub_fail =
        run_from_args(["tracevault", "--vault-home", &home_s, "scrub", &nda_cid]).await;
    assert_ne!(scrub_fail.exit_code, 0);

    upload_nda(&home_s, &nda_cid).await;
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

async fn populate_cache(home: &str, id: &str) {
    let upload = run_from_args(["tracevault", "--vault-home", home, "upload-and-verify", id]).await;
    assert_eq!(upload.exit_code, 0, "stderr: {}", upload.stderr);
    let read = run_from_args([
        "tracevault",
        "--vault-home",
        home,
        "read",
        id,
        "--view",
        "card",
    ])
    .await;
    assert_eq!(read.exit_code, 0, "stderr: {}", read.stderr);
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
    populate_cache(&home_s, &cid).await;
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

const CASE: &str = "2026-12-03_t3_c7407531";
type TestValue<T> = Result<T, Box<dyn std::error::Error>>;

struct CliFixture(TempDir);

impl CliFixture {
    fn new() -> TestValue<Self> {
        Ok(Self(TempDir::new()?))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn run(&self, args: &[&str], code: i32) -> TestValue<String> {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_tracevault"))
            .current_dir(self.0.path())
            .args(["--vault-home", "home"])
            .args(args)
            .output()?;
        let stderr = String::from_utf8(out.stderr)?;
        assert_eq!(out.status.code(), Some(code), "{args:?} {stderr}");
        if code != 0 {
            assert_eq!(out.stdout.as_slice(), b"");
            return Ok(stderr);
        }
        assert!(stderr.is_empty(), "{stderr}");
        Ok(String::from_utf8(out.stdout)?)
    }

    fn json(&self, args: &[&str]) -> TestValue<Value> {
        let text = self.run(&[&["--json"][..], args].concat(), 0)?;
        Ok(serde_json::from_str(&text)?)
    }

    fn collect(&self) -> TestResult {
        let inputs = workspace_root().join("fixtures/t3-codex-basic/inputs");
        let result = self.json(&[
            "collect",
            "--t3-thread",
            "t3:fixture-0001",
            "--t3-db",
            &inputs.join("t3/statev2.sqlite").to_string_lossy(),
            "--codex-dir",
            &inputs.join("codex").to_string_lossy(),
            "--data-rights",
            "own-open",
        ])?;
        assert_eq!(result["case_id"], CASE);
        assert_eq!(result["data_rights"], "own_open");
        Ok(())
    }

    fn uploaded() -> TestValue<Self> {
        let cli = Self::new()?;
        cli.collect()?;
        assert_eq!(
            cli.json(&["upload-and-verify", CASE])?["verified_objects"],
            5
        );
        Ok(cli)
    }
}

#[test]
fn export_cli_writes_all_formats_with_explicit_rights_and_filters() -> TestResult {
    let cli = CliFixture::uploaded()?;
    fs::rename(cli.path("home/keys/raw.agekey"), cli.path("offline-key"))?;
    for (format, reported, field) in [
        ("parquet", "parquet", ""),
        ("atif", "atif_json", "steps"),
        ("sft", "sft_jsonl", "messages"),
        ("dpo", "dpo_jsonl", "chosen"),
        ("rlvr", "rlvr_jsonl", "reward"),
        ("swe-bench", "swe_bench", "problem_statement"),
    ] {
        let report = cli.json(&[
            "export",
            "--format",
            format,
            "--output",
            format,
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--case-id",
            CASE,
            "--case-id",
            CASE,
            "--repo",
            "github.com/acme/demo-repo",
            "--outcome",
            "success",
            "--limit",
            "1",
        ])?;
        assert_eq!(
            report,
            serde_json::json!({
                "format": reported, "output_path": format, "exported_cases": 1,
                "exported_events": 7, "skipped_cases": 0
            })
        );
        let bytes = fs::read(cli.path(format))?;
        if format == "parquet" {
            assert!(bytes.starts_with(b"PAR1") && bytes.ends_with(b"PAR1"));
            continue;
        }
        let doc: Value = serde_json::from_slice(&bytes)?;
        let row = if format == "atif" { &doc[0] } else { &doc };
        assert_eq!(
            row.get("case_id").or_else(|| row.get("instance_id")),
            Some(&Value::from(CASE))
        );
        assert!(!row[field].is_null());
        if matches!(format, "atif" | "sft") {
            assert_eq!(row[field].as_array().map(Vec::len), Some(7));
        }
    }
    Ok(())
}

#[test]
fn export_cli_policy_denials_precede_output_and_cannot_be_overridden() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let base = ["export", "--format", "sft", "--output", "data.jsonl"];
    let allowed = ["--allow-rights", "own-open"];
    let policy = cli.path("home/policy.toml");
    let file = cli.path("data.jsonl");
    for flags in [
        &allowed[..],
        &["--allow-export", "--allow-rights", "client-nda"],
        &["--allow-export", "--allow-rights", "own-open,client-nda"],
        &[
            "--allow-export",
            "--allow-rights",
            "own-open",
            "--allow-rights",
            "client-nda",
        ],
    ] {
        let error = cli.run(&[&base[..], flags].concat(), 2)?;
        assert!(error.contains("export refused"), "{error}");
        assert!(!file.exists());
    }
    let empty = cli.run(&[&base[..], &["--allow-export"]].concat(), 2)?;
    assert!(empty.contains("at least one"));
    let enabled = [&base[..], &allowed, &["--allow-export"]].concat();
    for policy_text in [
        "allow_export = false",
        "schema_version = \"0.2\"",
        "allow_export = \"private-fixture-marker\"",
    ] {
        fs::write(&policy, policy_text)?;
        assert!(!cli.run(&enabled, 2)?.contains("private-fixture-marker"));
        assert!(!file.exists());
    }
    fs::write(policy, "allow_export = true")?;
    for rights in [
        &["--allow-rights", "own-open,own-private"][..],
        &[
            "--allow-rights",
            "own-private",
            "--allow-rights",
            "own-open",
        ],
    ] {
        let report = cli.json(&[&base[..], rights].concat())?;
        assert_eq!(report["exported_cases"], 1);
    }
    let existing = fs::read(&file)?;
    for invalid in [
        &["--case-id", "../escape"][..],
        &["--allow-rights", "client-nda"],
    ] {
        cli.run(&[&base[..], &allowed, invalid].concat(), 2)?;
        assert_eq!(fs::read(&file)?, existing);
    }
    for filter in [
        ["--limit", "0"],
        ["--repo", "other"],
        ["--outcome", "other"],
    ] {
        let result = cli.json(&[&base[..], &allowed, &filter].concat())?;
        assert_eq!(result["exported_cases"], 0);
        assert_eq!(fs::metadata(&file)?.len(), 0);
    }
    Ok(())
}

fn collect_failure(
    cli: &CliFixture,
    name: &str,
    rights: &str,
    sensitivity: &str,
) -> TestValue<String> {
    let dir = cli.path("claude/project");
    fs::create_dir_all(&dir)?;
    let content = if rights == "client-nda" || sensitivity == "secret" {
        "TLS provenance HTTP 403"
    } else {
        "TLS provenance"
    };
    let event = serde_json::json!({
        "type":"user", "uuid":"u1", "timestamp":"2026-12-03T10:00:00Z",
        "message":{"role":"user","content":content}
    });
    fs::write(dir.join(format!("{name}.jsonl")), event.to_string())?;
    let result = cli.json(&[
        "collect",
        "--claude-session",
        name,
        "--claude-dir",
        "claude",
        "--data-rights",
        rights,
        "--sensitivity",
        sensitivity,
    ])?;
    assert_eq!(result["data_rights"], rights.replace('-', "_"));
    assert_eq!(result["sensitivity"], sensitivity);
    Ok(result["case_id"]
        .as_str()
        .ok_or("missing case ID")?
        .to_owned())
}

#[test]
fn improve_cli_validates_flags_before_opening_an_uninitialized_home() -> TestResult {
    let cli = CliFixture::new()?;
    for subcommand in ["cluster", "propose", "eval"] {
        cli.run(&["improve", subcommand, "--min-cases", "0"], 2)?;
    }
    for ratio in ["0", "51"] {
        cli.run(&["improve", "eval", "--holdout-ratio", ratio], 2)?;
    }
    for ratio in ["1", "50"] {
        cli.run(&["improve", "eval", "--holdout-ratio", ratio], 1)?;
    }
    assert!(!cli.path("home").exists());
    Ok(())
}

#[test]
fn improve_cli_reports_a_read_failure_for_a_missing_sqlite_schema() -> TestResult {
    let cli = CliFixture::new()?;
    fs::create_dir(cli.path("home"))?;
    fs::File::create(cli.path("home/index.sqlite"))?;
    for subcommand in ["cluster", "propose", "eval"] {
        let diagnostic = cli.run(&["improve", subcommand], 1)?;
        assert!(diagnostic.contains("cannot list searchable cards"));
    }
    Ok(())
}

#[test]
fn improve_cli_keeps_restricted_cases_out_of_clusters_drafts_and_eval() -> TestResult {
    let cli = CliFixture::new()?;
    let mut ids = [
        collect_failure(&cli, "issue-one", "own-open", "normal")?,
        collect_failure(&cli, "issue-two", "own-private", "normal")?,
    ];
    ids.sort();
    let baseline = cli.json(&["improve", "eval"])?;
    assert_eq!(baseline["total_searchable_cases"], 2);
    let hidden = [
        collect_failure(&cli, "issue-nda", "client-nda", "secret")?,
        collect_failure(&cli, "issue-secret", "own-open", "secret")?,
    ];
    let clusters = cli.json(&["improve", "cluster"])?;
    let tags = ["tls_protocol_error", "tuf_provenance_error"];
    assert_eq!(clusters.as_array().map(Vec::len), Some(tags.len()));
    let proposed = cli.json(&["improve", "propose", "--output-dir", "drafts"])?;
    assert_eq!(proposed.as_array().map(Vec::len), Some(tags.len()));
    assert_eq!(fs::read_dir(cli.path("drafts"))?.count(), tags.len());
    let markdown = cli.run(&["improve", "propose"], 0)?;
    for (i, tag) in tags.iter().enumerate() {
        assert_eq!(clusters[i]["error_tag"], *tag);
        assert_eq!(clusters[i]["case_ids"], serde_json::json!(ids));
        let proposal = &proposed[i];
        assert_eq!(proposal["error_tag"], *tag);
        let id = proposal["proposal_id"]
            .as_str()
            .ok_or("missing proposal ID")?;
        let text = fs::read_to_string(cli.path(&format!("drafts/{id}.md")))?;
        assert_eq!(proposal["markdown"], text);
        assert!(markdown.contains(&text));
        assert!(text.contains("Never Auto-Applied"));
        for case in &ids {
            assert!(text.contains(case));
        }
    }
    for case in &hidden {
        assert!(!clusters.to_string().contains(case));
        assert!(!proposed.to_string().contains(case));
        assert!(!markdown.contains(case));
    }
    assert_eq!(cli.json(&["improve", "eval"])?, baseline);
    assert_eq!(
        cli.json(&["improve", "cluster", "--min-cases", "3"])?,
        serde_json::json!([])
    );
    assert!(cli.run(&["improve", "cluster"], 0)?.contains(tags[0]));
    assert!(
        cli.run(&["improve", "eval", "--holdout-ratio", "25"], 0)?
            .contains("holdout")
    );
    cli.run(&["improve", "cluster", "--min-cases", "0"], 2)?;
    cli.run(&["improve", "eval", "--holdout-ratio", "51"], 2)?;
    Ok(())
}

const REPLICATE: [&str; 4] = ["replicate", CASE, "--secondary-dir", "backup"];

fn verify_gc_replication(cli: &CliFixture, replicated: bool) -> TestResult {
    let report = cli.json(&["gc", "--dry-run"])?;
    assert_eq!(report["delete_locked"], true);
    assert_eq!(report["eligible_count"], 0);
    let candidates = report["candidates"]
        .as_array()
        .ok_or("missing GC candidates")?;
    assert_eq!(candidates.len(), 2);
    for row in candidates {
        assert_eq!(row["case_id"], CASE);
        assert_eq!(row["revision"], 1);
        assert_eq!(row["eligible"], false);
        let reasons = row["block_reasons"]
            .as_array()
            .ok_or("missing GC reasons")?;
        assert_eq!(
            reasons.iter().any(|r| r == "missing_replicated_secondary"),
            !replicated
        );
    }
    Ok(())
}

#[test]
fn replicate_cli_verifies_both_domains_without_raw_key_and_repairs_on_rerun() -> TestResult {
    let cli = CliFixture::uploaded()?;
    verify_gc_replication(&cli, false)?;
    fs::rename(cli.path("home/keys/raw.agekey"), cli.path("offline-key"))?;
    let first = cli.json(&[&REPLICATE[..], &["--revision", "1"]].concat())?;
    assert_eq!(
        first,
        serde_json::json!({
            "case_id": CASE, "revision": 1, "primary_backend_id": "primary",
            "secondary_backend_id": "secondary", "replicated_objects": 5,
            "deduplicated_objects": 0, "verified_objects": 5, "state": "replicated_secondary"
        })
    );
    verify_gc_replication(&cli, true)?;
    let source = cli.path("home/vault");
    let backup = cli.path("backup");
    let manifest: tv_spec::CaseManifest = serde_json::from_slice(&fs::read(
        cli.path(&format!("home/staging/cases/{CASE}/rev-1/manifest.json")),
    )?)?;
    let reference = tv_vault::ref_rel_path(manifest.case_id(), manifest.revision());
    for name in ["vault.meta.json", &reference] {
        assert!(fs::read(source.join(name))? == fs::read(backup.join(name))?);
    }
    let mut raw = Vec::new();
    let mut sanitized = 0;
    for (path, digest) in manifest.files_blake3() {
        let domain = tv_vault::domain_for_staged_path(path)?;
        let rel = tv_vault::object_rel_path(domain, digest);
        let ct = fs::read(source.join(&rel))?;
        assert_ne!(ct.as_slice(), b"");
        assert!(ct == fs::read(backup.join(&rel))?);
        if domain == tv_spec::KeyDomain::Raw {
            raw.push(rel);
        } else {
            sanitized += 1;
        }
    }
    assert_eq!((raw.len(), sanitized), (2, 3));
    let repeat = cli.json(&REPLICATE)?;
    assert_eq!(repeat["verified_objects"], 5);
    assert_eq!(repeat["deduplicated_objects"], 5);
    assert_eq!(repeat["replicated_objects"], 0);
    let [oversized, damaged] = raw.as_slice() else {
        return Err("expected two raw objects".into());
    };
    fs::File::create(backup.join(oversized))?.set_len(257 * 1024 * 1024)?;
    let len = fs::metadata(backup.join(damaged))?.len();
    fs::File::create(backup.join(damaged))?.set_len(len)?;
    fs::write(backup.join(&reference), b"different ref")?;
    let repaired = cli.json(&REPLICATE)?;
    assert_eq!(repaired["replicated_objects"], 2);
    assert_eq!(repaired["deduplicated_objects"], 3);
    for rel in [oversized, damaged, &reference] {
        assert!(fs::read(source.join(rel))? == fs::read(backup.join(rel))?);
    }
    assert!(!cli.path("home/keys/raw.agekey").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn replicate_cli_rejects_external_symlinks_even_for_non_overlapping_destinations() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let external = TempDir::new()?;
    fs::create_dir(external.path().join("existing"))?;
    std::os::unix::fs::symlink(external.path(), cli.path("link"))?;
    for dir in ["link/new", "link/existing"] {
        cli.run(&["replicate", CASE, "--secondary-dir", dir], 2)?;
    }
    assert!(!external.path().join("new").exists());
    assert_eq!(fs::read_dir(external.path().join("existing"))?.count(), 0);
    verify_gc_replication(&cli, false)
}

#[test]
fn replicate_cli_refuses_unverified_revisions_and_overlapping_backends() -> TestResult {
    let cli = CliFixture::new()?;
    cli.collect()?;
    assert!(cli.run(&REPLICATE, 1)?.contains("distilled"));
    assert!(!cli.path("backup").exists());
    cli.run(&["upload-and-verify", CASE], 0)?;
    for dir in [
        "home/vault",
        "home",
        "home/vault/new/nested",
        "missing/../home/vault",
        "home/../backup",
    ] {
        cli.run(&["replicate", CASE, "--secondary-dir", dir], 2)?;
    }
    assert!(!cli.path("home/vault/new").exists());
    cli.run(&[&REPLICATE[..], &["--revision", "0"]].concat(), 2)?;
    for id in ["primary", " primary ", "", "  "] {
        cli.run(
            &[&REPLICATE[..], &["--secondary-backend-id", id]].concat(),
            2,
        )?;
    }
    assert!(!cli.path("backup").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(cli.path("home/vault"), cli.path("alias"))?;
        cli.run(&["replicate", CASE, "--secondary-dir", "alias/child"], 2)?;
        assert!(!cli.path("home/vault/child").exists());
        fs::create_dir(cli.path("backup"))?;
        symlink(cli.path("backup"), cli.path("link"))?;
        cli.run(&["replicate", CASE, "--secondary-dir", "link/."], 2)?;
        symlink(cli.path("home/vault/objects"), cli.path("backup/objects"))?;
        cli.run(&REPLICATE, 2)?;
        fs::create_dir(cli.path("linked"))?;
        fs::hard_link(
            cli.path("backup/vault.meta.json"),
            cli.path("linked/vault.meta.json"),
        )?;
        cli.run(&["replicate", CASE, "--secondary-dir", "linked"], 2)?;
    }
    verify_gc_replication(&cli, false)
}

#[test]
fn replicate_cli_checks_recipients_and_ref_before_advancing() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let metadata = cli.path("home/vault/vault.meta.json");
    let original = fs::read(&metadata)?;
    let mut meta: Value = serde_json::from_slice(&original)?;
    let sanitized = meta["sanitized_recipient"]
        .as_str()
        .ok_or("missing recipient")?;
    for invalid in [
        meta["sanitized_recipient"].clone(),
        Value::from(""),
        Value::from(format!(" {sanitized} ")),
    ] {
        meta["raw_recipient"] = invalid;
        fs::write(&metadata, serde_json::to_vec(&meta)?)?;
        cli.run(&REPLICATE, 1)?;
    }
    fs::write(&metadata, original)?;
    fs::create_dir_all(cli.path("backup"))?;
    let other = cli.path("backup/vault.meta.json");
    meta["raw_recipient"] = "different".into();
    fs::write(&other, serde_json::to_vec(&meta)?)?;
    cli.run(&REPLICATE, 1)?;
    assert!(!cli.path("backup/objects").exists());
    fs::copy(&metadata, &other)?;
    let keys = AgeSanitizedKeyRing::load_file(&cli.path("home/keys/sanitized.agekey"))?;
    let wrong = tv_vault::SanitizedKeyRing::encrypt_sanitized(&keys, b"{}")?;
    fs::write(
        cli.path(&format!("home/vault/refs/{CASE}/rev-1.json.age")),
        wrong,
    )?;
    assert!(cli.run(&REPLICATE, 1)?.contains("sha256 mismatch"));
    assert!(!cli.path("backup/refs").exists());
    verify_gc_replication(&cli, false)
}

#[test]
fn replicate_cli_advances_only_the_selected_revision() -> TestResult {
    let cli = CliFixture::uploaded()?;
    cli.collect()?;
    cli.run(&REPLICATE, 1)?;
    let result = cli.json(&[
        "replicate",
        CASE,
        "--secondary-dir",
        "another/nested/backup",
        "--revision",
        "1",
        "--secondary-backend-id",
        "external",
    ])?;
    assert_eq!(result["revision"], 1);
    assert_eq!(result["secondary_backend_id"], "external");
    let gc = cli.json(&["gc", "--dry-run"])?;
    let rows = gc["candidates"].as_array().ok_or("missing GC candidates")?;
    assert_eq!(rows.len(), 4);
    for row in rows {
        let expected = if row["revision"] == 1 {
            "replicated_secondary"
        } else {
            "distilled"
        };
        assert_eq!(row["state"], expected);
    }
    assert_eq!(gc["delete_locked"], true);
    Ok(())
}

#[test]
fn export_cli_rejects_restricted_explicit_ids_even_after_limit() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let restricted = collect_failure(&cli, "private-case", "client-nda", "secret")?;
    let args = [
        "export",
        "--format",
        "atif",
        "--output",
        "out",
        "--allow-export",
        "--allow-rights",
        "own-open",
        "--limit",
        "1",
    ];
    let error = cli.run(
        &[&args[..], &["--case-id", CASE, "--case-id", &restricted]].concat(),
        2,
    )?;
    assert!(error.contains("export refused"));
    assert!(!cli.path("out").exists());
    let report = cli.json(&args)?;
    assert_eq!(report["exported_cases"], 1);
    assert_eq!(report["skipped_cases"], 1);
    assert!(!fs::read_to_string(cli.path("out"))?.contains(&restricted));
    Ok(())
}
