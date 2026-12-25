use super::{TestResult, workspace_root};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::Value;
use tempfile::TempDir;
use tv_cli::paths::VaultPaths;
use tv_cli::run_from_args;
use tv_cli::tui::{DetailTab, TuiApp, render_app};
use tv_gateway::{AgentReadGateway, Gateway, GatewayDeps};
use tv_index::{
    DEFAULT_CACHE_MAX_BYTES, ReadOnlySqliteIndex, SearchQuery, SecureCache, SqliteIndex,
};
use tv_vault::{AgeSanitizedKeyRing, LocalFsVault};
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
    assert_eq!(miss_json["fetch_source"], "vault_object");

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
    assert_eq!(hit_json["fetch_source"], "cache_hit");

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
    assert_eq!(gc_no_flag.exit_code, 0);

    let gc_exec = run_from_args(["tracevault", "--vault-home", home_s, "gc", "--execute"]).await;
    assert_eq!(gc_exec.exit_code, 2);
    Ok(())
}

pub(super) fn gateway(
    home: &std::path::Path,
) -> super::TestValue<AgentReadGateway<ReadOnlySqliteIndex, LocalFsVault, AgeSanitizedKeyRing>> {
    let paths = VaultPaths::resolve(Some(home), None);
    let idx = SqliteIndex::open_readonly(&paths.index_db)?;
    let vault = LocalFsVault::open_existing(&paths.vault_dir)?;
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
    Ok(gw)
}

async fn verify_headless_tui(home: &std::path::Path) -> TestResult {
    let gw = gateway(home)?;
    let stats = gw.index().stats()?;
    let initial = gw.search_cases(&SearchQuery::default())?;
    let mut app = TuiApp::new(stats, initial);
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
    assert!(gc_buf.contains("Dry run · deletion locked"));
    app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    term.draw(|f| render_app(f, &app))?;
    let gc_scrolled = buffer_to_string(term.backend());
    assert!(gc_scrolled.contains("dry_run_mode_v0.2"));

    app.handle_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
    assert!(app.is_help());
    term.draw(|f| render_app(f, &app))?;
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.is_help());
    app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
    assert!(app.should_quit());
    Ok(())
}

pub(super) fn buffer_to_string(backend: &TestBackend) -> String {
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
