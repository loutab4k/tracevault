use super::TestResult;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;
use tv_cli::run_from_args;
use tv_vault::AgeSanitizedKeyRing;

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
    let claude_event = serde_json::json!({
        "type": "user",
        "uuid": "u1",
        "cwd": repo_dir.to_string_lossy(),
        "timestamp": "2026-12-03T10:00:00Z",
        "message": {"role": "user", "content": "NDA workflow check"}
    });
    fs::write(
        claude_proj.join("sess-nda.jsonl"),
        format!("{claude_event}\n"),
    )?;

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
    let doc_report: serde_json::Value = serde_json::from_str(&doc_uninit.stdout)?;
    let status_of = |name: &str| {
        doc_report["checks"]
            .as_array()
            .and_then(|checks| checks.iter().find(|c| c["name"] == name))
            .map(|c| (c["ok"].as_bool(), c["status"].as_str()))
    };
    assert_eq!(
        status_of("vault_home_dir"),
        Some((Some(false), Some("fail")))
    );
    assert_eq!(status_of("sqlite_index"), Some((Some(false), Some("skip"))));
    assert_eq!(
        status_of("split_key_cas_vault"),
        Some((Some(false), Some("skip")))
    );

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

#[test]
fn a_repository_veto_survives_later_grants_and_omissions() -> TestResult {
    use tv_index::{IndexReader, SqliteIndex};
    use tv_spec::CaseId;
    let cli = super::CliFixture::new()?;
    let project = cli.path("claude/project");
    let repo = cli.path("repo");
    fs::create_dir_all(&project)?;
    fs::create_dir(&repo)?;
    let event = serde_json::json!({
        "type":"user","uuid":"u1","timestamp":"2026-12-03T10:00:00Z","cwd":repo,
        "message":{"role":"user","content":"Check export eligibility"}
    });
    fs::write(project.join("example.jsonl"), event.to_string())?;
    for (policy, allowed) in [
        ("", true),
        ("allow_export = false", false),
        ("allow_export = true", false),
        ("", false),
    ] {
        fs::write(repo.join(".archive-policy.toml"), policy)?;
        let result = cli.json(&[
            "collect",
            "--claude-session",
            "example",
            "--claude-dir",
            "claude",
            "--data-rights",
            "own-open",
        ])?;
        let id = CaseId::parse(result["case_id"].as_str().ok_or("case id")?)?;
        let index = SqliteIndex::open_readonly(&cli.path("home/index.sqlite"))?;
        let row = index.get_case(&id)?.ok_or("indexed case")?;
        assert_eq!(row.allow_export, allowed);
        assert_eq!(result["data_rights"], "own_open");
    }
    Ok(())
}

#[test]
fn human_case_summaries_do_not_execute_terminal_escape_sequences() -> TestResult {
    let cli = super::CliFixture::new()?;
    let dir = cli.path("claude/project");
    fs::create_dir_all(&dir)?;
    let event = serde_json::json!({
        "type":"user","uuid":"u1","timestamp":"2026-03-11T00:00:00Z",
        "message":{"role":"user","content":"Fix \u{1b}[2J issue \u{202e} text"}
    });
    fs::write(dir.join("case.jsonl"), event.to_string())?;
    cli.run(
        &[
            "collect",
            "--claude-session",
            "case",
            "--claude-dir",
            "claude",
        ],
        0,
    )?;
    for command in ["list", "search", "discover"] {
        let args = if command == "discover" {
            vec![command, "--source", "claude", "--claude-dir", "claude"]
        } else {
            vec![command]
        };
        let output = cli.run(&args, 0)?;
        assert!(output.contains("issue"));
        assert!(!output.contains(['\u{1b}', '\u{202e}']));
    }
    Ok(())
}
