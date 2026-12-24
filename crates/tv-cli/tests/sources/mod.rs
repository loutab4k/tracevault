mod gemini_zed;

use std::fs;

#[cfg(unix)]
use serde_json::Value;

use super::{CliFixture, TestResult, workspace_root};

#[test]
fn explicit_opencode_schema_errors_are_visible_in_discover_and_doctor() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let wrong = workspace_root().join("fixtures/t3-codex-basic/inputs/t3/statev2.sqlite");
    let discover = cli.run(
        &[
            "discover",
            "--source",
            "opencode",
            "--opencode-db",
            &wrong.to_string_lossy(),
        ],
        1,
    )?;
    assert!(
        discover.contains("opencode") && discover.contains("session"),
        "{discover}"
    );
    let out = cli
        .command()
        .args(["doctor", "--json", "--opencode-db"])
        .arg(wrong)
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stdout)?.contains("opencode discovery failed"));
    rusqlite::Connection::open(cli.path("bad.db"))?
        .execute_batch(r#"CREATE VIEW session AS SELECT * FROM "private-payload""#)?;
    let error = cli.run(
        &[
            "discover",
            "--source",
            "opencode",
            "--opencode-db",
            "bad.db",
        ],
        1,
    )?;
    assert!(!error.contains("private-payload"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_watermark_skips_load_reloads_changes_and_never_echoes_stderr() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::new()?;
    let bin = cli.path("tracevault-adapter-fixture");
    let script = r#"#!/bin/sh
set -eu
read -r stamp < stamp
if [ "$1" = discover ]; then
    printf '{"native_id":"a1","title":"Fixture","updated_at":"%s"}\n' "$stamp"
else
    printf 'load\n' >> calls
    printf '{"native_id":"a1","title":"Fixture","created_at":"2026-03-11T00:00:00Z","updated_at":"%s","events":[{"span_id":"e1","ts":"2026-03-11T00:00:00Z","actor":"user","type":"message","content":"Fix a typo"}]}\n' "$stamp"
fi
"#;
    fs::write(&bin, script)?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
    let run = |args: &[&str]| cli.command().args(args).output();
    fs::write(cli.path("stamp"), "2026-03-11T00:00:00Z\n")?;
    let out = run(&["discover", "--source", "plugin", "--json"])?;
    let sessions: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(sessions[0]["source"], "fixture");
    assert_eq!(sessions[0]["native_id"], "a1");
    assert!(!cli.path("home").exists());
    for (stamp, count) in [("2026-03-11", 1), ("2026-03-11", 0), ("2026-03-12", 1)] {
        fs::write(cli.path("stamp"), format!("{stamp}T00:00:00Z\n"))?;
        let out = run(&[
            "sync",
            "--source",
            "plugin",
            "--json",
            "--since",
            "2026-03-11",
        ])?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(report["collected"], count);
        assert_eq!(report["skipped"], 1 - count);
    }
    let out = run(&["sync", "--source", "plugin"])?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stderr)?.contains("fixture"));
    assert_eq!(fs::read_to_string(cli.path("calls"))?, "load\nload\n");
    assert_eq!(cli.json(&["status"])?["total_revisions"], 2);
    fs::write(
        &bin,
        "#!/bin/sh\necho 'private-plugin-stderr' >&2\nexit 1\n",
    )?;
    let doctor = run(&["doctor"])?;
    assert!(doctor.status.success());
    assert!(String::from_utf8(doctor.stdout)?.contains("plugin:fixture"));
    let out = run(&["discover", "--source", "plugin", "--json"])?;
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr)?;
    assert!(err.contains("plugin") && !err.contains("private-plugin-stderr"));
    Ok(())
}

#[test]
fn invalid_sync_flags_do_not_initialize_the_home() -> TestResult {
    let cli = CliFixture::new()?;
    for args in [
        &["--purge-staging"][..],
        &["--since", "yesterday"],
        &["--since", "-2d"],
        &["--since", "2026-02-29"],
        &["--secondary-url", "https://invalid.test"],
        &["--secondary-token-env", "MISSING"],
    ] {
        cli.run(&[&["sync", "--source", "plugin"][..], args].concat(), 2)?;
        assert!(!cli.path("home").exists());
    }
    Ok(())
}

#[test]
fn discovery_redacts_repository_fields_and_masks_restricted_titles_before_display() -> TestResult {
    let cli = CliFixture::new()?;
    let dir = cli.path("claude/project");
    let repo = cli.path("repo");
    fs::create_dir_all(&dir)?;
    fs::create_dir(&repo)?;
    let policy = repo.join(".archive-policy.toml");
    let event = serde_json::json!({
        "type":"user","uuid":"u1","timestamp":"2026-03-11T00:00:00Z","cwd":repo,
        "message":{"role":"user","content":"Fix confidential-marker in tool"}
    });
    fs::write(dir.join("session.jsonl"), event.to_string())?;
    let args = ["discover", "--source", "claude", "--claude-dir", "claude"];
    fs::write(&policy, "redact_extra_patterns = ['confidential-marker']")?;
    let output = cli.run(&args, 0)?;
    assert!(!output.contains("confidential-marker") && output.contains("session"));
    fs::write(&policy, "data_rights = 'client_nda'")?;
    let rows = cli.json(&args)?;
    assert_eq!(rows[0]["title"], "[vault_only]");
    assert_eq!(rows[0]["native_id"], "session");
    assert!(!cli.path("home").exists());
    Ok(())
}
