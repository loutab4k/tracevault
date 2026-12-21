use std::fs;

use chrono::{Duration, SecondsFormat, Utc};
use serde_json::Value;

use super::{CASE, CliFixture, TestResult};

fn write_claude_session(
    cli: &CliFixture,
    name: &str,
    cwd: &std::path::Path,
    ts: &str,
    text: &str,
) -> TestResult {
    let dir = cli.path("claude/proj");
    fs::create_dir_all(&dir)?;
    let event = serde_json::json!({
        "type": "user",
        "uuid": format!("u-{name}"),
        "cwd": cwd.display().to_string(),
        "timestamp": ts,
        "message": {"role": "user", "content": text}
    });
    fs::write(dir.join(format!("{name}.jsonl")), format!("{event}\n"))?;
    Ok(())
}

fn setup_worktree(
    cli: &CliFixture,
    origin: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let main_repo = cli.path("repos/bikspliff");
    fs::create_dir_all(main_repo.join(".git/worktrees/wt-1"))?;
    fs::write(
        main_repo.join(".git/config"),
        format!("[remote \"origin\"]\n\turl = {origin}\n"),
    )?;
    let wt_dir = cli.path("worktrees/wt-1");
    fs::create_dir_all(&wt_dir)?;
    fs::write(main_repo.join(".git/worktrees/wt-1/commondir"), "../..\n")?;
    fs::write(
        wt_dir.join(".git"),
        format!(
            "gitdir: {}\n",
            main_repo.join(".git/worktrees/wt-1").display()
        ),
    )?;
    Ok(wt_dir)
}

#[test]
fn worktree_nda_repo_rules_and_path_rules_enforce_across_discover_collect_and_sync() -> TestResult {
    let cli = CliFixture::new()?;
    let wt_dir = setup_worktree(&cli, "https://github.com/Bikspliff/landing.git")?;

    let path_client = cli.path("Projects/worktrees/client-secret");
    fs::create_dir_all(&path_client)?;
    #[cfg(unix)]
    let alias_cwd = {
        use std::os::unix::fs::symlink;
        let alias = cli.path("innocent-link");
        symlink(&path_client, &alias)?;
        alias.join("sub-branch")
    };
    #[cfg(not(unix))]
    let alias_cwd = path_client.join("sub-branch");

    let repo_policy_sub = cli.path("repos/with-policy/packages/web");
    fs::create_dir_all(&repo_policy_sub)?;
    fs::create_dir_all(cli.path("repos/with-policy/.git"))?;
    fs::write(
        cli.path("repos/with-policy/.archive-policy.toml"),
        "data_rights = \"client_nda\"\n",
    )?;
    #[cfg(unix)]
    let policy_alias = {
        use std::os::unix::fs::symlink;
        let link = cli.path("web-link");
        symlink(&repo_policy_sub, &link)?;
        link.join("deleted-sub")
    };
    #[cfg(not(unix))]
    let policy_alias = repo_policy_sub.join("deleted-sub");

    let old_ts = "2026-12-01T10:00:00Z";
    write_claude_session(
        &cli,
        "wt-sess",
        &wt_dir,
        old_ts,
        "Confidential Bikspliff Plan",
    )?;
    write_claude_session(&cli, "path-sess", &alias_cwd, old_ts, "Secret Path Plan")?;
    write_claude_session(
        &cli,
        "repo-link-sess",
        &policy_alias,
        old_ts,
        "Symlinked Subdir Plan",
    )?;

    fs::create_dir_all(cli.path("home"))?;
    fs::write(
        cli.path("home/policy.toml"),
        r#"
schema_version = "0.2"
data_rights = "own_private"
allow_export = false

[[repo_rules]]
pattern = "github.com/bikspliff/*"
data_rights = "client_nda"

[[path_rules]]
pattern = "~/Projects/worktrees/client-*/**"
data_rights = "client_nda"
"#,
    )?;

    let discovered = cli.json(&["discover", "--source", "claude", "--claude-dir", "claude"])?;
    let rows = discovered.as_array().ok_or("expected array")?;
    assert_eq!(rows.len(), 3);
    for row in rows {
        assert_eq!(row["title"], "[vault_only]", "{row}");
    }

    let collected = cli.json(&[
        "collect",
        "--claude-session",
        "wt-sess",
        "--claude-dir",
        "claude",
        "--data-rights",
        "own-open",
    ])?;
    assert_eq!(collected["data_rights"], "client_nda");
    assert_eq!(collected["sensitivity"], "secret");

    let synced = cli.json(&["sync", "--source", "claude", "--claude-dir", "claude"])?;
    assert_eq!(synced["discovered"], 3);
    assert_eq!(synced["collected"], 2);
    assert_eq!(synced["skipped"], 1);
    let listed = cli.json(&["list"])?;
    for row in listed.as_array().ok_or("expected list array")? {
        assert_eq!(row["data_rights"], "client_nda", "{row}");
        assert_eq!(row["sensitivity"], "secret", "{row}");
        assert_eq!(row["title"], "[vault_only]", "{row}");
    }
    Ok(())
}

#[test]
fn retroactive_repo_rules_veto_blocks_export_and_invalid_rules_fail_closed() -> TestResult {
    let cli = CliFixture::uploaded()?;
    fs::write(
        cli.path("home/policy.toml"),
        r#"
schema_version = "0.2"
allow_export = true

[[repo_rules]]
pattern = "github.com/acme/*"
data_rights = "own_private"
"#,
    )?;

    let private_err = cli.run(
        &[
            "export",
            "--format",
            "sft",
            "--output",
            "open-only.jsonl",
            "--allow-rights",
            "own-open",
            "--case-id",
            CASE,
        ],
        2,
    )?;
    assert!(private_err.contains("export refused"), "{private_err}");
    assert!(!cli.path("open-only.jsonl").exists());

    let allowed_private = cli.json(&[
        "export",
        "--format",
        "sft",
        "--output",
        "with-private.jsonl",
        "--allow-rights",
        "own-open,own-private",
        "--case-id",
        CASE,
    ])?;
    assert_eq!(allowed_private["exported_cases"], 1);

    fs::write(
        cli.path("home/policy.toml"),
        r#"
schema_version = "0.2"
allow_export = true

[[repo_rules]]
pattern = "github.com/acme/*"
allow_export = false
"#,
    )?;

    let err = cli.run(
        &[
            "export",
            "--format",
            "sft",
            "--output",
            "out.jsonl",
            "--allow-rights",
            "own-open",
            "--case-id",
            CASE,
        ],
        2,
    )?;
    assert!(err.contains("export refused"), "{err}");
    assert!(!cli.path("out.jsonl").exists());

    let bulk = cli.json(&[
        "export",
        "--format",
        "sft",
        "--output",
        "bulk.jsonl",
        "--allow-rights",
        "own-open",
    ])?;
    assert_eq!(bulk["exported_cases"], 0);
    assert_eq!(bulk["skipped_cases"], 1);

    let bad_repo_dir = cli.path("bad-repo-policy");
    fs::create_dir_all(&bad_repo_dir)?;
    fs::write(
        bad_repo_dir.join(".archive-policy.toml"),
        "[[repo_rules]]\npattern = \"github.com/acme/*\"\ndata_rights = \"client_nda\"\n",
    )?;
    write_claude_session(
        &cli,
        "bad-repo-sess",
        &bad_repo_dir,
        "2026-12-01T10:00:00Z",
        "Hi",
    )?;
    let repo_rule_err = cli.run(
        &[
            "collect",
            "--claude-session",
            "bad-repo-sess",
            "--claude-dir",
            "claude",
        ],
        2,
    )?;
    assert!(
        repo_rule_err.contains("vault policy.toml"),
        "{repo_rule_err}"
    );

    let fresh = CliFixture::new()?;
    fs::create_dir_all(fresh.path("home"))?;
    fs::create_dir_all(fresh.path("empty"))?;
    fs::write(
        fresh.path("home/policy.toml"),
        r#"
schema_version = "0.2"
allow_export = true

[[repo_rules]]
pattern = "github.com/SuperSecretClient/[unclosed"
data_rights = "client_nda"
"#,
    )?;
    for cmd in [
        &["discover", "--source", "claude", "--claude-dir", "empty"][..],
        &["sync", "--source", "claude", "--claude-dir", "empty"][..],
        &[
            "collect",
            "--claude-session",
            "missing",
            "--claude-dir",
            "empty",
        ][..],
        &[
            "export",
            "--format",
            "sft",
            "--output",
            "bad.jsonl",
            "--allow-rights",
            "own-open",
        ][..],
    ] {
        let stderr = fresh.run(cmd, 2)?;
        assert!(!stderr.contains("SuperSecretClient"), "{stderr}");
        assert!(stderr.contains("entry 1"), "{stderr}");
    }
    assert!(!fresh.path("home/index.sqlite").exists());
    assert!(!fresh.path("home/keys").exists());

    let out = fresh.command().args(["doctor", "--json"]).output()?;
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["healthy"], false);
    assert!(!String::from_utf8_lossy(&out.stdout).contains("SuperSecretClient"));
    Ok(())
}

#[test]
fn sync_enforces_min_idle_minutes_and_exclusive_sync_lock() -> TestResult {
    let cli = CliFixture::new()?;
    let work = cli.path("work");
    fs::create_dir_all(&work)?;
    let now = Utc::now();
    let recent_ts = (now - Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let old_ts = (now - Duration::minutes(45)).to_rfc3339_opts(SecondsFormat::Secs, true);
    write_claude_session(&cli, "active-now", &work, &recent_ts, "Active session")?;
    write_claude_session(&cli, "idle-old", &work, &old_ts, "Idle session")?;

    cli.run(
        &[
            "sync",
            "--source",
            "claude",
            "--claude-dir",
            "claude",
            "--min-idle-minutes",
            "99999999999999999",
        ],
        2,
    )?;

    let summary = cli.json(&[
        "sync",
        "--source",
        "claude",
        "--claude-dir",
        "claude",
        "--min-idle-minutes",
        "15",
    ])?;
    assert_eq!(summary["discovered"], 2);
    assert_eq!(summary["filtered"], 1);
    assert_eq!(summary["collected"], 1);

    let zero_summary = cli.json(&[
        "sync",
        "--source",
        "claude",
        "--claude-dir",
        "claude",
        "--min-idle-minutes",
        "0",
    ])?;
    assert_eq!(zero_summary["discovered"], 2);
    assert_eq!(zero_summary["filtered"], 0);
    assert_eq!(zero_summary["collected"], 1);
    assert_eq!(zero_summary["skipped"], 1);

    let lock_path = cli.path("home/sync.lock");
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)?;
    held.lock()?;
    let err = cli.run(&["sync", "--source", "claude", "--claude-dir", "claude"], 1)?;
    assert!(err.contains("already running"), "{err}");
    drop(held);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_file(&lock_path)?;
        let decoy = cli.path("decoy");
        fs::write(&decoy, b"")?;
        symlink(&decoy, &lock_path)?;
        let err = cli.run(&["sync", "--source", "claude", "--claude-dir", "claude"], 1)?;
        assert!(err.contains("regular non-symlink"), "{err}");
    }
    Ok(())
}
