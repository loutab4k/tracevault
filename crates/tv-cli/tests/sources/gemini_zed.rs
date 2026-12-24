use std::fs;
use std::path::Path;

use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::{CliFixture, TestResult, TestValue};

const SOURCES: [(&str, &str); 2] = [("gemini-cli", "--gemini-session"), ("zed", "--zed-thread")];
const PATHS: [&str; 4] = ["--gemini-dir", "gemini", "--zed-db", "threads.db"];
const TITLE: &str =
    "Check \x1b[31mcolor\u{202e}\nrepo-marker user-marker API_KEY=private_value_998877";
const UPDATED: &str = "2026-03-11T00:00:00Z";
const ID: &str = "session-1";

#[cfg(target_os = "macos")]
const DEFAULT_ZED: &str = "Library/Application Support/Zed/threads/threads.db";
#[cfg(target_os = "windows")]
const DEFAULT_ZED: &str = "AppData/Local/Zed/threads/threads.db";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const DEFAULT_ZED: &str = ".local/share/zed/threads/threads.db";

fn sessions() -> TestValue<CliFixture> {
    let cli = CliFixture::new()?;
    let repo = cli.path("repo/nested");
    fs::create_dir_all(&repo)?;
    let chats = cli.path("gemini/project/chats");
    fs::create_dir_all(&chats)?;
    let header = json!({
        "sessionId": ID, "projectHash": "project", "directories": [repo],
        "startTime": UPDATED, "lastUpdated": UPDATED, "summary": TITLE
    });
    let message = json!({"id":"u", "type":"user", "timestamp":UPDATED, "content":TITLE});
    fs::write(
        chats.join("session.jsonl"),
        format!("{header}\n{message}\n"),
    )?;

    let db = Connection::open(cli.path("threads.db"))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE threads(id TEXT PRIMARY KEY, summary TEXT, updated_at TEXT,
                              folder_paths TEXT, data_type TEXT, data BLOB);",
    )?;
    let thread = json!({
        "version":"0.3.0", "messages":[{"User":{"id":"u","content":[{"Text":TITLE}]}}]
    });
    db.execute(
        "INSERT INTO threads VALUES (?1, ?2, ?3, ?4, 'json', ?5)",
        params![
            ID,
            TITLE,
            UPDATED,
            repo.to_string_lossy(),
            serde_json::to_vec(&thread)?
        ],
    )?;
    Ok(cli)
}

fn policies(cli: &CliFixture, repo: &str, user: &str) -> TestResult {
    fs::write(
        cli.path("repo/.archive-policy.toml"),
        format!("redact_extra_patterns = ['repo-marker']\n{repo}"),
    )?;
    fs::write(
        cli.path("home/policy.toml"),
        format!("redact_extra_patterns = ['user-marker']\n{user}"),
    )?;
    Ok(())
}

fn assert_redacted(value: &str) {
    assert!(value.contains("Check"));
    assert!(value.contains("[REDACTED:ENV_SECRET]"));
    assert_eq!(value.matches("[REDACTED:CUSTOM_SECRET]").count(), 2);
    for marker in ["repo-marker", "user-marker", "private_value_998877"] {
        assert!(!value.contains(marker));
    }
}

fn assert_no_sidecars(db: &Path) {
    for suffix in ["-shm", "-wal"] {
        let mut path = db.as_os_str().to_owned();
        path.push(suffix);
        assert!(
            !Path::new(&path).exists(),
            "unexpected SQLite {suffix} file"
        );
    }
}

#[test]
fn discovery_filters_redacts_and_sanitizes_before_rendering_both_formats() -> TestResult {
    let cli = sessions()?;
    cli.run(&["init"], 0)?;
    policies(&cli, "", "")?;
    for (name, _) in SOURCES {
        let args = [&["discover", "--source", name][..], &PATHS].concat();
        let rows = cli.json(&args)?;
        assert_eq!(rows.as_array().ok_or("sessions")?.len(), 1);
        assert_eq!(rows[0]["source"], name);
        assert_eq!(rows[0]["native_id"], ID);
        let title = rows[0]["title"].as_str().ok_or("title")?;
        assert_redacted(title);
        assert!(!title.contains(['\x1b', '\u{202e}', '\n']));
        let output = cli.run(&args, 0)?;
        assert_eq!(output.lines().count(), 1);
        assert!(output.contains(title));
    }
    for (repo, user) in [
        ("data_rights = 'client_nda'", ""),
        ("", "default_sensitivity = 'secret'"),
    ] {
        policies(&cli, repo, user)?;
        let rows = cli.json(&[&["discover"][..], &PATHS].concat())?;
        let rows = rows.as_array().ok_or("sessions")?;
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row["title"] == "[vault_only]"));
    }
    Ok(())
}

fn check_staging(cli: &CliFixture, id: &str, source: &str) -> TestResult {
    assert!(id.starts_with(&format!("2026-03-11_{source}_")));
    let dir = cli.path(&format!("home/staging/cases/{id}/rev-1"));
    let event: Value = serde_json::from_slice(&fs::read(dir.join("sanitized/events.jsonl"))?)?;
    assert_eq!(event["source"], source);
    assert_redacted(event["content"].as_str().ok_or("event content")?);
    Ok(())
}

#[test]
fn collect_applies_both_policy_layers_despite_more_permissive_flags() -> TestResult {
    let cli = sessions()?;
    cli.run(&["init"], 0)?;
    policies(
        &cli,
        "data_rights = 'own_private'",
        "default_sensitivity = 'secret'",
    )?;
    for (name, flag) in SOURCES {
        let args = [
            &[
                "collect",
                flag,
                ID,
                "--data-rights",
                "own-open",
                "--sensitivity",
                "normal",
            ][..],
            &PATHS,
        ]
        .concat();
        let receipt = cli.json(&args)?;
        assert_eq!(receipt["data_rights"], "own_private");
        assert_eq!(receipt["sensitivity"], "secret");
        assert_eq!(receipt["events"], 1);
        check_staging(&cli, receipt["case_id"].as_str().ok_or("case id")?, name)?;
    }
    assert_eq!(cli.json(&["status"])?["vault_only_cases"], 2);
    assert_no_sidecars(&cli.path("threads.db"));
    Ok(())
}

#[test]
fn sync_keeps_distinct_watermarks_and_hides_restricted_cases() -> TestResult {
    let cli = sessions()?;
    cli.run(&["init"], 0)?;
    policies(&cli, "data_rights = 'client_nda'", "")?;
    for (name, _) in SOURCES {
        let args = [&["sync", "--source", name][..], &PATHS].concat();
        for collected in [1, 0] {
            let report = cli.json(&args)?;
            assert_eq!(report["discovered"], 1);
            assert_eq!(report["collected"], collected);
            assert_eq!(report["skipped"], 1 - collected);
        }
    }
    let rows = cli.json(&["list"])?;
    let rows = rows.as_array().ok_or("cases")?;
    assert_eq!(rows.len(), 2);
    for (name, _) in SOURCES {
        let case = rows
            .iter()
            .find(|row| row["case_id"].as_str().is_some_and(|id| id.contains(name)))
            .ok_or("missing synced case")?;
        assert_eq!(case["data_rights"], "client_nda");
        assert_eq!(case["title"], "[vault_only]");
        check_staging(&cli, case["case_id"].as_str().ok_or("case id")?, name)?;
    }
    assert_eq!(cli.json(&["search", "Check"])?, json!([]));
    assert_no_sidecars(&cli.path("threads.db"));
    Ok(())
}

fn doctor(cli: &CliFixture, flags: &[&str], code: i32) -> TestValue<String> {
    let out = cli
        .command()
        .args(["doctor", "--json"])
        .args(flags)
        .output()?;
    assert_eq!(out.status.code(), Some(code));
    assert!(!String::from_utf8(out.stderr)?.contains("private-"));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["healthy"], code == 0);
    let rendered = report.to_string();
    assert!(!rendered.contains("private-") && !rendered.contains("private_value_998877"));
    let check = report["checks"]
        .as_array()
        .ok_or("checks")?
        .iter()
        .find(|c| c["name"] == "local_sources_detected")
        .ok_or("local sources")?;
    assert_eq!(check["ok"], code == 0);
    Ok(check["detail"].as_str().ok_or("detail")?.to_owned())
}

#[test]
fn doctor_counts_explicit_sessions_but_only_detects_default_files() -> TestResult {
    let cli = sessions()?;
    cli.run(&["init"], 0)?;
    let db = cli.path("threads.db");
    let before = fs::read(&db)?;
    assert_eq!(
        doctor(&cli, &PATHS, 0)?,
        "gemini-cli (1 sessions), zed (1 sessions)"
    );
    assert_eq!(fs::read(&db)?, before);
    assert_no_sidecars(&db);

    let default = cli.path(DEFAULT_ZED);
    fs::create_dir_all(default.parent().ok_or("database parent")?)?;
    fs::create_dir(cli.path(".gemini"))?;
    fs::rename(cli.path("gemini"), cli.path(".gemini/tmp"))?;
    fs::rename(&db, &default)?;
    for (name, _) in SOURCES {
        let rows = cli.json(&["discover", "--source", name])?;
        assert_eq!(rows[0]["source"], name);
        assert_eq!(rows[0]["native_id"], ID);
    }
    fs::write(&default, "private-invalid-database")?;
    assert_eq!(doctor(&cli, &[], 0)?, "gemini-cli, zed");
    assert!(doctor(&cli, &["--zed-db", DEFAULT_ZED], 1)?.contains("zed discovery failed"));
    assert_eq!(fs::read_to_string(&default)?, "private-invalid-database");
    assert_no_sidecars(&default);
    Ok(())
}

#[test]
fn zed_idle_wal_with_leftover_sidecars_never_writes_to_the_source() -> TestResult {
    let cli = sessions()?;
    cli.run(&["init"], 0)?;
    let db = cli.path("threads.db");
    let before = fs::read(&db)?;
    let journal = cli.path("threads.db-journal");
    fs::write(&journal, [])?;
    assert_eq!(
        doctor(&cli, &["--zed-db", "threads.db"], 0)?,
        "zed (1 sessions)"
    );
    assert_no_sidecars(&db);
    assert_eq!(fs::metadata(&journal)?.len(), 0);

    for contents in [b"private-inconsistent-journal".as_slice(), &[0; 512]] {
        fs::write(&journal, contents)?;
        let detail = doctor(&cli, &["--zed-db", "threads.db"], 1)?;
        assert!(detail.contains("zed discovery failed"));
        assert!(detail.contains("inconsistent sidecars"), "{detail}");
        assert_no_sidecars(&db);
        assert_eq!(fs::read(&journal)?, contents);
    }

    fs::write(&journal, [])?;
    let shm = cli.path("threads.db-shm");
    let wal = cli.path("threads.db-wal");
    let original = vec![0; 32 * 1024];
    fs::write(&shm, &original)?;
    fs::write(&wal, [])?;
    let rows = cli.json(&["discover", "--source", "zed", "--zed-db", "threads.db"])?;
    assert_eq!(rows[0]["native_id"], ID);
    assert_eq!(fs::read(&shm)?, original);
    assert_eq!(fs::metadata(&wal)?.len(), 0);
    assert_eq!(fs::read(&db)?, before);
    Ok(())
}

#[test]
fn zed_rollback_journal_snapshot_exposes_only_committed_threads() -> TestResult {
    let cli = sessions()?;
    let db = cli.path("threads.db");
    let writer = Connection::open(&db)?;
    writer.execute_batch(
        "PRAGMA journal_mode=DELETE;
         BEGIN IMMEDIATE;
         UPDATE threads SET summary='uncommitted';",
    )?;
    let journal = cli.path("threads.db-journal");
    let before = fs::read(&journal)?;
    assert_ne!(before.len(), 0);
    let args = ["discover", "--source", "zed", "--zed-db", "threads.db"];
    let rows = cli.json(&args)?;
    assert!(
        rows[0]["title"]
            .as_str()
            .is_some_and(|s| s.starts_with("Check"))
    );
    assert_eq!(fs::read(&journal)?, before);
    assert_no_sidecars(&db);
    writer.execute_batch("COMMIT")?;
    assert_eq!(cli.json(&args)?[0]["title"], "uncommitted");
    Ok(())
}

#[test]
fn zed_data_home_is_platform_specific_and_empty_values_use_the_default() -> TestResult {
    let cli = sessions()?;
    let (env_var, alt_rel) = if cfg!(target_os = "windows") {
        ("LOCALAPPDATA", "data/Zed/threads/threads.db")
    } else {
        ("XDG_DATA_HOME", "data/zed/threads/threads.db")
    };
    let alt = cli.path(alt_rel);
    fs::create_dir_all(alt.parent().ok_or("database parent")?)?;
    fs::rename(cli.path("threads.db"), &alt)?;
    let discover = |value: &Path| -> TestValue<Value> {
        let out = cli
            .command()
            .env(env_var, value)
            .args(["discover", "--source", "zed", "--json"])
            .output()?;
        assert!(out.status.success());
        Ok(serde_json::from_slice(&out.stdout)?)
    };
    let rows = discover(&cli.path("data"))?;
    if cfg!(target_os = "macos") {
        assert_eq!(rows, json!([]));
    } else {
        assert_eq!(rows[0]["native_id"], ID);
    }
    let default = cli.path(DEFAULT_ZED);
    fs::create_dir_all(default.parent().ok_or("database parent")?)?;
    fs::rename(&alt, &default)?;
    assert_eq!(discover(Path::new(""))?[0]["native_id"], ID);
    assert_no_sidecars(&default);
    Ok(())
}

#[test]
fn malformed_or_missing_sources_fail_without_printing_private_data() -> TestResult {
    let cli = sessions()?;
    cli.run(&["init"], 0)?;
    let db = cli.path("threads.db");
    Connection::open(&db)?.execute(
        "UPDATE threads SET data=?1",
        [b"private-payload".as_slice()],
    )?;
    for (args, code) in [
        (["collect", "--zed-thread", ID, "--zed-db", "threads.db"], 2),
        (["sync", "--source", "zed", "--zed-db", "threads.db"], 1),
    ] {
        let error = cli.run(&args, code)?;
        assert!(error.contains("malformed source record"));
        assert!(!error.contains("private-payload"));
    }
    fs::write(
        cli.path("gemini/project/chats/session.jsonl"),
        "private-payload {",
    )?;
    let err = cli.run(
        &["collect", "--gemini-session", ID, "--gemini-dir", "gemini"],
        2,
    )?;
    assert!(err.contains("session not found") && !err.contains("private-payload"));
    let gemini = ["--source", "gemini-cli", "--gemini-dir", "gemini"];
    assert_eq!(cli.json(&[&["discover"][..], &gemini].concat())?, json!([]));
    assert_eq!(
        cli.json(&[&["sync"][..], &gemini].concat())?["discovered"],
        0
    );
    assert_eq!(
        doctor(&cli, &["--gemini-dir", "gemini"], 0)?,
        "gemini-cli (0 sessions)"
    );
    assert!(
        doctor(&cli, &["--gemini-dir", "threads.db"], 1)?.contains("gemini-cli discovery failed")
    );
    Connection::open(cli.path("wrong.db"))?.execute_batch("CREATE TABLE unrelated(id)")?;
    for path in ["missing.db", "wrong.db", "gemini"] {
        let detail = doctor(&cli, &["--zed-db", path], 1)?;
        assert!(detail.contains("zed discovery failed"));
        let err = cli.run(&["discover", "--source", "zed", "--zed-db", path], 1)?;
        assert!(err.contains("zed discovery failed") && !err.contains("private-payload"));
        assert_no_sidecars(&cli.path(path));
    }
    assert!(!cli.path("missing.db").exists());
    Ok(())
}

#[test]
fn zed_schema_diagnostics_do_not_echo_sqlite_input() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    Connection::open(cli.path("bad.db"))?
        .execute_batch(r#"CREATE VIEW threads AS SELECT * FROM "private-payload""#)?;
    for (args, code) in [
        (["discover", "--source", "zed", "--zed-db", "bad.db"], 1),
        (["sync", "--source", "zed", "--zed-db", "bad.db"], 1),
        (["collect", "--zed-thread", ID, "--zed-db", "bad.db"], 2),
    ] {
        let error = cli.run(&args, code)?;
        assert!(error.contains("SQLite source query failed") && !error.contains("private-payload"));
        let json_error = cli.run(&[&["--json"][..], &args].concat(), code)?;
        assert_eq!(
            serde_json::from_str::<Value>(&json_error)?["error"],
            error.trim()
        );
    }
    assert!(doctor(&cli, &["--zed-db", "bad.db"], 1)?.contains("zed discovery failed"));
    Ok(())
}

#[test]
fn collect_rejects_reserved_plugin_names_and_conflicting_selectors_before_init() -> TestResult {
    let cli = CliFixture::new()?;
    for (name, flag) in SOURCES {
        let err = cli.run(
            &[
                "collect",
                "--plugin-name",
                name,
                "--plugin-bin",
                "./absent",
                "--plugin-session",
                ID,
            ],
            2,
        )?;
        assert!(err.contains("reserved for a built-in adapter"));
        for other in ["--claude-session", "--plugin-name"] {
            let err = cli.run(&["collect", flag, ID, other, "another"], 2)?;
            assert!(err.contains("specify only one source flag"));
            assert!(err.contains("--gemini-session") && err.contains("--zed-thread"));
        }
    }
    let err = cli.run(&["collect"], 2)?;
    assert!(err.contains("--gemini-session") && err.contains("--zed-thread"));
    let err = cli.run(&["collect", "--gemini-session", ID, "--zed-thread", ID], 2)?;
    assert!(err.contains("specify only one source flag"));
    assert!(!cli.path("home").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn colliding_path_plugins_are_never_listed_or_executed() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::new()?;
    for (name, _) in SOURCES {
        let path = cli.path(&format!("tracevault-adapter-{name}"));
        fs::write(&path, "#!/bin/sh\nprintf invoked > called\nexit 1\n")?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    assert_eq!(cli.json(&["discover", "--source", "plugin"])?, json!([]));
    assert_eq!(cli.json(&["sync", "--source", "plugin"])?["discovered"], 0);
    assert_eq!(doctor(&cli, &[], 0)?, "none detected");
    assert!(!cli.path("called").exists());
    Ok(())
}
