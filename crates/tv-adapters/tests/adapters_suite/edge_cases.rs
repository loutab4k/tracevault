use std::fs;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use rusqlite::Connection;
use tempfile::TempDir;
use tv_adapters::{
    AdapterError, OpenCodeAdapter, SourceAdapter, StageOptions, T3Adapter, link_sessions,
    stage_case,
};
use tv_redact::RedactionEngine;
use tv_spec::{ArchivePolicy, DataRights, LinkConfidence, RevisionNumber, Sensitivity};

use super::{TestResult, sample_session, tool_event};

#[test]
fn t3_title_does_not_hide_the_tool_input_from_exclusions() -> TestResult {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("t3.db");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "CREATE TABLE orchestration_v2_projection_threads(thread_id TEXT, title TEXT);
         CREATE TABLE orchestration_v2_projection_turn_items(thread_id TEXT, turn_item_id TEXT, type TEXT, payload_json TEXT);
         INSERT INTO orchestration_v2_projection_threads VALUES ('a','Test');",
    )?;
    for (kind, payload) in [
        (
            "dynamic_tool",
            r#"{"title":"Read private contents","input":{"path":"keys/id"}}"#,
        ),
        (
            "file_change",
            r#"{"title":"Updated file","changes":[{"path":"keys/id"}]}"#,
        ),
        (
            "command_execution",
            r#"{"input":"cat keys/id","output":"private contents"}"#,
        ),
    ] {
        conn.execute(
            "INSERT INTO orchestration_v2_projection_turn_items VALUES ('a', ?1, ?1, ?2)",
            [kind, payload],
        )?;
    }
    drop(conn);
    let session = T3Adapter::new(db).load_session("a")?;
    let linked = link_sessions(session, vec![], LinkConfidence::Exact)?;
    let policy = ArchivePolicy::parse_toml("exclude_paths = ['keys/**']")?;
    let opts = StageOptions {
        repo_policy: Some(&policy),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
    assert_eq!(staged.events.len(), 3);
    for event in staged.events {
        assert_eq!(
            event.content, "[REDACTED:EXCLUDED_PATH]",
            "{}",
            event.span_id
        );
    }
    assert_eq!(staged.manifest.sensitivity(), Sensitivity::Secret);
    Ok(())
}

#[test]
fn path_arguments_survive_quoting_nesting_and_repeated_json_keys() -> TestResult {
    let tmp = TempDir::new()?;
    let mut sample = sample_session()?;
    sample.events = [
        r#"{"path":"secrets/a","path":"visible","text":"private"}"#,
        r#"{"arguments":"{\"path\":\"secrets/b\"}"}"#,
        r#"{"cmd":"cat './secrets/c'"}"#,
        r#"{"argv":["cat","secrets/d"]}"#,
        "--- \"a/secrets/e f\"\n+++ b/new",
        r#"{"filePath":"secrets\\g"}"#,
        r#"{"target": "secrets/h", "unterminated":"#,
        r#"{"path":"file:///work/demo/secrets/i"}"#,
        r#"{"cmd":"type secrets\\j::$DATA"}"#,
        r#"{"path":"src/current.rs","result":"visible"}"#,
    ]
    .iter()
    .enumerate()
    .map(|(i, content)| tool_event(&format!("item-{i}"), content))
    .collect();
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let policy = ArchivePolicy::parse_toml("exclude_paths = ['/work/demo/secrets/**']")?;
    let opts = StageOptions {
        user_policy: Some(&policy),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
    assert_eq!(staged.events.len(), 10);
    for event in &staged.events[..9] {
        assert_eq!(
            event.content, "[REDACTED:EXCLUDED_PATH]",
            "{}",
            event.span_id
        );
    }
    assert!(staged.events[9].content.contains("visible"));
    Ok(())
}

#[test]
fn directory_root_and_lexical_alias_are_excluded() -> TestResult {
    let tmp = TempDir::new()?;
    let redactor = RedactionEngine::default_engine()?;
    let policy = ArchivePolicy::parse_toml("exclude_paths = ['/work/private/**']")?;
    let opts = StageOptions {
        repo_policy: Some(&policy),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    for cwd in [
        "/work/private",
        "/work/data/../private",
        "/work/a/../private/dir",
    ] {
        let mut sample = sample_session()?;
        sample.cwd = Some(cwd.into());
        let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
        assert!(
            matches!(
                stage_case(&linked, &redactor, None, &opts),
                Err(AdapterError::ExcludedPath(_))
            ),
            "{cwd}"
        );
    }
    Ok(())
}

#[test]
fn undated_leaders_follow_the_first_date_and_ties_preserve_adapter_order() -> TestResult {
    let mut sample = sample_session()?;
    sample.events = [
        ("undated", ""),
        ("malformed", "bad"),
        ("first", "2026-03-01T04:30:01Z"),
        ("tied", "2026-03-01T12:30:01+08:00"),
        ("tail", ""),
    ]
    .map(|(id, ts)| {
        let mut event = tool_event(id, "ok");
        ts.clone_into(&mut event.ts);
        event
    })
    .into();
    let tmp = TempDir::new()?;
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let repo = ArchivePolicy::parse_toml("default_sensitivity = 'normal'")?;
    let user = ArchivePolicy::parse_toml("data_rights = 'own_open'")?;
    let opts = StageOptions {
        user_policy: Some(&user),
        repo_policy: Some(&repo),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
    let ids = staged
        .events
        .iter()
        .map(|event| event.span_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["first", "undated", "malformed", "tied", "tail"]);
    assert_eq!(staged.manifest.data_rights(), DataRights::OwnOpen);
    Ok(())
}

#[test]
fn opencode_native_message_errors_survive_a_missing_part_and_a_later_repair() -> TestResult {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("oc.db");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "CREATE TABLE session(id TEXT PRIMARY KEY);
         CREATE TABLE message(id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
         CREATE TABLE part(id TEXT PRIMARY KEY, message_id TEXT, time_created INTEGER, data TEXT);
         INSERT INTO session VALUES ('id');
         INSERT INTO message VALUES ('m1','id',10,'{\"role\":\"assistant\",\"error\":{\"name\":\"APIError\",\"message\":\"server unavailable\"}}');",
    )?;
    drop(conn);
    let adapter = OpenCodeAdapter::new(db.clone());
    assert_eq!(adapter.load_session("id")?.outcome, "failed");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "INSERT INTO message VALUES ('m2','id',15,'{\"role\":\"assistant\"}');
         INSERT INTO part VALUES ('p','m2',16,'{\"type\":\"text\",\"text\":\"Fixed\"}');",
    )?;
    drop(conn);
    assert_eq!(adapter.load_session("id")?.outcome, "success");
    Ok(())
}

#[test]
fn claude_api_error_is_not_an_assistant_resolution() -> TestResult {
    let tmp = TempDir::new()?;
    fs::write(
        tmp.path().join("failed.jsonl"),
        r#"{"type":"assistant","isApiErrorMessage":true,"message":{"content":"temporary outage"}}"#,
    )?;
    let adapter = tv_adapters::ClaudeAdapter::new(tmp.path().to_path_buf());
    assert_eq!(adapter.load_session("failed")?.outcome, "failed");
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_cannot_evade_its_deadline_by_closing_both_pipes() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new()?;
    let binary = tmp.path().join("adapter");
    fs::write(&binary, "#!/bin/sh\nexec >/dev/null 2>&1\nexec sleep 3\n")?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
    let plugin =
        tv_adapters::PluginAdapter::new("silent", binary)?.with_timeout(Duration::from_millis(300));
    let started = Instant::now();
    assert!(
        matches!(plugin.discover(), Err(AdapterError::PluginProtocol(ref msg)) if msg.contains("timed out"))
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    Ok(())
}

#[test]
fn unrelated_json_lines_remain_visible_and_plaintext_commands_cannot_leak() -> TestResult {
    let mut sample = sample_session()?;
    sample.events = vec![
        tool_event("safe", "{\"path\":\"public/ok\"}\n{\"status\":true}"),
        tool_event("shell", "cat secrets/keys\nprivate data"),
        tool_event("missing", "{\"cmd\":\"cat public/ok\"}"),
    ];
    let tmp = TempDir::new()?;
    let policy = ArchivePolicy::parse_toml("exclude_paths = ['secrets/**']")?;
    let opts = StageOptions {
        repo_policy: Some(&policy),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
    assert_eq!(
        staged.events[0].content,
        linked.sessions[0].events[0].raw_content
    );
    assert_eq!(staged.events[1].content, "[REDACTED:EXCLUDED_PATH]");
    assert_eq!(
        staged.events[2].content,
        linked.sessions[0].events[2].raw_content
    );
    Ok(())
}

#[test]
fn apostrophes_inside_double_quotes_do_not_bypass_path_exclusions() -> TestResult {
    let mut sample = sample_session()?;
    sample.events = [
        r#"cat "don't touch" "secrets/my key.pem""#,
        r#"grep "it's" secrets/key.pem"#,
        r#"python3 -c "print('don't')" .env"#,
        r#"cat "a \"b\"" "secrets/my key.pem""#,
        r#"cat 'a\' "secrets/my key.pem""#,
        r#"cat "don't touch" "src/public file.rs""#,
    ]
    .iter()
    .enumerate()
    .map(|(i, content)| tool_event(&format!("q-{i}"), content))
    .collect();
    let tmp = TempDir::new()?;
    let policy =
        ArchivePolicy::parse_toml("exclude_paths = ['secrets/**', 'secrets/my key.pem', '.env*']")?;
    let opts = StageOptions {
        repo_policy: Some(&policy),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
    for event in &staged.events[..5] {
        assert_eq!(
            event.content, "[REDACTED:EXCLUDED_PATH]",
            "{}",
            event.span_id
        );
    }
    assert_eq!(
        staged.events[5].content,
        r#"cat "don't touch" "src/public file.rs""#
    );
    Ok(())
}

#[test]
fn posix_escapes_and_windows_verbatim_paths_do_not_bypass_exclusions() -> TestResult {
    let mut sample = sample_session()?;
    sample.events = [
        r#"echo don\'t && cat "secrets/my key.pem""#,
        r#"cat a\"b "secrets/my key.pem""#,
        r"cat my\ secrets/key.pem",
        r"cat s\ecrets/key.pem",
        r"cat .e\nv",
        "cat \"secrets/\\\nkey.pem\"",
        r#"{"command":"cat \"secrets/\\\nkey.pem\""}"#,
        r#"type "\\?\C:\secrets\key.pem""#,
        r"type C:\secrets\key.pem",
        r#"echo don\'t && cat "src/public file.rs""#,
    ]
    .iter()
    .enumerate()
    .map(|(i, content)| tool_event(&format!("esc-{i}"), content))
    .collect();
    let tmp = TempDir::new()?;
    let policy = ArchivePolicy::parse_toml(
        "exclude_paths = ['secrets/**', 'my secrets/**', 'C:/secrets/**', '.env*']",
    )?;
    let opts = StageOptions {
        repo_policy: Some(&policy),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
    for event in &staged.events[..9] {
        assert_eq!(
            event.content, "[REDACTED:EXCLUDED_PATH]",
            "{}",
            event.span_id
        );
    }
    assert_eq!(
        staged.events[9].content,
        r#"echo don\'t && cat "src/public file.rs""#
    );
    Ok(())
}

#[test]
fn exclusion_command_lexer_scales_linearly_on_100kb_quotes_and_backslashes() -> TestResult {
    let mut sample = sample_session()?;
    let noise = r#"echo "don't" 'a\' \\ "#.repeat(5000);
    let mut payload = String::with_capacity(noise.len() + 32);
    payload.push_str(&noise);
    payload.push_str(r#" && cat "secrets/key.pem""#);
    assert!(payload.len() >= 100_000);
    sample.events = vec![tool_event("big", &payload)];
    let tmp = TempDir::new()?;
    let policy = ArchivePolicy::parse_toml("exclude_paths = ['secrets/**']")?;
    let opts = StageOptions {
        repo_policy: Some(&policy),
        ..StageOptions::new(tmp.path(), RevisionNumber::new(1)?)
    };
    let linked = link_sessions(sample, vec![], LinkConfidence::Exact)?;
    let engine = RedactionEngine::default_engine()?;
    let start = Instant::now();
    let staged = stage_case(&linked, &engine, None, &opts)?;
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(staged.events[0].content, "[REDACTED:EXCLUDED_PATH]");
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn escaped_prefix_words_never_mask_excluded_paths(
        word in r"[a-zA-Z0-9_]{1,12}",
        escape_style in 0_u8..4,
    ) {
        let prefix = match escape_style {
            0 => format!(r"echo {word}\'s"),
            1 => format!(r#"echo {word}\"x"#),
            2 => format!(r#"echo "{word}'s""#),
            _ => format!(r"echo '{word}\'"),
        };
        let command = format!(r#"{prefix} && cat "secrets/my key.pem""#);
        let mut sample = sample_session().map_err(|e| TestCaseError::fail(e.to_string()))?;
        sample.events = vec![tool_event("prop-1", &command)];
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let policy = ArchivePolicy::parse_toml("exclude_paths = ['secrets/**']")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let opts = StageOptions {
            repo_policy: Some(&policy),
            ..StageOptions::new(tmp.path(), RevisionNumber::new(1)
                .map_err(|e| TestCaseError::fail(e.to_string()))?)
        };
        let linked = link_sessions(sample, vec![], LinkConfidence::Exact)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let engine = RedactionEngine::default_engine()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let staged = stage_case(&linked, &engine, None, &opts)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(staged.events[0].content.as_str(), "[REDACTED:EXCLUDED_PATH]");
    }
}
