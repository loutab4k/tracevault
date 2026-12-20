use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use serde_json::json;
use tempfile::TempDir;
use tv_adapters::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, GeminiCliAdapter, SourceAdapter, SourceSession,
    StageOptions, hash::sha256_digest, link_sessions, stage_case,
};
use tv_redact::RedactionEngine;
use tv_spec::{Actor, EventType, LinkConfidence, RevisionNumber};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn project() -> io::Result<(TempDir, PathBuf, GeminiCliAdapter)> {
    let root = TempDir::new()?;
    let chats = root.path().join("project/chats");
    fs::create_dir_all(&chats)?;
    let adapter = GeminiCliAdapter::new(root.path().to_owned());
    Ok((root, chats, adapter))
}

fn content(session: &SourceSession) -> Vec<&str> {
    session
        .events
        .iter()
        .map(|e| e.raw_content.as_str())
        .collect()
}

#[test]
fn replay_preserves_upsert_order_and_applies_patches_in_sequence() -> TestResult {
    let (_root, chats, adapter) = project()?;
    fs::write(
        chats.join("session-unrelated-name.jsonl"),
        br#"{"sessionId":"chat","projectHash":"p","summary":"old","messages":[{"id":"a","type":"user","content":"old"}]}
{"id":"b","type":"gemini","content":"before"}
{"id":"c","type":"warning","content":"discard"}
{"id":"d","type":"info","content":"fourth"}
{"id":"e","type":"gemini","content":"fifth"}
{"id":"keep","type":"info","content":"untouched"}
{"id":"b","type":"gemini","content":"second"}
{"$patch":{"id":"a","content":[{"text":"new "},{"text":"question"}]}}
{"$patch":{"id":"d","content":"temp","updates":[{"id":"d","content":"edited"},{"id":"absent","content":"ignored"}],"removeIds":["c"],"orderIds":["e","missing","d","e","c"]}}
{"$set":{"summary":"  ","directories":["", "  ", "/repo"],"lastUpdated":"2026-03-01T00:00:00Z"}}
{"id":"f","type":"error","content":"lost"}
{"id":"g","type":"info","content":"lost as well"}
{"$rewindTo":"f","$patch":{"id":"b","content":"wrong"}}
{"id":"h","type":"warning","content":"after rewind"}
"#,
    )?;
    let session = adapter.load_session("chat")?;
    assert_eq!(
        content(&session),
        [
            "new question",
            "second",
            "untouched",
            "fifth",
            "edited",
            "after rewind"
        ]
    );
    assert_eq!(session.first_user_text, "new question");
    assert_eq!(session.title, session.first_user_text);
    assert_eq!(session.updated_at, "2026-03-01T00:00:00Z");
    assert_eq!(session.cwd.as_deref(), Some(Path::new("/repo")));
    assert_eq!(session.events[4].actor, Actor::System);
    assert_eq!(session.events[5].actor, Actor::System);
    assert_eq!(session.events[5].event_type, EventType::Message);
    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].title, session.title);
    assert_eq!(discovered[0].cwd, session.cwd);
    assert_eq!(discovered[0].updated_at, session.updated_at);
    Ok(())
}

#[test]
fn unknown_rewind_clears_history_and_set_messages_replaces_it() -> TestResult {
    let (_root, chats, adapter) = project()?;
    let path = chats.join("a.jsonl");
    let mut file = File::create(&path)?;
    file.write_all(
        br#"{"sessionId":"chat","projectHash":"p","startTime":"start"}
{"id":"one","type":"user","content":"discard"}
{"$rewindTo":"absent"}
"#,
    )?;
    let cleared = adapter.load_session("chat")?;
    assert_eq!(cleared.events, []);
    assert_eq!(cleared.title, "chat");
    file.write_all(br#"{"id":"one","type":"user","content":"new"}
{"$set":{"messages":[{"id":"two","type":"user","content":"checkpoint"},{"id":"err","type":"error","content":"failure"}]}}
{"sessionId":"chat","projectHash":"p","messages":[{"id":"x","type":"info","content":"still here"}]}
{"$set":{"summary":"Checkpoint summary"}}
"#)?;
    let session = adapter.load_session("chat")?;
    assert_eq!(session.created_at, "start");
    assert_eq!(session.title, "Checkpoint summary");
    assert_eq!(session.first_user_text, "checkpoint");
    assert_eq!(content(&session), ["checkpoint", "failure", "still here"]);
    assert_eq!(session.events[1].actor, Actor::System);
    assert_eq!(session.events[1].event_type, EventType::Error);
    assert_eq!(session.outcome, "failed");
    Ok(())
}

#[test]
fn subagent_maps_thoughts_tokens_and_patched_tool_results_once() -> TestResult {
    let (_root, chats, adapter) = project()?;
    let nested = chats.join("parent");
    fs::create_dir(&nested)?;
    let path = nested.join("child.jsonl");
    let raw = br#"{"sessionId":"child","projectHash":"p","kind":"subagent","directories":["/workspace"],"subagentMetadata":{"agentName":"helper","parentSessionId":"parent","model":"fallback"}}
{"id":"u","type":"user","timestamp":"t0","content":[{"text":"inspect"}]}
{"id":"m","type":"gemini","timestamp":"t1","model":"first","content":"answer","tokens":{"input":28,"output":2,"total":30},"thoughts":[{"subject":"Check","description":"reason","timestamp":"thought"},{"description":"next"},{"subject":" "}],"toolCalls":[{"id":"a","name":"read","args":{"path":"x"},"timestamp":"t2","status":"success","result":"old"},{"id":"b","name":"build","args":{},"status":"failed"}]}
{"$patch":{"id":"m","toolCalls":[{"id":"a","result":[{"functionResponse":{"name":"read","response":{"output":"contents"}}}]},{"id":"missing","result":"ignore"}]}}
{"$patch":{"updates":[{"id":"m","toolCalls":[{"id":"b","result":[{"text":"failure"}]}]}]}}
{"id":"n","type":"gemini","model":"first","content":"","tokens":{"total":3},"thoughts":[{"subject":"retry"}]}
{"id":"o","type":"gemini","model":"second","content":"","toolCalls":[{"id":"c","name":"pending","args":{},"status":"executing"}]}
"#;
    fs::write(&path, raw)?;
    let session = adapter.load_session("child")?;
    assert_eq!(
        session.linked_native_ids,
        [("gemini-cli".to_owned(), "parent".to_owned())]
    );
    assert_eq!(session.models, ["first", "second", "fallback"]);
    assert_eq!(session.cwd.as_deref(), Some(Path::new("/workspace")));
    assert_eq!(session.outcome, "failed");
    let events = &session.events;
    assert_eq!(events.len(), 10);
    assert!(events.iter().all(|e| e.source == "gemini-cli"));
    assert_eq!(events[0].actor, Actor::User);
    assert_eq!(events[0].ts, "t0");
    assert_eq!(events[1].actor, Actor::Assistant);
    assert_eq!(events[1].event_type, EventType::Message);
    assert_eq!(events[1].reasoning.as_deref(), Some("Check\nreason"));
    assert_eq!(events[1].ts, "thought");
    assert_eq!(events[2].reasoning.as_deref(), Some("next"));
    assert_eq!(events[2].ts, "t1");
    assert_eq!(events[3].raw_content, "answer");
    assert_eq!(events[3].tokens, Some(30));
    assert_eq!(events[8].tokens, Some(3));
    assert_eq!(events.iter().filter_map(|e| e.tokens).sum::<u64>(), 33);
    assert_eq!(events[4].raw_content, r#"{"path":"x"}"#);
    assert_eq!(events[4].ts, "t2");
    for (i, id, name, text, event_type, code) in [
        (4, "a", "read", "contents", EventType::ToolResult, 0),
        (6, "b", "build", "failure", EventType::Error, 1),
    ] {
        let call = &events[i];
        let result = &events[i + 1];
        assert_eq!(call.span_id, format!("gemini-cli:tool:{id}"));
        assert_eq!(call.actor, Actor::Assistant);
        assert_eq!(call.event_type, EventType::ToolCall);
        assert_eq!(call.tool_name.as_deref(), Some(name));
        assert_eq!(result.actor, Actor::Tool);
        assert_eq!(result.event_type, event_type);
        assert_eq!(result.tool_name, call.tool_name);
        assert_eq!(
            result.parent_span_id.as_deref(),
            Some(call.span_id.as_str())
        );
        assert_eq!(result.exit_code, Some(code));
        assert_eq!(result.raw_content, text);
    }
    assert_eq!(events[9].event_type, EventType::ToolCall);
    assert_eq!(adapter.discover()?[0].native_id, "child");
    assert_eq!(session.raw_artifact.source_path, path);
    assert_eq!(session.raw_artifact.raw_bytes.as_ref(), raw);
    assert_eq!(session.raw_artifact.raw_sha256, sha256_digest(raw)?);
    Ok(())
}

#[test]
fn tool_only_turns_distinguish_terminal_failures_from_unknown_status() -> TestResult {
    let (_root, chats, adapter) = project()?;
    fs::write(
        chats.join("a.jsonl"),
        br#"{"sessionId":"tools","projectHash":"p"}
{"id":"m","type":"gemini","tokens":{"total":11},"toolCalls":[{"id":"a","name":"run","args":{},"status":"error"},{"id":"b","name":"run","args":{},"status":"cancelled"},{"id":"c","name":"run","args":{},"resultDisplay":{"lines":3}},{"id":"d","name":"run","args":{},"status":"completed","result":null,"resultDisplay":"done"}]}
"#,
    )?;
    let session = adapter.load_session("tools")?;
    assert_eq!(session.events.len(), 8);
    assert_eq!(session.events[0].tokens, Some(11));
    for i in [1, 3] {
        assert_eq!(session.events[i].exit_code, Some(1));
        assert_eq!(session.events[i].event_type, EventType::Error);
    }
    assert_eq!(session.events[5].exit_code, None);
    assert_eq!(session.events[5].raw_content, r#"{"lines":3}"#);
    assert_eq!(session.events[7].exit_code, Some(0));
    assert_eq!(session.events[7].raw_content, "done");
    assert_eq!(session.outcome, "success");
    Ok(())
}

#[test]
fn legacy_pretty_json_preserves_bytes_and_truncates_the_user_title_by_character() -> TestResult {
    let (_root, chats, adapter) = project()?;
    let text = "з".repeat(165);
    let data = serde_json::to_vec_pretty(&json!({
        "sessionId": "old:1", "startTime": "then", "lastUpdated": "now",
        "messages": [
            {"id":"a","type":"user","content":"  "},
            {"id":"b","type":"user","content":[],"displayContent":[{"text":text}]},
            {"id":"c","type":"gemini","content":"reply"}
        ]
    }))?;
    let path = chats.join("historical.json");
    fs::write(&path, &data)?;
    for source in [
        adapter,
        GeminiCliAdapter::new(chats.clone()),
        GeminiCliAdapter::new(chats.parent().ok_or("no project")?.to_owned()),
    ] {
        assert_eq!(source.source_name(), "gemini-cli");
        let session = source.load_session("old:1")?;
        assert_eq!(session.first_user_text, text);
        assert_eq!(session.title, "з".repeat(160));
        assert_eq!(source.discover()?[0].title, session.title);
        assert_eq!(session.created_at, "then");
        assert_eq!(session.updated_at, "now");
        assert_eq!(session.source, source.source_name());
        assert_eq!(session.native_id, "old:1");
        let artifact = session.raw_artifact;
        assert_eq!(artifact.artifact_id, "gemini-cli:old:1");
        assert_eq!(artifact.source, source.source_name());
        assert_eq!(artifact.storage_kind, "file");
        assert_eq!(artifact.raw_filename.as_str(), "gemini_cli_old_1.json");
        assert_eq!(artifact.source_path, path);
        assert_eq!(artifact.raw_sha256, sha256_digest(&data)?);
        assert_eq!(artifact.raw_bytes.as_ref(), data);
        assert!(source.native_delete_command("old:1").is_none());
    }
    assert_eq!(fs::read(path)?, data);
    assert_eq!(fs::read_dir(chats)?.count(), 1);
    Ok(())
}

#[test]
fn discovery_and_load_choose_the_same_preferred_file_across_projects() -> TestResult {
    let (root, chats, adapter) = project()?;
    let other = root.path().join("another/chats");
    fs::create_dir_all(&other)?;
    for (dir, filename, id, date) in [
        (&chats, "legacy.json", "dup", "2026-03-01"),
        (&chats, "late.jsonl", "dup", "2026-02-01"),
        (&other, "winner.jsonl", "dup", "2026-02-01"),
        (&other, "earlier.jsonl", "dup", "2026-01-01"),
        (&other, "z.jsonl", "z", "2026-02-01"),
        (&chats, "a.jsonl", "a", "2026-02-01"),
        (&chats, "new.json", "new", "2026-04-01"),
    ] {
        fs::write(
            dir.join(filename),
            json!({
                "sessionId":id, "projectHash":"p", "summary":filename, "lastUpdated":date
            })
            .to_string(),
        )?;
    }
    let found = adapter.discover()?;
    assert_eq!(
        found
            .iter()
            .map(|s| s.native_id.as_str())
            .collect::<Vec<_>>(),
        ["new", "a", "dup", "z"]
    );
    assert!(found.iter().all(|s| s.source == "gemini-cli"));
    let session = adapter.load_session("dup")?;
    assert_eq!(session.title, "winner.jsonl");
    assert_eq!(found[2].title, session.title);
    assert_eq!(session.raw_artifact.source_path, other.join("winner.jsonl"));
    assert_eq!(
        session.raw_artifact.raw_filename.as_str(),
        "gemini_cli_dup.jsonl"
    );
    Ok(())
}

#[test]
fn ignores_corrupt_lines_partial_rewrites_and_invalid_session_ids() -> TestResult {
    let (root, chats, adapter) = project()?;
    let valid = br#"{"sessionId":"ignore","projectHash":"p"}"#;
    for name in [
        "x.tmp-123.jsonl",
        "old.unreadable-1.json",
        "session.jsonl.bak",
        "session.JSON",
    ] {
        fs::write(chats.join(name), valid)?;
    }
    fs::write(root.path().join("project/outside.json"), valid)?;
    fs::write(chats.join("blank.json"), r#"{"sessionId":"  "}"#)?;
    fs::write(chats.join("junk.jsonl"), b"{\nnull\n[]\r\n")?;
    fs::write(
        chats.join("bad.jsonl"),
        br#"{"sessionId":"../outside","projectHash":"p"}"#,
    )?;
    let bytes = b"{\"sessionId\":\"ok\",\"projectHash\":\"p\"}\r\n\n\xff\nnot-json\n\
        {\"id\":\"a\",\"$patch\":null,\"type\":\"user\",\"content\":\"wrong\"}\n\
        {\"id\":\"b\",\"type\":\"user\",\"content\":\"retained\"}\n{\"incomplete\":";
    fs::write(chats.join("fine.jsonl"), bytes)?;
    let found = adapter.discover()?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].native_id, "ok");
    let session = adapter.load_session("ok")?;
    assert_eq!(content(&session), ["retained"]);
    assert_eq!(session.raw_artifact.raw_bytes.as_ref(), bytes);
    for id in [
        "ignore",
        "../outside",
        "..\\outside",
        "/absolute",
        ".",
        "",
        "fine",
    ] {
        assert!(matches!(
            adapter.load_session(id),
            Err(AdapterError::NotFound(_))
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn ignores_symlinks_at_every_scanned_directory_and_file() -> TestResult {
    use std::os::unix::fs::symlink;
    let (root, chats, adapter) = project()?;
    let outside = TempDir::new()?;
    let target = outside.path().join("chats");
    fs::create_dir(&target)?;
    let transcript = target.join("t.jsonl");
    fs::write(&transcript, br#"{"sessionId":"link","projectHash":"p"}"#)?;
    symlink(&transcript, chats.join("file.jsonl"))?;
    symlink(&target, chats.join("nested"))?;
    symlink(outside.path(), root.path().join("linked-project"))?;
    fs::create_dir(root.path().join("other"))?;
    let linked = root.path().join("other/chats");
    symlink(&target, &linked)?;
    symlink(&chats, chats.join("cycle"))?;
    fs::write(
        chats.join("real.jsonl"),
        br#"{"sessionId":"real","projectHash":"p"}"#,
    )?;
    let found = adapter.discover()?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].native_id, "real");
    for path in [
        linked.clone(),
        linked.join(""),
        root.path().join("linked-project/chats"),
    ] {
        assert_eq!(GeminiCliAdapter::new(path).discover()?, []);
    }
    for source in [adapter, GeminiCliAdapter::new(linked)] {
        assert!(matches!(
            source.load_session("link"),
            Err(AdapterError::NotFound(_))
        ));
    }
    Ok(())
}

#[test]
fn metadata_updates_are_shallow_and_do_not_execute_recorded_commands() -> TestResult {
    let (root, chats, adapter) = project()?;
    let marker = root.path().join("should-not-exist");
    let fake = concat!("sk-", "proj-", "synthetic-only");
    let records = [
        json!({"sessionId":"old","projectHash":"p","subagentMetadata":{"parentSessionId":"stale"}}),
        json!({"$set":{"sessionId":"real","subagentMetadata":{"model":"confirmed","error":fake}}}),
        json!({"id":"a","type":"gemini","model":"confirmed","toolCalls":[
            {"id":"x","name":"run_shell_command","args":{"command":format!("touch {}", marker.display()), "value":fake}}]}),
        json!({"id":"b","type":"gemini","model":" ","tokens":{"total":7}}),
    ];
    let raw = records
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(chats.join("old.jsonl"), &raw)?;
    let session = adapter.load_session("real")?;
    assert_eq!(session.models, ["confirmed"]);
    assert_eq!(session.linked_native_ids, []);
    assert_eq!(session.outcome, "failed");
    assert_eq!(session.events[0].event_type, EventType::ToolCall);
    assert_eq!(session.events[1].tokens, Some(7));
    assert_eq!(
        session.raw_artifact.raw_sha256,
        sha256_digest(raw.as_bytes())?
    );
    assert!(
        matches!(adapter.load_session(fake), Err(AdapterError::NotFound(message)) if !message.contains(fake))
    );
    let staging = TempDir::new()?;
    let linked = link_sessions(session, vec![], LinkConfidence::Exact)?;
    let staged = stage_case(
        &linked,
        &RedactionEngine::new(&[fake.to_owned()])?,
        None,
        &StageOptions::new(staging.path(), RevisionNumber::new(1)?),
    )?;
    let sanitized = fs::read_to_string(staged.stage_dir.join("sanitized/events.jsonl"))?;
    assert!(!sanitized.contains(fake));
    assert!(sanitized.contains("[REDACTED:"));
    let archived = fs::read(staged.stage_dir.join("raw/gemini_cli_real.jsonl"))?;
    assert!(archived == raw.as_bytes());
    assert!(!marker.exists());
    Ok(())
}

#[test]
fn rejects_oversized_transcripts_without_hiding_other_sessions_or_leaking_input() -> TestResult {
    let (_root, chats, adapter) = project()?;
    let mut file = File::create(chats.join("large.jsonl"))?;
    file.write_all(
        b"{\"sessionId\":\"too-big\",\"projectHash\":\"p\",\"summary\":\"private-marker\"}\n",
    )?;
    file.set_len(DEFAULT_MAX_DECOMPRESSED_BYTES)?;
    assert_eq!(adapter.discover()?[0].native_id, "too-big");
    file.set_len(DEFAULT_MAX_DECOMPRESSED_BYTES + 1)?;
    fs::write(
        chats.join("small.jsonl"),
        br#"{"sessionId":"small","projectHash":"p"}"#,
    )?;
    let found = adapter.discover()?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].native_id, "small");
    assert_eq!(adapter.load_session("small")?.title, "small");
    assert!(matches!(adapter.load_session("too-big"),
        Err(AdapterError::MalformedRecord(reason)) if reason.contains("128 MiB") && !reason.contains("private-marker")));

    let mut legacy = File::create(chats.join("legacy-big.json"))?;
    legacy.write_all(
        b"{\n  \"sessionId\": \"legacy-big\",\n  \"projectHash\": \"p\",\n  \"messages\": [\"x\"",
    )?;
    legacy.set_len(DEFAULT_MAX_DECOMPRESSED_BYTES + 1)?;
    assert!(matches!(
        adapter.load_session("legacy-big"),
        Err(AdapterError::MalformedRecord(reason)) if reason.contains("128 MiB")
    ));

    assert!(matches!(
        adapter.load_session("absent"),
        Err(AdapterError::NotFound(_))
    ));
    Ok(())
}

#[test]
fn a_missing_root_stays_missing_and_a_non_directory_reports_source_io() -> TestResult {
    let root = TempDir::new()?;
    let path = root.path().join("missing");
    let adapter = GeminiCliAdapter::new(path.clone());
    assert_eq!(adapter.discover()?, []);
    assert!(!path.exists());
    fs::write(path, b"private-marker")?;
    assert!(
        matches!(adapter.discover(), Err(AdapterError::SourceIo(reason)) if !reason.contains("private-marker"))
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn arbitrary_jsonl_lines_never_panic_and_valid_following_records_survive(
        lines in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 0..12),
        extra in ".{0,80}",
    ) {
        let (_root, chats, adapter) = project()?;
        let mut bytes = lines.join(&b'\n');
        bytes.extend_from_slice(b"\n");
        bytes.extend_from_slice(json!({"id":"m","type":"gemini","content":[{"text":extra}],"toolCalls":[null, {"id":"tool","args":extra}]}).to_string().as_bytes());
        bytes.extend_from_slice(b"\n{\"sessionId\":\"fuzz\",\"projectHash\":\"p\"}\n{\"id\":\"last\",\"type\":\"user\",\"content\":\"sentinel\"}\n");
        fs::write(chats.join("fuzz.jsonl"), &bytes)?;
        let found = adapter.discover()?;
        prop_assert_eq!(found.len(), 1);
        let session = adapter.load_session("fuzz")?;
        prop_assert_eq!(session.raw_artifact.raw_bytes.as_ref(), bytes.as_slice());
        prop_assert!(session.events.iter().any(|e| e.actor == Actor::User && e.raw_content == "sentinel"));
    }
}
