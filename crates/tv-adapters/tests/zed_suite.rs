use std::fs;
use std::io::{self, Read};
use std::path::Path;

use proptest::prelude::*;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::TempDir;
use tv_adapters::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, SourceAdapter, ZedAdapter, hash::sha256_digest,
};
use tv_spec::{Actor, EventType};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const UPDATED: &str = "2026-01-03T11:00:00Z";
const CREATED: &str = "2026-01-02T03:04:05Z";

fn database(migrated: bool) -> Result<(TempDir, Connection, ZedAdapter), AdapterError> {
    let dir = TempDir::new().map_err(|e| AdapterError::SourceIo(e.to_string()))?;
    let path = dir.path().join("threads.db");
    let db = Connection::open(&path)?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE threads (
            id TEXT PRIMARY KEY, summary TEXT NOT NULL, updated_at TEXT NOT NULL,
            data_type TEXT NOT NULL, data BLOB NOT NULL
         );",
    )?;
    if migrated {
        db.execute_batch(
            "ALTER TABLE threads ADD COLUMN parent_id TEXT;
             ALTER TABLE threads ADD COLUMN folder_paths TEXT;
             ALTER TABLE threads ADD COLUMN folder_paths_order TEXT;
             ALTER TABLE threads ADD COLUMN created_at TEXT;",
        )?;
    }
    Ok((dir, db, ZedAdapter::new(path)))
}

fn insert(
    db: &Connection,
    id: &str,
    summary: &str,
    kind: &str,
    data: &[u8],
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO threads(id, summary, updated_at, data_type, data) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, summary, UPDATED, kind, data],
    )?;
    Ok(())
}

#[test]
fn discovery_skips_broken_payloads_and_load_rejects_them_without_echoing_input() -> TestResult {
    let (_dir, db, adapter) = database(true)?;
    let overflow = serde_json::to_vec(&json!({
        "version":"0.3.0","messages":[{"User":{"id":"a","content":[]}}],
        "request_token_usage":{"a":{"input_tokens":u64::MAX,"cache_read_input_tokens":1}}
    }))?;
    let nested = format!(
        r#"{{"messages":[],"extra":{}0{}}}"#,
        "[".repeat(130),
        "]".repeat(130)
    );
    let invalid: &[(&str, &str, &[u8])] = &[
        ("c", "private-encoding", br#"{"messages":[]}"#),
        ("b", "zstd", b"private-content"),
        ("a", "json", br#"{"private-content": "#),
        ("d", "json", &[0xff]),
        ("e", "json", br#"{"version":"9.0.0","messages":[]}"#),
        ("f", "json", br#"{"version":3,"messages":[]}"#),
        ("g", "json", br#"{"messages":{}}"#),
        (
            "h",
            "json",
            br#"{"version":"0.3.0","messages":[{"Agent":{"content":42}}]}"#,
        ),
        (
            "i",
            "json",
            br#"{"version":"0.2.0","messages":[{"role":"private-role"}]}"#,
        ),
        ("j", "json", &overflow),
        ("k", "json", nested.as_bytes()),
    ];
    for (id, kind, data) in invalid {
        insert(&db, id, "", kind, data)?;
    }
    db.execute("UPDATE threads SET updated_at=?1 WHERE id='a'", [CREATED])?;
    drop(db);
    let discovered = adapter.discover()?;
    let ids = discovered
        .iter()
        .map(|s| s.native_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "a"]);
    assert!(discovered.iter().all(|s| s.title == s.native_id));
    for (id, _, _) in invalid {
        let Err(AdapterError::MalformedRecord(reason)) = adapter.load_session(id) else {
            return Err(format!("expected MalformedRecord for {id}").into());
        };
        assert!(!reason.contains("private-"));
    }
    assert!(
        matches!(adapter.load_session("missing"), Err(AdapterError::NotFound(id)) if id == "missing")
    );
    Ok(())
}

#[test]
fn zstd_bomb_is_rejected_at_the_first_excess_byte() -> TestResult {
    let (_dir, db, adapter) = database(false)?;
    let zeros = io::repeat(0).take(DEFAULT_MAX_DECOMPRESSED_BYTES + 1);
    let mut bomb = zstd::stream::encode_all(zeros, 1)?;
    assert!(bomb.len() < 64 * 1024);
    insert(&db, "bomb", "", "zstd", &bomb)?;
    bomb.extend_from_slice(b"broken next frame");
    insert(&db, "tail", "", "zstd", &bomb)?;
    drop(db);
    for id in ["bomb", "tail"] {
        assert!(matches!(
            adapter.load_session(id),
            Err(AdapterError::MalformedRecord(reason)) if reason.contains("128 MiB")
        ));
    }
    Ok(())
}

#[test]
fn zstd_accepts_a_valid_thread_exactly_at_the_limit() -> TestResult {
    let (_dir, db, adapter) = database(false)?;
    let header = br#"{"version":"0.3.0","messages":[]}"#;
    let padding = io::repeat(b' ').take(DEFAULT_MAX_DECOMPRESSED_BYTES - header.len() as u64);
    let compressed = zstd::stream::encode_all(header.as_slice().chain(padding), 1)?;
    insert(&db, "limit", "", "zstd", &compressed)?;
    drop(db);
    assert_eq!(adapter.load_session("limit")?.native_id, "limit");
    Ok(())
}

#[test]
fn discovery_does_not_read_data_and_load_checks_plain_json_size() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("threads.db");
    let db = Connection::open(&path)?;
    db.execute_batch(&format!(
        "CREATE TABLE ids(id TEXT PRIMARY KEY);
         INSERT INTO ids VALUES ('big'), ('big-zstd'), ('broken');
         CREATE VIEW threads AS SELECT id, '' AS summary, '{UPDATED}' AS updated_at,
         CASE WHEN id='big-zstd' THEN 'zstd' ELSE 'json' END AS data_type,
         CASE WHEN id='big' THEN zeroblob({})
              WHEN id='big-zstd' THEN zeroblob(1000000000)
              ELSE abs(-9223372036854775808) END AS data FROM ids",
        DEFAULT_MAX_DECOMPRESSED_BYTES + 1
    ))?;
    drop(db);
    let adapter = ZedAdapter::new(path);
    assert_eq!(adapter.discover()?.len(), 3);
    assert!(matches!(
        adapter.load_session("broken"),
        Err(AdapterError::SourceIo(_))
    ));
    for oversized in ["big", "big-zstd"] {
        assert!(matches!(
            adapter.load_session(oversized),
            Err(AdapterError::MalformedRecord(reason)) if reason.contains("128 MiB")
        ));
    }
    Ok(())
}

#[test]
fn sql_null_thread_data_is_not_reported_as_oversized() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("threads.db");
    let db = Connection::open(&path)?;
    db.execute_batch(&format!(
        "CREATE TABLE threads (
            id TEXT PRIMARY KEY, summary TEXT NOT NULL, updated_at TEXT NOT NULL,
            data_type TEXT NOT NULL, data BLOB
         );
         INSERT INTO threads VALUES ('null-json', '', '{UPDATED}', 'json', NULL);
         INSERT INTO threads VALUES ('null-zstd', '', '{UPDATED}', 'zstd', NULL);
         INSERT INTO threads VALUES ('big-json', '', '{UPDATED}', 'json', zeroblob({}));",
        DEFAULT_MAX_DECOMPRESSED_BYTES + 1
    ))?;
    drop(db);
    let adapter = ZedAdapter::new(path);
    for id in ["null-json", "null-zstd"] {
        assert!(matches!(
            adapter.load_session(id),
            Err(AdapterError::MalformedRecord(reason))
                if reason.contains("missing") && !reason.contains("128 MiB")
        ));
    }
    assert!(matches!(
        adapter.load_session("big-json"),
        Err(AdapterError::MalformedRecord(reason)) if reason.contains("128 MiB")
    ));
    Ok(())
}

#[test]
fn unmigrated_idle_wal_db_stays_untouched_and_legacy_tools_are_linked() -> TestResult {
    let (dir, db, adapter) = database(false)?;
    let thread = json!({"summary":"Old", "messages":[
        {"id":1, "role":"User", "text":"List files"},
        {"id":2, "role":"assistant", "text":"Running", "tool_uses":[
            {"id":"ls", "name":"list", "input":{"dir":"."}}
        ], "tool_results":[{"tool_use_id":"ls","is_error":false,"content":{"Text":"one"}}]}
    ]});
    insert(&db, "old", "", "json", &serde_json::to_vec(&thread)?)?;
    drop(db);
    let file = dir.path().join("threads.db");
    let stamp = fs::metadata(&file)?.modified()?;
    let before = fs::read(&file)?;
    let sidecar = dir.path().join("threads.db-shm");
    assert!(!sidecar.exists());
    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].cwd, None);
    assert!(!sidecar.exists());
    let session = adapter.load_session("old")?;
    assert_eq!(session.title, "Old");
    assert_eq!(session.created_at, UPDATED);
    assert_eq!(session.cwd, None);
    assert_eq!(session.linked_native_ids, Vec::<(String, String)>::new());
    assert_eq!(session.first_user_text, "List files");
    assert_eq!(session.events.len(), 4);
    assert_eq!(session.events[1].raw_content, "Running");
    assert_eq!(session.events[2].raw_content, r#"{"dir":"."}"#);
    assert_eq!(session.events[3].tool_name.as_deref(), Some("list"));
    assert_eq!(session.events[3].raw_content, "one");
    assert!(!sidecar.exists());
    assert!(!dir.path().join("threads.db-wal").exists());
    assert_eq!(fs::metadata(&file)?.modified()?, stamp);
    assert_eq!(fs::read(&file)?, before);
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlink_sidecars_and_uninitialized_shm_without_mutating_source() -> TestResult {
    use std::os::unix::fs::symlink;

    let (dir, db, adapter) = database(true)?;
    insert(&db, "ok", "Safe", "json", br#"{"messages":[]}"#)?;
    drop(db);
    let db_path = dir.path().join("threads.db");
    let wal_path = dir.path().join("threads.db-wal");
    let shm_path = dir.path().join("threads.db-shm");

    fs::write(&wal_path, vec![0xA5; 4096])?;
    fs::write(&shm_path, [])?;
    assert!(matches!(adapter.discover(), Err(AdapterError::SourceIo(_))));
    assert_eq!(fs::metadata(&shm_path)?.len(), 0);

    fs::remove_file(&shm_path)?;
    fs::remove_file(&wal_path)?;
    symlink("/dev/zero", &wal_path)?;
    assert!(matches!(adapter.discover(), Err(AdapterError::SourceIo(_))));
    assert!(fs::symlink_metadata(&wal_path)?.file_type().is_symlink());
    assert!(!shm_path.exists());
    assert!(db_path.is_file());
    Ok(())
}

#[test]
fn live_wal_only_exposes_committed_json_and_preserves_opaque_ids() -> TestResult {
    let (dir, db, adapter) = database(true)?;
    let id = "Зед / id ' ? /猫";
    let title = "Ж".repeat(215);
    let thread = json!({
        "version":"0.3.0", "title":title, "model":{"provider":"","model":"m"},
        "subagent_context":{"parent_thread_id":"json-parent"},
        "messages":[{"User":{"id":"a","content":[{"Text":"ask"}]}},
                    {"Agent":{"content":[{"Text":"answer"}]}}],
        "cumulative_token_usage":{"input_tokens":11,"output_tokens":4}
    });
    insert(&db, id, "", "json", &serde_json::to_vec(&thread)?)?;
    db.execute("UPDATE threads SET parent_id='', created_at=''", [])?;
    db.execute_batch("BEGIN IMMEDIATE; UPDATE threads SET summary='new'")?;
    assert!(dir.path().join("threads.db-wal").exists());
    assert_eq!(adapter.discover()?[0].title, id);
    let session = adapter.load_session(id)?;
    assert_eq!(session.title, "Ж".repeat(200));
    assert_eq!(session.native_id, id);
    assert_eq!(session.models, ["m"]);
    assert_eq!(session.created_at, UPDATED);
    assert_eq!(
        session.linked_native_ids,
        [("zed".to_owned(), "json-parent".to_owned())]
    );
    assert_eq!(session.raw_artifact.artifact_id, format!("zed:{id}"));
    assert_eq!(session.raw_artifact.raw_filename.as_str(), "zed_id.json");
    assert_eq!(
        session.events.iter().filter_map(|e| e.tokens).sum::<u64>(),
        15
    );
    assert_eq!(session.outcome, "success");
    db.execute_batch("COMMIT")?;
    assert_eq!(adapter.discover()?[0].title, "new");
    assert_eq!(adapter.load_session(id)?.title, "new");
    Ok(())
}

fn current_thread() -> Value {
    json!({
        "version":"0.3.0", "title":"Stored title", "updated_at":UPDATED,
        "model":{"provider":"local","model":"small"},
        "subagent_context":{"parent_thread_id":"payload-parent","depth":1,"outcomes":[]},
        "request_token_usage":{"u":{
            "input_tokens":8,"output_tokens":5,"cache_creation_input_tokens":3,"cache_read_input_tokens":2
        }},
        "cumulative_token_usage":{"input_tokens":97,"output_tokens":5},
        "messages":[
            {"User":{"id":"u","content":[
                {"Text":"Check"}, {"Text":""}, {"Image":{"data":"opaque"}},
                {"Mention":{"uri":"file:///a","content":"file A"}}
            ]}},
            "Resume",
            {"Agent":{"content":[
                {"Text":"Checking"},
                {"Thinking":{"text":"plan","signature":"hidden"}},
                {"RedactedThinking":"opaque"},
                {"ToolUse":{"id":"z","name":"read","raw_input":"{ }","input":{}}},
                {"ToolUse":{"id":"a","name":"test","raw_input":"","input":{"fast":true}}}
            ],"tool_results":{
                "a":{"tool_use_id":"a","is_error":true,"tool_name":"test","content":[],
                     "output":{"code":3}},
                "z":{"tool_use_id":"z","is_error":false,"tool_name":"read",
                     "content":[{"Text":"ok"},"extra",{"key":1}],"output":"ignored"}
            }}},
            {"Compaction":{"Summary":"Summary"}}
        ]
    })
}

#[test]
fn zstd_thread_restores_paths_and_events_and_exports_sorted_json() -> TestResult {
    let (dir, db, adapter) = database(true)?;
    let thread = current_thread();
    let compressed = zstd::stream::encode_all(serde_json::to_vec(&thread)?.as_slice(), 1)?;
    insert(&db, "t", "From row", "zstd", &compressed)?;
    db.execute(
        "UPDATE threads SET folder_paths=?1, folder_paths_order='2,0,1',
                            parent_id='db-parent', created_at=?2",
        params!["/a\n/b\n/c", CREATED],
    )?;
    drop(db);
    assert_eq!(adapter.source_name(), "zed");
    assert_eq!(adapter.db_path(), dir.path().join("threads.db"));
    let listed = adapter.discover()?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].cwd.as_deref(), Some(Path::new("/b")));
    assert_eq!(listed[0].updated_at, UPDATED);
    assert_eq!(listed[0].source, "zed");
    let session = adapter.load_session("t")?;
    assert_eq!(session, adapter.load_session("t")?);
    assert_eq!(session.cwd, listed[0].cwd);
    assert_eq!(session.source, "zed");
    assert_eq!(session.title, "From row");
    assert_eq!(session.created_at, CREATED);
    assert_eq!(session.updated_at, UPDATED);
    assert_eq!(
        session.linked_native_ids,
        [("zed".to_owned(), "db-parent".to_owned())]
    );
    assert_eq!(session.models, ["local/small"]);
    assert_eq!(session.first_user_text, "Check\nfile A");
    assert_eq!(session.outcome, "failed");
    let events = session.events;
    assert_eq!(events.len(), 9);
    assert!(events.iter().all(|e| e.source == "zed" && e.ts == UPDATED));
    assert_eq!(
        events.iter().filter_map(|e| e.tokens).collect::<Vec<_>>(),
        [18]
    );
    assert_eq!(events[0].actor, Actor::User);
    assert_eq!(events[1].raw_content, "Checking");
    assert_eq!(events[2].reasoning.as_deref(), Some("plan"));
    assert_eq!(events[3].reasoning.as_deref(), Some("[redacted_thinking]"));
    assert!(
        events[1..4]
            .iter()
            .all(|e| e.actor == Actor::Assistant && e.event_type == EventType::Message)
    );
    assert!(events[2..4].iter().all(|e| e.raw_content.is_empty()));
    assert_eq!(events[4].event_type, EventType::ToolCall);
    assert_eq!(events[4].span_id, "zed:tool:z");
    assert_eq!(events[4].tool_name.as_deref(), Some("read"));
    assert_eq!(events[4].raw_content, "{ }");
    assert_eq!(events[5].raw_content, r#"{"fast":true}"#);
    assert_eq!(events[6].actor, Actor::Tool);
    assert_eq!(events[6].event_type, EventType::ToolResult);
    assert_eq!(events[6].raw_content, "ok\nextra\n{\"key\":1}");
    assert_eq!(events[6].parent_span_id.as_deref(), Some("zed:tool:z"));
    assert_eq!(events[6].exit_code, Some(0));
    assert_eq!(events[7].event_type, EventType::Error);
    assert_eq!(events[7].parent_span_id.as_deref(), Some("zed:tool:a"));
    assert_eq!(events[7].exit_code, Some(1));
    assert_eq!(events[7].raw_content, r#"{"code":3}"#);
    assert_eq!(events[8].actor, Actor::System);
    assert_eq!(events[8].raw_content, "Summary");
    let raw = session.raw_artifact;
    assert_eq!(raw.source, "zed");
    assert_eq!(raw.storage_kind, "sqlite_export");
    assert_eq!(raw.source_path, adapter.db_path());
    assert_eq!(raw.raw_sha256, sha256_digest(&raw.raw_bytes)?);
    let mut expected = json!({
        "schema":"zed_export_v0.1", "thread":thread,
        "metadata":{"id":"t", "summary":"From row", "parent_id":"db-parent",
            "created_at":CREATED,"updated_at":UPDATED,"data_type":"zstd",
            "folder_paths":"/a\n/b\n/c", "folder_paths_order":"2,0,1"}
    });
    expected.sort_all_objects();
    assert_eq!(
        std::str::from_utf8(&raw.raw_bytes)?,
        format!("{expected:#}\n")
    );
    Ok(())
}

#[test]
fn serialized_threads_keep_context_segments_and_cross_message_results() -> TestResult {
    let (_dir, db, adapter) = database(false)?;
    let mut thread = json!({"version":"0.2.0","model":{"provider":"p","model":"m"},"messages":[
        {"id":0,"role":"System","segments":[{"type":"text","text":"rules"}]},
        {"id":1,"role":"user","segments":[],"context":"question"},
        {"id":2,"role":"Assistant","segments":[
            {"type":"text","text":"ok"},{"type":"thinking","text":"idea"},
            {"type":"RedactedThinking","data":"opaque"}
        ],"tool_uses":[{"id":"call","name":"check","input":{"n":1}}],
        "tool_results":[{"tool_use_id":"call","is_error":false,"content":"done"}]}
    ]});
    insert(&db, "v2", "V2", "json", &serde_json::to_vec(&thread)?)?;
    thread["version"] = json!("0.1.0");
    let results = std::mem::replace(&mut thread["messages"][2]["tool_results"], json!([]));
    thread["messages"]
        .as_array_mut()
        .ok_or("messages")?
        .push(json!({
            "role":"User","id":3,"tool_results":results
        }));
    insert(&db, "v1", "V1", "json", &serde_json::to_vec(&thread)?)?;
    drop(db);
    for id in ["v2", "v1"] {
        let session = adapter.load_session(id)?;
        assert_eq!(session.models, ["p/m"]);
        assert_eq!(session.first_user_text, "question");
        let events = session.events;
        assert_eq!(events.len(), 7);
        assert_eq!(events[0].actor, Actor::System);
        assert_eq!(events[0].raw_content, "rules");
        assert_eq!(events[2].raw_content, "ok");
        assert_eq!(events[3].reasoning.as_deref(), Some("idea"));
        assert_eq!(events[4].reasoning.as_deref(), Some("[redacted_thinking]"));
        assert_eq!(events[5].span_id, "zed:tool:call");
        assert_eq!(events[6].parent_span_id.as_deref(), Some("zed:tool:call"));
        assert_eq!(events[6].tool_name.as_deref(), Some("check"));
        assert_eq!(events[6].raw_content, "done");
    }
    Ok(())
}

#[test]
fn unmatched_tool_results_have_stable_key_order_after_known_calls() -> TestResult {
    let (_dir, db, adapter) = database(false)?;
    let thread = json!({"version":"0.3.0","messages":[{"Agent":{
        "content":[{"ToolUse":{"id":"b","name":"check","input": null}}],
        "tool_results":{"c":{"output":"third","is_error":false},
                        "a":{"output":"second","is_error":false},
                        "b":{"output":"first","is_error":false}}
    }}]});
    insert(&db, "t", "", "json", &serde_json::to_vec(&thread)?)?;
    drop(db);
    let session = adapter.load_session("t")?;
    let content = session
        .events
        .iter()
        .map(|e| e.raw_content.as_str())
        .collect::<Vec<_>>();
    assert_eq!(content, ["null", "first", "second", "third"]);
    Ok(())
}

#[test]
fn malformed_folder_order_falls_back_to_first_nonempty_sorted_path() -> TestResult {
    let (_dir, db, adapter) = database(true)?;
    for (id, folders, order) in [
        ("unsorted", "/z\n/a", "0,1"),
        ("short", "/a\n/z", "1"),
        ("invalid", "/a\n/z", "1,NaN,0"),
        ("empty", "\n/a\n/z", "0,1,2"),
    ] {
        insert(&db, id, "", "json", br#"{"messages":[]}"#)?;
        db.execute(
            "UPDATE threads SET folder_paths=?1, folder_paths_order=?2 WHERE id=?3",
            params![folders, order, id],
        )?;
    }
    drop(db);
    for item in adapter.discover()? {
        assert_eq!(item.cwd.as_deref(), Some(Path::new("/a")));
        assert_eq!(adapter.load_session(&item.native_id)?.cwd, item.cwd);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn path_list_restores_the_original_first_folder(
        paths in prop::collection::vec("[a-z猫 ]{1,15}", 1..16),
        corrupt in ".{0,32}",
    ) {
        let (_dir, db, adapter) = database(true)?;
        let mut indexed = paths.iter().enumerate().collect::<Vec<_>>();
        indexed.sort_by_key(|(_, path)| *path);
        let folders = indexed.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>().join("\n");
        let positions = indexed.iter().map(|(i, _)| i.to_string()).collect::<Vec<_>>().join(",");
        insert(&db, "t", "", "json", br#"{"messages":[]}"#)?;
        db.execute("UPDATE threads SET folder_paths=?1, folder_paths_order=?2", params![folders,positions])?;
        let listed = adapter.discover()?;
        prop_assert_eq!(listed[0].cwd.as_deref(), Some(Path::new(&paths[0])));
        db.execute("UPDATE threads SET folder_paths_order=?1", [format!("!{corrupt}")])?;
        let session = adapter.load_session("t")?;
        prop_assert_eq!(session.cwd.as_deref(), Some(Path::new(indexed[0].1)));
    }

    #[test]
    fn arbitrary_blobs_and_nested_thread_values_return_typed_results(
        bytes in prop::collection::vec(any::<u8>(), 0..96),
        text in ".{0,48}",
        mode in 0..4,
    ) {
        let (_dir, db, adapter) = database(false)?;
        let content = match mode {
            0 => json!({"Text":text}),
            1 => json!({"ToolUse":{"name":text,"input":bytes}}),
            2 => json!({"RedactedThinking":text}),
            _ => json!(bytes),
        };
        let thread = json!({"version":"0.3.0","messages":[{"Agent":{"content":[content]}}]});
        insert(&db, "bytes", "", "json", &bytes)?;
        insert(&db, "thread", "", "json", &serde_json::to_vec(&thread)?)?;
        drop(db);
        for id in ["bytes", "thread"] {
            match adapter.load_session(id) {
                Ok(session) => {
                    let raw: Value = serde_json::from_slice(&session.raw_artifact.raw_bytes)?;
                    prop_assert!(raw["thread"]["messages"].is_array());
                    prop_assert_eq!(session.native_id, id);
                }
                Err(AdapterError::MalformedRecord(_)) => prop_assert!(id == "bytes" || mode == 1 || mode == 3),
                Err(error) => return Err(TestCaseError::fail(error.to_string())),
            }
        }
    }
}
