use std::fs;
use std::path::Path;

use rusqlite::Connection;
use tempfile::TempDir;
use tv_adapters::{
    ClaudeAdapter, CompiledPolicyRules, OpenCodeAdapter, SourceAdapter, T3Adapter,
    infer_repo_id_from_cwd, normalize_repo_id,
};
use tv_spec::{ArchivePolicy, DataRights, Sensitivity};

use super::TestResult;

#[test]
fn git_origin_resolves_standard_worktree_submodule_and_rejects_symlinks() -> TestResult {
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    fs::create_dir_all(main_repo.join(".git/worktrees/wt-1"))?;
    fs::create_dir_all(main_repo.join("nested/sub/dir"))?;
    fs::write(
        main_repo.join(".git/config"),
        "[broken\n[remote\"origin\"]\n\turl = https://github.com/old/repo.git\n\
         [remote \"origin\"]\n\turl = https://github.com/Bikspliff/landing.GIT # dev@client.com\n",
    )?;
    assert_eq!(
        normalize_repo_id(Some("https://github.com/Bikspliff/landing.GIT")).as_deref(),
        Some("github.com/Bikspliff/landing")
    );
    assert_eq!(
        infer_repo_id_from_cwd(&main_repo.join("nested/sub/dir")).as_deref(),
        Some("github.com/Bikspliff/landing")
    );

    let compact_repo = tmp.path().join("compact-repo");
    fs::create_dir_all(compact_repo.join(".git"))?;
    fs::write(
        compact_repo.join(".git/config"),
        "[remote\"origin\"]\nurl = https://github.com/Bikspliff/app.git#inline-comment\n",
    )?;
    assert_eq!(
        infer_repo_id_from_cwd(&compact_repo).as_deref(),
        Some("github.com/Bikspliff/app")
    );

    let wt_dir = tmp.path().join("worktrees/wt-1/app");
    fs::create_dir_all(&wt_dir)?;
    let wt_gitdir = main_repo.join(".git/worktrees/wt-1");
    fs::write(wt_gitdir.join("commondir"), "../..\n")?;
    fs::write(
        tmp.path().join("worktrees/wt-1/.git"),
        format!("gitdir: {}\n", wt_gitdir.display()),
    )?;
    assert_eq!(
        infer_repo_id_from_cwd(&wt_dir).as_deref(),
        Some("github.com/Bikspliff/landing")
    );

    let sub_root = tmp.path().join("super/submod");
    let mod_dir = tmp.path().join("super/.git/modules/submod");
    fs::create_dir_all(&sub_root)?;
    fs::create_dir_all(&mod_dir)?;
    fs::write(
        mod_dir.join("config"),
        "[remote \"origin\"]\n\turl = git@github.com:loutab4k/tracevault.GIT\n",
    )?;
    fs::write(sub_root.join(".git"), "gitdir: ../.git/modules/submod\n")?;
    assert_eq!(
        infer_repo_id_from_cwd(&sub_root).as_deref(),
        Some("github.com/loutab4k/tracevault")
    );

    assert_eq!(infer_repo_id_from_cwd(Path::new("relative/path")), None);
    assert_eq!(infer_repo_id_from_cwd(Path::new(".")), None);
    assert_eq!(
        tv_adapters::collect_repo_ids_for_cwd(Path::new(".")),
        Vec::<String>::new()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sub_alias = tmp.path().join("current-app");
        symlink(main_repo.join("nested/sub/dir"), &sub_alias)?;
        assert_eq!(
            infer_repo_id_from_cwd(&sub_alias).as_deref(),
            Some("github.com/Bikspliff/landing")
        );

        let nested_bad = main_repo.join("nested/evil-child");
        fs::create_dir_all(&nested_bad)?;
        symlink(main_repo.join(".git"), nested_bad.join(".git"))?;
        assert_eq!(infer_repo_id_from_cwd(&nested_bad), None);

        let evil_wt = tmp.path().join("evil-wt");
        fs::create_dir_all(&evil_wt)?;
        symlink(&wt_gitdir, evil_wt.join("linkdir"))?;
        fs::write(evil_wt.join(".git"), "gitdir: ./linkdir\n")?;
        assert_eq!(infer_repo_id_from_cwd(&evil_wt), None);

        let abs_evil_wt = tmp.path().join("abs-evil-wt");
        fs::create_dir_all(&abs_evil_wt)?;
        fs::write(
            abs_evil_wt.join(".git"),
            format!("gitdir: {}\n", evil_wt.join("linkdir").display()),
        )?;
        assert_eq!(infer_repo_id_from_cwd(&abs_evil_wt), None);
    }

    Ok(())
}

#[test]
fn compiled_policy_rules_handle_roots_case_symlinks_deleted_leaves_and_redacted_errors()
-> TestResult {
    let tmp = TempDir::new()?;
    let client_dir = tmp.path().join("real-bikspliff");
    let glob_star_dir = tmp.path().join("glob-star");
    let bracket_dir = tmp.path().join("dir[1]");
    fs::create_dir_all(&client_dir)?;
    fs::create_dir_all(&glob_star_dir)?;
    fs::create_dir_all(&bracket_dir)?;
    let policy_toml = format!(
        r#"
schema_version = "0.2"
data_rights = "own_private"
allow_export = true

[[repo_rules]]
pattern = "github.com/Bikspliff/*"
data_rights = "client_nda"
redact_extra_patterns = ["CLIENT_ONLY_SECRET"]

[[repo_rules]]
pattern = "github.com/loutab4k/private-*"
data_rights = "own_private"

[[path_rules]]
pattern = "{}/**"
data_rights = "client_nda"
exclude_paths = ["secrets/**"]

[[path_rules]]
pattern = "{}/*"
data_rights = "client_nda"
"#,
        client_dir.display(),
        glob_star_dir.display(),
    );
    let policy = ArchivePolicy::parse_toml(&policy_toml)?;
    let compiled = CompiledPolicyRules::compile(&policy)?;

    let matched_repo = compiled.resolve_policy(&policy, &["github.com/bikspliff/landing"], &[])?;
    assert_eq!(matched_repo.data_rights(), DataRights::ClientNda);
    assert_eq!(matched_repo.default_sensitivity(), Sensitivity::Secret);
    assert!(!matched_repo.allow_export());
    assert!(compiled.vetoes_repo_export_for_rights(
        &policy,
        Some("github.com/bikspliff/landing"),
        &[DataRights::OwnOpen, DataRights::OwnPrivate],
    ));
    assert!(compiled.vetoes_repo_export_for_rights(
        &policy,
        Some("github.com/loutab4k/private-notes"),
        &[DataRights::OwnOpen],
    ));
    assert!(!compiled.vetoes_repo_export_for_rights(
        &policy,
        Some("github.com/loutab4k/private-notes"),
        &[DataRights::OwnOpen, DataRights::OwnPrivate],
    ));

    let matched_root_double = compiled.resolve_policy(&policy, &[], &[client_dir.as_path()])?;
    assert_eq!(matched_root_double.data_rights(), DataRights::ClientNda);
    let matched_root_single = compiled.resolve_policy(&policy, &[], &[glob_star_dir.as_path()])?;
    assert_eq!(matched_root_single.data_rights(), DataRights::ClientNda);
    let matched_nested_single =
        compiled.resolve_policy(&policy, &[], &[glob_star_dir.join("wt/sub").as_path()])?;
    assert_eq!(matched_nested_single.data_rights(), DataRights::ClientNda);

    let deleted_leaf = client_dir.join("deleted-branch/sub");
    let matched_leaf = compiled.resolve_policy(&policy, &[], &[deleted_leaf.as_path()])?;
    assert_eq!(matched_leaf.data_rights(), DataRights::ClientNda);
    assert_eq!(matched_leaf.exclude_paths(), ["secrets/**"]);

    let unmatched_rel = compiled.resolve_policy(&policy, &[], &[Path::new("real-bikspliff")])?;
    assert_eq!(unmatched_rel.data_rights(), DataRights::OwnPrivate);

    let case_policy = ArchivePolicy::parse_toml(
        "[[path_rules]]\npattern = \"/nonexistent-tv-root/client-nda/**\"\ndata_rights = \"client_nda\"\n",
    )?;
    let compiled_case = CompiledPolicyRules::compile(&case_policy)?;
    let mixed_case = compiled_case.resolve_policy(
        &case_policy,
        &[],
        &[Path::new("/nonexistent-tv-root/CLIENT-NDA/sub")],
    )?;
    let expected_case_rights = if cfg!(any(target_os = "macos", target_os = "windows")) {
        DataRights::ClientNda
    } else {
        DataRights::OwnPrivate
    };
    assert_eq!(mixed_case.data_rights(), expected_case_rights);

    let home_wildcard = ArchivePolicy::parse_toml(
        "[[path_rules]]\npattern = \"~/**\"\ndata_rights = \"client_nda\"\n",
    )?;
    let compiled_home = CompiledPolicyRules::compile(&home_wildcard)?;
    if let Some(home_raw) = std::env::var_os("HOME").map(std::path::PathBuf::from)
        && home_raw.is_absolute()
    {
        let at_home = compiled_home.resolve_policy(&home_wildcard, &[], &[home_raw.as_path()])?;
        assert_eq!(at_home.data_rights(), DataRights::OwnPrivate);
        let child_of_home = compiled_home.resolve_policy(
            &home_wildcard,
            &[],
            &[home_raw.join("subdir").as_path()],
        )?;
        assert_eq!(child_of_home.data_rights(), DataRights::ClientNda);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let alias = tmp.path().join("innocent-alias");
        symlink(&client_dir, &alias)?;
        let via_alias_deleted = alias.join("deleted-worktree");
        let matched_alias =
            compiled.resolve_policy(&policy, &[], &[via_alias_deleted.as_path()])?;
        assert_eq!(matched_alias.data_rights(), DataRights::ClientNda);

        let bracket_alias = tmp.path().join("plain-alias");
        symlink(&bracket_dir, &bracket_alias)?;
        let bracket_policy = ArchivePolicy::parse_toml(&format!(
            "[[path_rules]]\npattern = \"{}/**\"\ndata_rights = \"client_nda\"\n",
            bracket_alias.display()
        ))?;
        let compiled_bracket = CompiledPolicyRules::compile(&bracket_policy)?;
        let matched_bracket = compiled_bracket.resolve_policy(
            &bracket_policy,
            &[],
            &[bracket_dir.join("sub").as_path()],
        )?;
        assert_eq!(matched_bracket.data_rights(), DataRights::ClientNda);
    }

    let bad = ArchivePolicy::parse_toml(
        r#"
[[repo_rules]]
pattern = "github.com/TopSecretClient/[unclosed"
data_rights = "client_nda"
"#,
    )?;
    let err = CompiledPolicyRules::compile(&bad)
        .err()
        .ok_or("expected glob error")?;
    assert!(!err.to_string().contains("TopSecretClient"), "{err}");
    assert!(err.to_string().contains("entry 1"), "{err}");

    Ok(())
}

#[test]
fn claude_opencode_and_t3_preserve_worktree_repo_id_and_parent_session_id() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git"))?;
    fs::write(
        repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/loutab4k/tracevault.git\n",
    )?;

    let nda_repo = tmp.path().join("nda-repo");
    fs::create_dir_all(nda_repo.join(".git"))?;
    fs::write(
        nda_repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/Bikspliff/landing.git\n",
    )?;

    let claude_dir = tmp.path().join("claude/proj");
    fs::create_dir_all(&claude_dir)?;
    let claude_line = serde_json::json!({
        "type": "user",
        "uuid": "u1",
        "cwd": repo.display().to_string(),
        "parentSessionId": "root-sess-1",
        "timestamp": "2026-12-21T10:00:00Z",
        "message": {"role": "user", "content": "Subagent task"}
    });
    fs::write(claude_dir.join("sub-1.jsonl"), format!("{claude_line}\n"))?;
    let claude_sess = ClaudeAdapter::new(tmp.path().join("claude")).load_session("sub-1")?;
    assert_eq!(
        claude_sess.repo_id.as_deref(),
        Some("github.com/loutab4k/tracevault")
    );
    assert_eq!(
        claude_sess.parent_session_id.as_deref(),
        Some("claude:root-sess-1")
    );

    let oc_db = tmp.path().join("opencode.db");
    let conn = Connection::open(&oc_db)?;
    conn.execute_batch(
        "CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, title TEXT, model TEXT, time_created INTEGER, time_updated INTEGER, parent_id TEXT);
         CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
         CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);",
    )?;
    conn.execute(
        "INSERT INTO session VALUES ('oc-sub','p1',?1,'Sub','gemini-4',1764756000000,1764756060000,'oc-root')",
        [repo.to_string_lossy().as_ref()],
    )?;
    conn.execute(
        "INSERT INTO message VALUES ('m1','oc-sub',1764756000000,1764756000000,'{\"role\":\"user\"}')",
        [],
    )?;
    conn.execute(
        "INSERT INTO part VALUES ('pt1','m1','oc-sub',1764756000000,1764756000000,'{\"type\":\"text\",\"text\":\"hello\"}')",
        [],
    )?;
    drop(conn);
    let oc_sess = OpenCodeAdapter::new(oc_db).load_session("oc-sub")?;
    assert_eq!(
        oc_sess.repo_id.as_deref(),
        Some("github.com/loutab4k/tracevault")
    );
    assert_eq!(
        oc_sess.parent_session_id.as_deref(),
        Some("opencode:oc-root")
    );

    let t3_db = tmp.path().join("t3.sqlite");
    let t3_conn = Connection::open(&t3_db)?;
    t3_conn.execute_batch(
        "CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT);
         CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, updated_at TEXT, deleted_at TEXT, payload_json TEXT, parent_thread_id TEXT);",
    )?;
    t3_conn.execute(
        "INSERT INTO projection_projects VALUES ('p-home', 'home', ?1)",
        [repo.to_string_lossy().as_ref()],
    )?;
    let wt_payload =
        serde_json::json!({"worktreePath": nda_repo.display().to_string()}).to_string();
    t3_conn.execute(
        "INSERT INTO orchestration_v2_projection_threads VALUES ('t-wt', 'p-home', 'Worktree Thread', '2026-12-21T10:00:00Z', NULL, ?1, 't-parent')",
        [wt_payload],
    )?;
    drop(t3_conn);
    let t3 = T3Adapter::new(t3_db);
    let discovered = t3.discover()?;
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].cwd.as_deref(), Some(nda_repo.as_path()));
    assert_eq!(
        discovered[0].repo_id.as_deref(),
        Some("github.com/loutab4k/tracevault")
    );
    let loaded = t3.load_session("t-wt")?;
    assert_eq!(
        loaded.repo_id.as_deref(),
        Some("github.com/Bikspliff/landing")
    );
    assert_eq!(loaded.parent_session_id.as_deref(), Some("t3:t-parent"));
    Ok(())
}

#[test]
fn opencode_large_live_wal_uses_mvcc_without_copy() -> TestResult {
    let tmp = TempDir::new()?;
    let wal_oc = tmp.path().join("wal-oc.db");
    let writer = Connection::open(&wal_oc)?;
    writer.pragma_update(None, "journal_mode", "WAL")?;
    writer.execute_batch(
        "CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, title TEXT, model TEXT, time_created INTEGER, time_updated INTEGER);
         CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
         CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
         INSERT INTO session VALUES ('oc-wal','p1','/tmp','Live WAL','gemini-4',1764756000000,1764756060000);
         INSERT INTO message VALUES ('m1','oc-wal',1764756000000,1764756000000,'{\"role\":\"user\"}');
         INSERT INTO part VALUES ('pt1','m1','oc-wal',1764756000000,1764756000000,'{\"type\":\"text\",\"text\":\"ok\"}');",
    )?;
    let default_adapter = OpenCodeAdapter::new(wal_oc);
    assert_eq!(
        default_adapter.backup_max_bytes(),
        tv_adapters::DEFAULT_BACKUP_MAX_BYTES
    );
    let mvcc_adapter = default_adapter.with_backup_max_bytes(1);
    assert_eq!(mvcc_adapter.discover()?.len(), 1);
    assert_eq!(mvcc_adapter.load_session("oc-wal")?.title, "Live WAL");
    drop(writer);
    Ok(())
}
