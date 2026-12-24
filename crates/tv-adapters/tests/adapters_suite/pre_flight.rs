use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use tempfile::TempDir;
use tv_adapters::{
    ClaudeAdapter, CompiledPolicyRules, OpenCodeAdapter, PluginAdapter, PolicySessionTarget,
    SourceAdapter, T3Adapter, infer_repo_id_from_cwd, normalize_repo_id,
};
use tv_spec::{ArchivePolicy, DataRights, Sensitivity, strip_verbatim_disk};

use super::TestResult;

fn toml_path(path: &Path) -> String {
    strip_verbatim_disk(path.to_path_buf())
        .to_string_lossy()
        .replace('\\', "/")
}

fn test_home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| tv_spec::is_allowed_local_disk_path(p))
    {
        return Some(home);
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| tv_spec::is_allowed_local_disk_path(p))
    {
        return Some(profile);
    }
    None
}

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
        format!("gitdir: {}\n", toml_path(&wt_gitdir)),
    )?;
    assert_eq!(
        infer_repo_id_from_cwd(&wt_dir).as_deref(),
        Some("github.com/Bikspliff/landing")
    );

    let unc_wt = tmp.path().join("unc-wt");
    fs::create_dir_all(&unc_wt)?;
    let double_slash_existing = format!("gitdir: /{}\n", toml_path(&wt_gitdir));
    for bad_gitdir in [
        double_slash_existing.as_str(),
        "gitdir: //attacker.invalid/share/git\n",
        "gitdir: \\\\attacker.invalid\\share\\git\n",
    ] {
        fs::write(unc_wt.join(".git"), bad_gitdir)?;
        assert_eq!(infer_repo_id_from_cwd(&unc_wt), None);
        assert!(tv_adapters::inspect_cwd_origins(&unc_wt).rejected);
    }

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
        toml_path(&client_dir),
        toml_path(&glob_star_dir),
    );
    let policy = ArchivePolicy::parse_toml(&policy_toml)?;
    let compiled = CompiledPolicyRules::compile(&policy)?;

    let matched_repo = compiled.resolve_for_sessions(
        &policy,
        &[PolicySessionTarget::new(
            Some("github.com/bikspliff/landing"),
            None,
        )],
    )?;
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

    let matched_root_double = compiled.resolve_for_sessions(
        &policy,
        &[PolicySessionTarget::new(None, Some(client_dir.as_path()))],
    )?;
    assert_eq!(matched_root_double.data_rights(), DataRights::ClientNda);
    let matched_root_single = compiled.resolve_for_sessions(
        &policy,
        &[PolicySessionTarget::new(
            None,
            Some(glob_star_dir.as_path()),
        )],
    )?;
    assert_eq!(matched_root_single.data_rights(), DataRights::ClientNda);
    let matched_nested_single = compiled.resolve_for_sessions(
        &policy,
        &[PolicySessionTarget::new(
            None,
            Some(glob_star_dir.join("wt/sub").as_path()),
        )],
    )?;
    assert_eq!(matched_nested_single.data_rights(), DataRights::ClientNda);

    let deleted_leaf = client_dir.join("deleted-branch/sub");
    let matched_leaf = compiled.resolve_for_sessions(
        &policy,
        &[PolicySessionTarget::new(None, Some(deleted_leaf.as_path()))],
    )?;
    assert_eq!(matched_leaf.data_rights(), DataRights::ClientNda);
    assert_eq!(matched_leaf.exclude_paths(), ["secrets/**"]);

    let unmatched_rel = compiled.resolve_for_sessions(
        &policy,
        &[PolicySessionTarget::new(
            None,
            Some(Path::new("real-bikspliff")),
        )],
    )?;
    assert_eq!(unmatched_rel.data_rights(), DataRights::OwnPrivate);

    let (case_pat, case_cwd) = if cfg!(windows) {
        (
            "C:/nonexistent-tv-root/client-nda/**",
            "C:/nonexistent-tv-root/CLIENT-NDA/sub",
        )
    } else {
        (
            "/nonexistent-tv-root/client-nda/**",
            "/nonexistent-tv-root/CLIENT-NDA/sub",
        )
    };
    let case_policy = ArchivePolicy::parse_toml(&format!(
        "[[path_rules]]\npattern = \"{case_pat}\"\ndata_rights = \"client_nda\"\n"
    ))?;
    let compiled_case = CompiledPolicyRules::compile(&case_policy)?;
    let mixed_case = compiled_case.resolve_for_sessions(
        &case_policy,
        &[PolicySessionTarget::new(None, Some(Path::new(case_cwd)))],
    )?;
    let expected_case_rights = if cfg!(any(target_os = "macos", target_os = "windows")) {
        DataRights::ClientNda
    } else {
        DataRights::OwnPrivate
    };
    assert_eq!(mixed_case.data_rights(), expected_case_rights);

    for hostile_cwd in [
        r"\\attacker.invalid\share\nda",
        "//attacker.invalid/share/nda",
        r"\\.\C:\Users\alice\nda",
        "/Users/alice/nda::$INDEX_ALLOCATION",
    ] {
        let resolved = compiled_case.resolve_for_sessions(
            &case_policy,
            &[PolicySessionTarget::new(None, Some(Path::new(hostile_cwd)))],
        )?;
        assert_eq!(
            resolved.data_rights(),
            DataRights::ClientNda,
            "expected fail-closed denylist for hostile cwd: {hostile_cwd}"
        );
        assert_eq!(resolved.default_sensitivity(), Sensitivity::Secret);
        assert!(!resolved.allow_export());
    }

    #[cfg(windows)]
    {
        let allowed_dir = tmp.path().join("allowed-verbatim");
        fs::create_dir_all(&allowed_dir)?;
        let verbatim_ok = fs::canonicalize(&allowed_dir)?;
        assert!(verbatim_ok.to_string_lossy().starts_with(r"\\?\"));
        for ok_path in [verbatim_ok.clone(), verbatim_ok.join("missing-leaf")] {
            let resolved_verbatim = compiled_case.resolve_for_sessions(
                &case_policy,
                &[PolicySessionTarget::new(None, Some(&ok_path))],
            )?;
            assert_eq!(resolved_verbatim.data_rights(), DataRights::OwnPrivate);
        }
        let mixed_verbatim = PathBuf::from(format!("{}/mixed", verbatim_ok.display()));
        let resolved_mixed = compiled_case.resolve_for_sessions(
            &case_policy,
            &[PolicySessionTarget::new(None, Some(&mixed_verbatim))],
        )?;
        assert_eq!(resolved_mixed.data_rights(), DataRights::ClientNda);
    }

    let home_wildcard = ArchivePolicy::parse_toml(
        "[[path_rules]]\npattern = \"~/**\"\ndata_rights = \"client_nda\"\n",
    )?;
    let compiled_home = CompiledPolicyRules::compile(&home_wildcard)?;
    if let Some(home_raw) = test_home_dir() {
        let at_home = compiled_home.resolve_for_sessions(
            &home_wildcard,
            &[PolicySessionTarget::new(None, Some(home_raw.as_path()))],
        )?;
        assert_eq!(at_home.data_rights(), DataRights::OwnPrivate);
        let child_of_home = compiled_home.resolve_for_sessions(
            &home_wildcard,
            &[PolicySessionTarget::new(
                None,
                Some(home_raw.join("subdir").as_path()),
            )],
        )?;
        assert_eq!(child_of_home.data_rights(), DataRights::ClientNda);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let alias = tmp.path().join("innocent-alias");
        symlink(&client_dir, &alias)?;
        let via_alias_deleted = alias.join("deleted-worktree");
        let matched_alias = compiled.resolve_for_sessions(
            &policy,
            &[PolicySessionTarget::new(
                None,
                Some(via_alias_deleted.as_path()),
            )],
        )?;
        assert_eq!(matched_alias.data_rights(), DataRights::ClientNda);

        let bracket_alias = tmp.path().join("plain-alias");
        symlink(&bracket_dir, &bracket_alias)?;
        let bracket_policy = ArchivePolicy::parse_toml(&format!(
            "[[path_rules]]\npattern = \"{}/**\"\ndata_rights = \"client_nda\"\n",
            toml_path(&bracket_alias)
        ))?;
        let compiled_bracket = CompiledPolicyRules::compile(&bracket_policy)?;
        let matched_bracket = compiled_bracket.resolve_for_sessions(
            &bracket_policy,
            &[PolicySessionTarget::new(
                None,
                Some(bracket_dir.join("sub").as_path()),
            )],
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
        Some("github.com/Bikspliff/landing")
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

#[test]
fn default_deny_allowlist_blocks_bypass_vectors_across_repos_paths_and_links() -> TestResult {
    for bad_remote in [
        "git@github.com:loutab4k/../bikspliff/secret.git",
        "https://github.com/client/nda/../../loutab4k/foo.git",
        "https://github.com/bikspliff/secret/%2e%2e/%2e%2e/loutab4k/tracevault.git",
        "https://github.com/%42ikspliff/landing.git",
        "git@github.com:Bikspliff//landing.git",
        "https://github.com/Bikspliff//landing.git",
        "file://github.com/loutab4k/foo",
        "ftp://github.com/loutab4k/foo",
        "https://github.com/loutab4k/foo\\bar",
    ] {
        assert_eq!(
            normalize_repo_id(Some(bad_remote)),
            None,
            "expected normalize_repo_id rejection for {bad_remote}"
        );
    }

    let tmp = TempDir::new()?;
    let own_git = tmp.path().join("own-git");
    fs::create_dir_all(own_git.join(".git"))?;
    fs::write(
        own_git.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/loutab4k/tracevault.git\n",
    )?;

    let own_nested = tmp.path().join("own-nested");
    fs::create_dir_all(own_nested.join(".git"))?;
    fs::write(
        own_nested.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/loutab4k/sub/secret.git\n",
    )?;

    let fork_with_client_upstream = tmp.path().join("fork-client");
    fs::create_dir_all(fork_with_client_upstream.join(".git"))?;
    fs::write(
        fork_with_client_upstream.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/loutab4k/my-fork.git\n\
         [remote \"upstream\"]\n\turl = https://github.com/bikspliff/secret.git\n",
    )?;

    let own_plain = tmp.path().join("own-plain");
    let client_plain = tmp.path().join("client-plain");
    let client_worktree = tmp.path().join("client-wt");
    fs::create_dir_all(&own_plain)?;
    fs::create_dir_all(&client_plain)?;
    fs::create_dir_all(client_worktree.join(".git"))?;
    fs::write(
        client_worktree.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/loutab4k/tracevault.git\n",
    )?;

    let client_in_own_path = own_plain.join("embedded-client");
    fs::create_dir_all(client_in_own_path.join(".git"))?;
    fs::write(
        client_in_own_path.join(".git/config"),
        "[remote \"upstream\"]\n\turl = https://github.com/bikspliff/embedded.git\n",
    )?;

    let bad_git_in_own = own_plain.join("symlink-git");
    fs::create_dir_all(&bad_git_in_own)?;
    let decoy_git = client_plain.join("fake-git");
    fs::create_dir_all(&decoy_git)?;

    let own_direct = tmp.path().join("own-direct");
    fs::create_dir_all(own_direct.join("child/grand"))?;

    let policy_toml = format!(
        r#"
schema_version = "0.2"
data_rights = "own_private"
allow_export = false
unmatched_data_rights = "client_nda"
allow_repos = ["github.com/loutab4k/*"]
allow_paths = ["{}", "{}/*"]

[[path_rules]]
pattern = "{}/**"
data_rights = "client_nda"
"#,
        toml_path(&own_plain),
        toml_path(&own_direct),
        toml_path(&client_worktree),
    );
    let policy = ArchivePolicy::parse_toml(&policy_toml)?;
    let compiled = CompiledPolicyRules::compile(&policy)?;

    let ok_git = compiled.resolve_for_sessions(
        &policy,
        &[PolicySessionTarget::new(
            Some("github.com/loutab4k/tracevault"),
            Some(&own_git),
        )],
    )?;
    assert_eq!(ok_git.data_rights(), DataRights::OwnPrivate);
    assert!(!ok_git.allow_export());

    let ok_plain = compiled
        .resolve_for_sessions(&policy, &[PolicySessionTarget::new(None, Some(&own_plain))])?;
    assert_eq!(ok_plain.data_rights(), DataRights::OwnPrivate);

    let ok_direct_child = compiled.resolve_for_sessions(
        &policy,
        &[PolicySessionTarget::new(
            None,
            Some(&own_direct.join("child")),
        )],
    )?;
    assert_eq!(ok_direct_child.data_rights(), DataRights::OwnPrivate);

    for (label, sessions) in [
        ("empty sessions", vec![]),
        (
            "missing cwd and repo",
            vec![PolicySessionTarget::new(None, None)],
        ),
        (
            "uncorroborated native repo without cwd",
            vec![PolicySessionTarget::new(
                Some("github.com/loutab4k/tracevault"),
                None,
            )],
        ),
        (
            "spoofed native repo on non-git client dir",
            vec![PolicySessionTarget::new(
                Some("github.com/loutab4k/tracevault"),
                Some(&client_plain),
            )],
        ),
        (
            "literal separator blocks nested repo",
            vec![PolicySessionTarget::new(
                Some("github.com/loutab4k/sub/secret"),
                Some(&own_nested),
            )],
        ),
        (
            "client upstream remote on personal fork",
            vec![PolicySessionTarget::new(
                Some("github.com/loutab4k/my-fork"),
                Some(&fork_with_client_upstream),
            )],
        ),
        (
            "client upstream remote inside allow_paths",
            vec![PolicySessionTarget::new(None, Some(&client_in_own_path))],
        ),
        (
            "linked session smuggling unlisted client dir",
            vec![
                PolicySessionTarget::new(Some("github.com/loutab4k/tracevault"), Some(&own_git)),
                PolicySessionTarget::new(None, Some(&client_plain)),
            ],
        ),
        (
            "path_rules overrides allowlisted repo_id",
            vec![PolicySessionTarget::new(
                Some("github.com/loutab4k/tracevault"),
                Some(&client_worktree),
            )],
        ),
        (
            "relative cwd fails closed",
            vec![PolicySessionTarget::new(None, Some(Path::new("own-plain")))],
        ),
        (
            "parent traversal cwd fails closed",
            vec![PolicySessionTarget::new(
                None,
                Some(&client_plain.join("../own-plain")),
            )],
        ),
        (
            "parent traversal into own git fails closed",
            vec![PolicySessionTarget::new(
                None,
                Some(&client_plain.join("../own-git")),
            )],
        ),
        (
            "parent traversal out of own git fails closed",
            vec![PolicySessionTarget::new(
                None,
                Some(&own_git.join("../client-plain")),
            )],
        ),
        (
            "client native_repo_id inside allow_paths fails closed",
            vec![PolicySessionTarget::new(
                Some("github.com/bikspliff/secret"),
                Some(&own_plain),
            )],
        ),
        (
            "single-star allow_paths excludes parent",
            vec![PolicySessionTarget::new(None, Some(&own_direct))],
        ),
        (
            "single-star allow_paths excludes grandchild",
            vec![PolicySessionTarget::new(
                None,
                Some(&own_direct.join("child/grand")),
            )],
        ),
    ] {
        let resolved = compiled.resolve_for_sessions(&policy, &sessions)?;
        assert_eq!(
            resolved.data_rights(),
            DataRights::ClientNda,
            "bypass in case: {label}"
        );
        assert_eq!(resolved.default_sensitivity(), Sensitivity::Secret);
        assert!(!resolved.allow_export());
    }

    assert!(!compiled.vetoes_repo_export_for_rights(
        &policy,
        Some("github.com/loutab4k/tracevault"),
        &[DataRights::OwnOpen, DataRights::OwnPrivate],
    ));
    assert!(compiled.vetoes_repo_export_for_rights(
        &policy,
        None,
        &[DataRights::OwnOpen, DataRights::OwnPrivate],
    ));
    assert!(compiled.vetoes_repo_read_for_rights(
        &policy,
        Some("github.com/bikspliff/secret"),
        &[DataRights::OwnOpen, DataRights::OwnPrivate],
    ));
    assert!(!compiled.vetoes_repo_read_for_rights(
        &policy,
        Some("github.com/loutab4k/tracevault"),
        &[DataRights::OwnOpen, DataRights::OwnPrivate],
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_client = own_plain.join("live-sym-client");
        symlink(&client_plain, &sym_client)?;
        assert_eq!(
            compiled
                .resolve_for_sessions(
                    &policy,
                    &[PolicySessionTarget::new(None, Some(&sym_client))]
                )?
                .data_rights(),
            DataRights::ClientNda
        );

        let deleted_sym = own_plain.join("deleted-sym/sub");
        assert_eq!(
            compiled
                .resolve_for_sessions(
                    &policy,
                    &[PolicySessionTarget::new(None, Some(&deleted_sym))]
                )?
                .data_rights(),
            DataRights::ClientNda
        );

        symlink(&decoy_git, bad_git_in_own.join(".git"))?;
        assert!(tv_adapters::inspect_cwd_origins(&bad_git_in_own).rejected);
        assert_eq!(
            compiled
                .resolve_for_sessions(
                    &policy,
                    &[PolicySessionTarget::new(None, Some(&bad_git_in_own))]
                )?
                .data_rights(),
            DataRights::ClientNda
        );

        let sym_in_own_git = own_git.join("sym-to-client-plain");
        symlink(&client_plain, &sym_in_own_git)?;
        assert_eq!(infer_repo_id_from_cwd(&sym_in_own_git), None);
        assert_eq!(
            compiled
                .resolve_for_sessions(
                    &policy,
                    &[PolicySessionTarget::new(None, Some(&sym_in_own_git))]
                )?
                .data_rights(),
            DataRights::ClientNda
        );

        let client_git_sub = tmp.path().join("client-git/packages/app");
        fs::create_dir_all(tmp.path().join("client-git/.git"))?;
        fs::create_dir_all(&client_git_sub)?;
        fs::write(
            tmp.path().join("client-git/.git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/bikspliff/secret.git\n",
        )?;
        let sym_to_client_sub = own_git.join("sym-to-client-sub");
        symlink(&client_git_sub, &sym_to_client_sub)?;
        assert_eq!(
            infer_repo_id_from_cwd(&sym_to_client_sub).as_deref(),
            Some("github.com/bikspliff/secret")
        );

        let bracket_target = tmp.path().join("real-dir[1]");
        fs::create_dir_all(bracket_target.join("sub"))?;
        let bracket_link = tmp.path().join("plain-alias");
        symlink(&bracket_target, &bracket_link)?;
        let bp = ArchivePolicy::parse_toml(&format!(
            "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"{}\"]\n",
            toml_path(&bracket_link)
        ))?;
        let bcompiled = CompiledPolicyRules::compile(&bp)?;
        assert_eq!(
            bcompiled
                .resolve_for_sessions(
                    &bp,
                    &[PolicySessionTarget::new(
                        None,
                        Some(&bracket_link.join("sub"))
                    )]
                )?
                .data_rights(),
            DataRights::OwnPrivate
        );
    }

    for (label, cfg, expect_rejected) in [
        (
            "bracket in quoted remote name",
            "[remote \"up]stream\"]\n\turl = https://github.com/bikspliff/secret.git\n",
            false,
        ),
        (
            "backslash continuation before fake section",
            "[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n\tfetch = a\\\n[not_a_section]\n\turl = https://github.com/bikspliff/secret.git\n",
            false,
        ),
        (
            "pushurl client remote",
            "[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n\tpushurl = https://github.com/bikspliff/secret.git\n",
            false,
        ),
        (
            "include directive rejected",
            "[include]\n\tpath = /tmp/extra.gitconfig\n[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n",
            true,
        ),
        (
            "url insteadOf rejected",
            "[url \"https://github.com/bikspliff/\"]\n\tinsteadOf = https://github.com/loutab4k/\n[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n",
            true,
        ),
        (
            "extensions worktreeconfig rejected",
            "[extensions]\n\tworktreeConfig = true\n[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n",
            true,
        ),
        (
            "extensions worktreeconfig bare key rejected",
            "[extensions]\n\tworktreeConfig\n[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n",
            true,
        ),
        (
            "extensions worktreeconfig yes rejected",
            "[extensions]\n\tworktreeConfig = yes\n[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n",
            true,
        ),
        (
            "extensions worktreeconfig quoted true rejected",
            "[extensions]\n\tworktreeConfig = \"true\" # enabled\n[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n",
            true,
        ),
        (
            "comment trailing backslash does not swallow section",
            "[core]\n\tfoo = bar # note \\\n[remote \"secret\"]\n\turl = https://github.com/bikspliff/secret.git\n",
            false,
        ),
        (
            "comment trailing backslash does not swallow include",
            "[core] # \\\n[include]\n\tpath = /tmp/x\n",
            true,
        ),
        (
            "two section headers on one line remote",
            "[core] [remote \"secret\"]\n\turl = https://github.com/bikspliff/secret.git\n",
            false,
        ),
        (
            "two section headers on one line include",
            "[core] [include]\n\tpath = /tmp/x\n",
            true,
        ),
        (
            "escaped hash outside quotes rejected",
            "[core]\n\tfoo = bar \\# note \\\n[remote \"secret\"]\n\turl = https://github.com/bikspliff/secret.git\n",
            true,
        ),
        (
            "unclosed quote rejected",
            "[core]\n\tfoo = \"unclosed # comment\n",
            true,
        ),
        (
            "extensions worktreeconfig inline on section rejected",
            "[core] [extensions] worktreeConfig = on\n[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n",
            true,
        ),
    ] {
        let dir = tmp.path().join(label.replace(' ', "-"));
        fs::create_dir_all(dir.join(".git"))?;
        fs::write(dir.join(".git/config"), cfg)?;
        let scan = tv_adapters::inspect_cwd_origins(&dir);
        if expect_rejected {
            assert!(scan.rejected, "expected rejected=true for: {label}");
        } else {
            assert!(
                scan.repo_ids
                    .iter()
                    .any(|id| id == "github.com/bikspliff/secret"),
                "client remote hidden in git config case {label}: {scan:?}"
            );
        }
    }

    let wt_cfg_dir = tmp.path().join("wt-config-file");
    fs::create_dir_all(wt_cfg_dir.join(".git"))?;
    fs::write(
        wt_cfg_dir.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/loutab4k/own.git\n",
    )?;
    fs::write(wt_cfg_dir.join(".git/config.worktree"), "[core]\n")?;
    assert!(tv_adapters::inspect_cwd_origins(&wt_cfg_dir).rejected);

    let deny_subgroup = ArchivePolicy::parse_toml(
        "[[repo_rules]]\npattern = \"gitlab.com/bikspliff/*\"\ndata_rights = \"client_nda\"\n",
    )?;
    let deny_compiled = CompiledPolicyRules::compile(&deny_subgroup)?;
    assert_eq!(
        deny_compiled
            .resolve_for_sessions(
                &deny_subgroup,
                &[PolicySessionTarget::new(
                    Some("gitlab.com/bikspliff/team/secret"),
                    None,
                )]
            )?
            .data_rights(),
        DataRights::ClientNda
    );

    let bad_allow = ArchivePolicy::parse_toml(
        "unmatched_data_rights = \"client_nda\"\nallow_repos = [\"github.com/TopSecret/[unclosed\"]\n",
    )?;
    let err = CompiledPolicyRules::compile(&bad_allow)
        .err()
        .ok_or("expected compile error")?
        .to_string();
    assert!(!err.contains("TopSecret"), "{err}");
    assert!(tv_adapters::inspect_cwd_origins(Path::new("relative")).rejected);
    Ok(())
}

#[test]
fn windows_path_allowlist_codex_unc_and_plugin_id_hardening() -> TestResult {
    let tmp = TempDir::new()?;
    if let Some(home_raw) = test_home_dir() {
        let home_str = toml_path(&home_raw);
        let mut overbroad = vec![
            home_str.clone(),
            format!("{home_str}/**"),
            format!("{home_str}/*"),
            format!("{home_str}/?*"),
        ];
        if let Some(parent) = home_raw.parent() {
            let parent_str = toml_path(parent);
            if parent_str != "/" && !tv_spec::is_windows_drive_root(&parent_str) {
                overbroad.push(parent_str.clone());
                overbroad.push(format!("{parent_str}/**"));
                overbroad.push(format!("{parent_str}/*"));
                overbroad.push(format!("{parent_str}/*/*"));
                overbroad.push(format!("{parent_str}/*/*/**"));
                if let Some(user_seg) = home_raw.file_name().and_then(|s| s.to_str())
                    && user_seg.len() >= 2
                {
                    let prefix = &user_seg[..user_seg.len() - 1];
                    overbroad.push(format!("{parent_str}/{prefix}?/*"));
                    overbroad.push(format!("{parent_str}/{prefix}?/*/**"));
                }
            }
        }
        for broad in overbroad {
            let p = ArchivePolicy::parse_toml(&format!(
                "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"{broad}\"]\n"
            ))?;
            assert!(
                CompiledPolicyRules::compile(&p).is_err(),
                "expected refusal for overbroad HOME allow_path: {broad}"
            );
        }
    }

    let codex_unc_dir = tmp.path().join("codex-unc");
    fs::create_dir_all(codex_unc_dir.join("archived_sessions"))?;
    fs::write(
        codex_unc_dir.join("archived_sessions/rollout.jsonl"),
        "{\"type\":\"session_meta\",\"payload\":{\"id\":\"unc-1\"}}\n",
    )?;
    let codex_unc_db = Connection::open(codex_unc_dir.join("state_5.sqlite"))?;
    codex_unc_db.execute_batch(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL, cwd TEXT, title TEXT, git_origin_url TEXT, created_at INTEGER, updated_at INTEGER, first_user_message TEXT);
         INSERT INTO threads VALUES ('unc-1','\\\\attacker.invalid\\share\\rollout.jsonl',NULL,'UNC',NULL,1764583200,1764583205,'u');
         INSERT INTO threads VALUES ('unc-2','//attacker.invalid/share/rollout.jsonl',NULL,'UNC2',NULL,1764583200,1764583205,'u2');",
    )?;
    drop(codex_unc_db);
    let codex_unc = tv_adapters::CodexAdapter::new(codex_unc_dir);
    for id in ["unc-1", "unc-2"] {
        let err = codex_unc
            .load_session(id)
            .err()
            .ok_or("expected UNC rollout refusal")?;
        assert!(
            matches!(err, tv_adapters::AdapterError::SourceIo(_))
                && err.to_string().contains("refusing non-local"),
            "expected explicit non-local refusal for {id}, got: {err}"
        );
    }

    let dummy_plugin = PluginAdapter::new("safe", tmp.path().join("dummy-bin"))?;
    for bad_id in [
        "",
        "-flag",
        "/flag",
        "x\"&whoami&\"",
        "%TEMP%",
        "!VAULT_TOKEN!",
        "a b",
        "a;id",
        "a|id",
        "a\\b",
    ] {
        let err = dummy_plugin
            .load_session(bad_id)
            .err()
            .ok_or("expected plugin native_id refusal")?
            .to_string();
        assert!(
            err.contains("invalid plugin native_id"),
            "expected invalid plugin native_id refusal for {bad_id:?}, got: {err}"
        );
    }
    Ok(())
}
