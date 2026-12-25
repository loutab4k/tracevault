use super::merge_repo_policies;
use tv_spec::{ArchivePolicy, DataRights, Sensitivity};

#[test]
fn omissions_are_neutral_and_explicit_vetoes_win_in_either_order()
-> Result<(), Box<dyn std::error::Error>> {
    let empty = ArchivePolicy::parse_toml("exclude_paths = ['.env']")?;
    let open = ArchivePolicy::parse_toml("data_rights = 'own_open'")?;
    let allow = ArchivePolicy::parse_toml("allow_export = true")?;
    let veto = ArchivePolicy::parse_toml("allow_export = false")?;
    let secret = ArchivePolicy::parse_toml("default_sensitivity = 'secret'")?;
    for flip in [false, true] {
        let merge = |mut items: Vec<ArchivePolicy>| {
            if flip {
                items.reverse();
            }
            merge_repo_policies(&items)?.ok_or_else(|| "missing policy".to_string())
        };
        let merged = merge(vec![open.clone(), empty.clone()])?;
        assert_eq!(merged.explicit_data_rights(), Some(DataRights::OwnOpen));
        assert_eq!(merged.explicit_sensitivity(), None);
        assert_eq!(merged.explicit_allow_export(), None);
        assert_eq!(merged.exclude_paths(), [".env"]);
        let granted = merge(vec![allow.clone(), empty.clone()])?;
        assert_eq!(granted.explicit_data_rights(), None);
        assert_eq!(granted.explicit_allow_export(), Some(true));
        let denied = merge(vec![veto.clone(), allow.clone()])?;
        assert_eq!(denied.explicit_allow_export(), Some(false));
        let restricted = merge(vec![secret.clone(), allow.clone()])?;
        assert_eq!(restricted.explicit_sensitivity(), Some(Sensitivity::Secret));
        assert!(!restricted.allow_export());
    }
    Ok(())
}

#[tokio::test]
async fn index_write_failure_leaves_the_same_revision_available_for_retry()
-> Result<(), Box<dyn std::error::Error>> {
    use super::{
        CollectError, LoadCaseError, SourcePaths, T3Adapter, collect_linked, load_linked_case,
    };
    use crate::paths::{VaultPaths, ensure_vault_initialized};
    use tv_index::SqliteIndex;
    let temp = tempfile::TempDir::new()?;
    let paths = VaultPaths::resolve(Some(temp.path()), None);
    ensure_vault_initialized(&paths).await?;
    let inputs = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/t3-codex-basic/inputs");
    let source = T3Adapter::new(inputs.join("t3/statev2.sqlite"));
    let linked = load_linked_case(
        &source,
        "t3:fixture-0001",
        &SourcePaths {
            codex_dir: Some(inputs.join("codex")),
            ..SourcePaths::default()
        },
        false,
        false,
    )
    .map_err(LoadCaseError::into_message)?;
    let dir = paths
        .staging_dir
        .join("cases")
        .join(linked.case_id.as_str())
        .join("rev-1");
    let conn = rusqlite::Connection::open(&paths.index_db)?;
    conn.execute_batch(
        "CREATE TRIGGER block_case_insert BEFORE INSERT ON cases
         BEGIN SELECT RAISE(ABORT, 'simulated read-only index failure'); END;",
    )?;
    drop(conn);
    let writable = SqliteIndex::open(&paths.index_db)?;
    let (_, reason) = collect_linked(&paths, &writable, &linked, None, None)
        .err()
        .map(CollectError::into_command)
        .ok_or("write unexpectedly succeeded")?;
    assert!(reason.contains("simulated read-only"), "{reason}");
    assert!(!dir.exists());
    let conn = rusqlite::Connection::open(&paths.index_db)?;
    conn.execute_batch("DROP TRIGGER block_case_insert;")?;
    drop(conn);
    let (staged, _) =
        collect_linked(&paths, &writable, &linked, None, None).map_err(|e| e.into_command().1)?;
    assert_eq!(staged.manifest.revision().get(), 1);
    super::staging::rollback(&paths, &writable, &staged).map_err(|(_, msg)| msg)?;
    assert!(dir.join("manifest.json").is_file());
    Ok(())
}

#[test]
fn load_and_collect_excluded_path_exit_codes_match() {
    use super::{CollectError, LoadCaseError};
    assert_eq!(LoadCaseError::ExcludedPath.into_collect_command().0, 1);
    assert_eq!(CollectError::ExcludedPath.into_command().0, 1);
    assert_eq!(
        LoadCaseError::Skippable("malformed source record")
            .into_collect_command()
            .0,
        2
    );
    assert_eq!(
        CollectError::Skippable("malformed source record")
            .into_command()
            .0,
        1
    );
}
