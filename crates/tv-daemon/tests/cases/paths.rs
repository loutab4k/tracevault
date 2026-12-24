#[cfg(unix)]
use std::fs;

use tempfile::TempDir;
#[cfg(unix)]
use tv_daemon::DaemonConfig;
use tv_daemon::{DaemonState, OpaqueCasStore};
#[cfg(unix)]
use tv_spec::KeyDomain;
use tv_spec::{CaseId, RevisionNumber};
#[cfg(unix)]
use tv_vault::blake3_of;

use crate::{CASE, Result, config};
#[cfg(unix)]
use crate::{TOKEN, seed, support::Server};

#[cfg(unix)]
#[tokio::test]
async fn configured_ancestors_resolve_but_vault_links_fail_closed() -> Result {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new_in("/tmp")?;
    let home = tmp.path().join("home");
    let mut cfg = DaemonConfig::new(home.clone(), TOKEN.into());
    let secondary = home.join("backups/secondary");
    cfg.secondary_dir = Some(secondary.clone());
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let path = format!("/v1/replicate/{CASE}/1");
    assert_eq!(server.request("POST", &path, b"").await?.status, 200);
    assert!(cfg.cache_dir.is_dir());
    assert!(secondary.join("vault.meta.json").is_file());
    let alias = tmp.path().join("alias");
    symlink(&home, &alias)?;
    let via_alias = DaemonConfig::new(alias, TOKEN.into());
    DaemonState::from_config(&via_alias)?;
    for (i, root) in [&cfg.vault_dir, &secondary].into_iter().enumerate() {
        let link = home.join(format!("linked-{i}"));
        symlink(root, &link)?;
        let mut bad = cfg.clone();
        if i == 0 {
            bad.vault_dir = link.join(".");
            assert!(OpaqueCasStore::new(&bad.vault_dir, 1024).is_err());
        } else {
            bad.secondary_dir = Some(link);
        }
        assert!(DaemonState::from_config(&bad).is_err());
    }
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    symlink(&outside, cfg.vault_dir.join("proofs"))?;
    assert!(
        store
            .put_proof(&CaseId::parse(CASE)?, RevisionNumber::new(1)?, b"{}")
            .is_err()
    );
    assert_eq!(fs::read_dir(outside)?.count(), 0);
    Ok(())
}

#[test]
fn secondary_cannot_nest_in_a_new_case_aliased_vault() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let probe = cfg.vault_home.join("probe");
    std::fs::create_dir(&probe)?;
    let insensitive = cfg.vault_home.join("PROBE").try_exists()?;
    let nested = cfg.vault_home.join("VAULT/nested");
    cfg.secondary_dir = Some(nested.join("sec"));
    let result = DaemonState::from_config(&cfg);
    assert_eq!(result.is_err(), insensitive);
    assert_eq!(nested.try_exists()?, !insensitive);
    Ok(())
}

#[test]
fn rejected_secondary_configuration_creates_no_directories() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let nested = cfg.vault_dir.join("nested");
    let other = cfg.vault_home.join("other");
    let mut traversal = other.as_os_str().to_os_string();
    traversal.push(std::path::MAIN_SEPARATOR_STR);
    traversal.push("..");
    traversal.push(std::path::MAIN_SEPARATOR_STR);
    traversal.push("sec");
    for (dir, id) in [
        (nested.join("sec"), "backup"),
        (other.join("sec"), "primary"),
        (other.join("sec"), " primary "),
        (other.join("sec"), "   "),
        (std::path::PathBuf::from(traversal), "backup"),
    ] {
        cfg.secondary_dir = Some(dir.clone());
        cfg.secondary_backend_id = id.into();
        let res = DaemonState::from_config(&cfg);
        assert!(
            res.is_err(),
            "expected err for dir={dir:?} id={id:?} vault_dir={:?}",
            cfg.vault_dir
        );
        assert!(!nested.try_exists()?);
        assert!(!other.try_exists()?);
    }
    cfg.vault_dir = other.join("vault");
    cfg.secondary_dir = Some(other.clone());
    assert!(DaemonState::from_config(&cfg).is_err());
    assert!(!other.try_exists()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn configured_paths_cannot_follow_links_inside_either_vault() -> Result {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    let alias = cfg.vault_home.join("alias");
    let outside = cfg.vault_home.join("outside");
    cfg.secondary_dir = Some(secondary.clone());
    seed(&cfg)?;
    DaemonState::from_config(&cfg)?;
    fs::create_dir(&outside)?;
    symlink(&cfg.vault_dir, &alias)?;
    let mut bad = cfg.clone();
    bad.secondary_dir = Some(alias.join("nested/sec"));
    assert!(DaemonState::from_config(&bad).is_err());
    assert!(!cfg.vault_dir.join("nested").try_exists()?);
    for root in [&cfg.vault_dir, &secondary] {
        symlink(&outside, root.join("redirect"))?;
        let mut bad = cfg.clone();
        bad.cache_dir = root.join("redirect/cache");
        assert!(DaemonState::from_config(&bad).is_err());
    }
    let mut bad = cfg.clone();
    bad.secondary_dir = Some(alias.join("redirect/backup"));
    assert!(DaemonState::from_config(&bad).is_err());
    bad = cfg;
    bad.vault_dir = secondary.join("redirect/vault");
    assert!(DaemonState::from_config(&bad).is_err());
    assert_eq!(fs::read_dir(outside)?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn configured_files_and_cache_reject_symlink_targets_and_traversal() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    DaemonState::from_config(&cfg)?;
    for (name, original) in [
        ("key", &cfg.sanitized_key),
        ("db", &cfg.index_db),
        ("cache", &cfg.cache_dir),
    ] {
        let link = cfg.vault_home.join(format!("linked-{name}"));
        std::os::unix::fs::symlink(original, &link)?;
        for path in [link, cfg.vault_home.join("missing/../file")] {
            let mut bad = cfg.clone();
            match name {
                "key" => bad.sanitized_key = path,
                "db" => bad.index_db = path,
                _ => bad.cache_dir = path,
            }
            assert!(DaemonState::from_config(&bad).is_err());
        }
    }
    assert!(!cfg.vault_home.join("missing").try_exists()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn hard_links_cannot_be_read_or_replaced() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let store = OpaqueCasStore::new(&cfg.vault_dir, 32)?;
    let digest = blake3_of(b"content")?;
    store.put_object(KeyDomain::Raw, &digest, b"age-encryption.org/v1\noriginal")?;
    let path = cfg
        .vault_dir
        .join(tv_vault::object_rel_path(KeyDomain::Raw, &digest));
    fs::hard_link(&path, tmp.path().join("outside"))?;
    assert!(store.get_object(KeyDomain::Raw, &digest).is_err());
    assert!(store.head_object(KeyDomain::Raw, &digest).is_err());
    assert!(
        store
            .put_object(KeyDomain::Raw, &digest, b"age-encryption.org/v1\nchanged")
            .is_err()
    );
    assert_eq!(fs::read(path)?, b"age-encryption.org/v1\noriginal");
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_components_and_oversized_reads_fail_closed() -> Result {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let frame = b"age-encryption.org/v1\ntest";
    let store = OpaqueCasStore::new(&cfg.vault_dir, frame.len())?;
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    symlink(&outside, cfg.vault_dir.join("objects"))?;
    let digest = blake3_of(b"test")?;
    assert!(store.put_object(KeyDomain::Raw, &digest, frame).is_err());
    assert!(store.head_object(KeyDomain::Raw, &digest).is_err());
    assert_eq!(fs::read_dir(&outside)?.count(), 0);
    let id = CaseId::parse(CASE)?;
    let rev = RevisionNumber::new(1)?;
    store.put_ref(&id, rev, frame)?;
    let path = cfg.vault_dir.join(tv_vault::ref_rel_path(&id, rev));
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(cfg.vault_dir.join("refs"))?
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    fs::write(&path, b"age-encryption.org/v1\nlarge")?;
    assert!(store.get_ref(&id, rev).is_err());
    let link = cfg.vault_dir.join("refs").join(CASE).join("rev-2.json.age");
    symlink(&path, link)?;
    assert!(store.list_refs().is_err());
    assert!(store.put_ref(&id, RevisionNumber::new(2)?, frame).is_err());
    assert_eq!(fs::read(path)?, b"age-encryption.org/v1\nlarge");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn existing_vault_paths_become_private_before_streaming() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let digest = blake3_of(b"private")?;
    let path = cfg
        .vault_dir
        .join(tv_vault::object_rel_path(KeyDomain::Raw, &digest));
    let parent = path.parent().ok_or("missing object parent")?;
    fs::create_dir_all(parent)?;
    let bytes = b"age-encryption.org/v1\nprivate";
    fs::write(&path, bytes)?;
    for directory in parent
        .ancestors()
        .take_while(|dir| dir.starts_with(&cfg.vault_dir))
    {
        fs::set_permissions(directory, fs::Permissions::from_mode(0o755))?;
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    let server = Server::start(&cfg).await?;
    let object = format!("/v1/objects/raw/{digest}");
    assert_eq!(server.request("GET", &object, b"").await?.body, bytes);
    for directory in parent
        .ancestors()
        .take_while(|dir| dir.starts_with(&cfg.vault_dir))
    {
        assert_eq!(fs::metadata(directory)?.permissions().mode() & 0o777, 0o700);
    }
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    fs::hard_link(&path, tmp.path().join("outside"))?;
    let refused = server.request("GET", &object, b"").await?;
    assert!(matches!(refused.status, 409 | 500));
    assert_ne!(refused.body, bytes);
    Ok(())
}

#[test]
fn concurrent_proof_updates_and_reads_never_fail() -> Result {
    use std::sync::{Arc, Barrier};

    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let store = Arc::new(OpaqueCasStore::new(&cfg.vault_dir, 1024)?);
    let id = CaseId::parse(CASE)?;
    let rev = RevisionNumber::new(1)?;
    let proof_a = br#"{"status":"a"}"#;
    let proof_b = br#"{"status":"longer-b"}"#;
    store.put_proof(&id, rev, proof_a)?;
    for _ in 0..60 {
        let start = Arc::new(Barrier::new(4));
        std::thread::scope(|scope| -> Result {
            let mut handles = Vec::new();
            for worker in 0..4_u32 {
                let start = Arc::clone(&start);
                let store = Arc::clone(&store);
                let id = id.clone();
                handles.push(scope.spawn(
                    move || -> std::result::Result<(), tv_daemon::DaemonError> {
                        start.wait();
                        if worker < 2 {
                            let body: &[u8] = if worker == 0 { proof_a } else { proof_b };
                            store.put_proof(&id, rev, body)?;
                        } else {
                            for _ in 0..6 {
                                let bytes = store.get_proof(&id, rev)?;
                                assert!(bytes.as_ref() == proof_a || bytes.as_ref() == proof_b);
                            }
                        }
                        Ok(())
                    },
                ));
            }
            for handle in handles {
                handle.join().map_err(|_| "proof worker panicked")??;
            }
            Ok(())
        })?;
    }
    Ok(())
}
