use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Barrier;

use tempfile::TempDir;

use super::{CASE, CliFixture, TestResult, TestValue};
use serde_json::Value;
use tv_vault::AgeSanitizedKeyRing;

fn concurrent_copies(
    first: &CliFixture,
    second: &CliFixture,
    dest: &Path,
) -> TestValue<[Output; 2]> {
    let start = Barrier::new(2);
    let run = |cli: &CliFixture| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tracevault"));
        command
            .current_dir(cli.0.path())
            .args(["--vault-home", "home", "replicate", CASE, "--secondary-dir"])
            .arg(dest);
        start.wait();
        command.output()
    };
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| run(first));
        let other = run(second);
        let one = worker.join().map_err(|_| "replication worker failed")?;
        Ok([one?, other?])
    })
}

#[test]
fn same_revision_can_be_replicated_concurrently_to_a_fresh_secondary() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let dest = cli.path("backup");
    for output in concurrent_copies(&cli, &cli, &dest)? {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(
        fs::read(dest.join("vault.meta.json"))?
            == fs::read(cli.path("home/vault/vault.meta.json"))?
    );
    verify_gc_replication(&cli, true)
}

#[test]
fn incompatible_secondary_metadata_is_preserved_and_refused() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let primary = fs::read(cli.path("home/vault/vault.meta.json"))?;
    fs::create_dir(cli.path("backup"))?;
    let path = cli.path("backup/vault.meta.json");
    for field in ["hash_algorithm", "format_version"] {
        let mut meta: serde_json::Value = serde_json::from_slice(&primary)?;
        meta[field] = "incompatible".into();
        let original = serde_json::to_vec(&meta)?;
        fs::write(&path, &original)?;
        cli.run(&REPLICATE, 1)?;
        assert!(fs::read(&path)? == original);
        assert!(!cli.path("backup/objects").exists());
    }
    verify_gc_replication(&cli, false)
}

#[test]
fn competing_primaries_cannot_replace_the_winning_recipients() -> TestResult {
    let a = CliFixture::uploaded()?;
    let b = CliFixture::uploaded()?;
    let dir = TempDir::new()?;
    let dest = dir.path().join("backup");
    let results = concurrent_copies(&a, &b, &dest)?;
    assert_eq!(results.iter().filter(|o| o.status.success()).count(), 1);
    let meta = fs::read(dest.join("vault.meta.json"))?;
    for (cli, output) in [&a, &b].into_iter().zip(results) {
        let winner = output.status.success();
        assert_eq!(
            fs::read(cli.path("home/vault/vault.meta.json"))? == meta,
            winner
        );
        if !winner {
            assert_eq!(output.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&output.stderr).contains("recipients"));
        }
        verify_gc_replication(cli, winner)?;
    }
    Ok(())
}

const REPLICATE: [&str; 4] = ["replicate", CASE, "--secondary-dir", "backup"];

fn verify_gc_replication(cli: &CliFixture, replicated: bool) -> TestResult {
    let report = cli.json(&["gc", "--dry-run"])?;
    assert_eq!(report["delete_locked"], true);
    assert_eq!(report["eligible_count"], 0);
    let candidates = report["candidates"]
        .as_array()
        .ok_or("missing GC candidates")?;
    assert_eq!(candidates.len(), 2);
    for row in candidates {
        assert_eq!(row["case_id"], CASE);
        assert_eq!(row["revision"], 1);
        assert_eq!(row["eligible"], false);
        let reasons = row["block_reasons"]
            .as_array()
            .ok_or("missing GC reasons")?;
        assert_eq!(
            reasons.iter().any(|r| r == "missing_replicated_secondary"),
            !replicated
        );
    }
    Ok(())
}

#[test]
fn replicate_cli_verifies_both_domains_without_raw_key_and_repairs_on_rerun() -> TestResult {
    let cli = CliFixture::uploaded()?;
    verify_gc_replication(&cli, false)?;
    fs::rename(cli.path("home/keys/raw.agekey"), cli.path("offline-key"))?;
    let first = cli.json(&[&REPLICATE[..], &["--revision", "1"]].concat())?;
    assert_eq!(
        first,
        serde_json::json!({
            "case_id": CASE, "revision": 1, "primary_backend_id": "primary",
            "secondary_backend_id": "secondary", "replicated_objects": 5,
            "deduplicated_objects": 0, "verified_objects": 5, "state": "replicated_secondary"
        })
    );
    verify_gc_replication(&cli, true)?;
    let source = cli.path("home/vault");
    let backup = cli.path("backup");
    let manifest: tv_spec::CaseManifest = serde_json::from_slice(&fs::read(
        cli.path(&format!("home/staging/cases/{CASE}/rev-1/manifest.json")),
    )?)?;
    let reference = tv_vault::ref_rel_path(manifest.case_id(), manifest.revision());
    for name in ["vault.meta.json", &reference] {
        assert!(fs::read(source.join(name))? == fs::read(backup.join(name))?);
    }
    let mut raw = Vec::new();
    let mut sanitized = 0;
    for (path, digest) in manifest.files_blake3() {
        let domain = tv_vault::domain_for_staged_path(path)?;
        let rel = tv_vault::object_rel_path(domain, digest);
        let ct = fs::read(source.join(&rel))?;
        assert_ne!(ct.as_slice(), b"");
        assert!(ct == fs::read(backup.join(&rel))?);
        if domain == tv_spec::KeyDomain::Raw {
            raw.push(rel);
        } else {
            sanitized += 1;
        }
    }
    assert_eq!((raw.len(), sanitized), (2, 3));
    let repeat = cli.json(&REPLICATE)?;
    assert_eq!(repeat["verified_objects"], 5);
    assert_eq!(repeat["deduplicated_objects"], 5);
    assert_eq!(repeat["replicated_objects"], 0);
    let [oversized, damaged] = raw.as_slice() else {
        return Err("expected two raw objects".into());
    };
    fs::File::create(backup.join(oversized))?.set_len(257 * 1024 * 1024)?;
    let len = fs::metadata(backup.join(damaged))?.len();
    fs::File::create(backup.join(damaged))?.set_len(len)?;
    fs::write(backup.join(&reference), b"different ref")?;
    let repaired = cli.json(&REPLICATE)?;
    assert_eq!(repaired["replicated_objects"], 2);
    assert_eq!(repaired["deduplicated_objects"], 3);
    for rel in [oversized, damaged, &reference] {
        assert!(fs::read(source.join(rel))? == fs::read(backup.join(rel))?);
    }
    assert!(!cli.path("home/keys/raw.agekey").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn replicate_cli_rejects_external_symlinks_even_for_non_overlapping_destinations() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let external = TempDir::new()?;
    fs::create_dir(external.path().join("existing"))?;
    std::os::unix::fs::symlink(external.path(), cli.path("link"))?;
    for dir in ["link/new", "link/existing"] {
        cli.run(&["replicate", CASE, "--secondary-dir", dir], 2)?;
    }
    assert!(!external.path().join("new").exists());
    assert_eq!(fs::read_dir(external.path().join("existing"))?.count(), 0);
    verify_gc_replication(&cli, false)
}

#[test]
fn replicate_cli_refuses_unverified_revisions_and_overlapping_backends() -> TestResult {
    let cli = CliFixture::new()?;
    cli.collect()?;
    assert!(cli.run(&REPLICATE, 1)?.contains("distilled"));
    assert!(!cli.path("backup").exists());
    cli.run(&["upload-and-verify", CASE], 0)?;
    for dir in [
        "home/vault",
        "home",
        "home/vault/new/nested",
        "missing/../home/vault",
        "home/../backup",
    ] {
        cli.run(&["replicate", CASE, "--secondary-dir", dir], 2)?;
    }
    assert!(!cli.path("home/vault/new").exists());
    cli.run(&[&REPLICATE[..], &["--revision", "0"]].concat(), 2)?;
    for id in ["primary", " primary ", "", "  "] {
        cli.run(
            &[&REPLICATE[..], &["--secondary-backend-id", id]].concat(),
            2,
        )?;
    }
    assert!(!cli.path("backup").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(cli.path("home/vault"), cli.path("alias"))?;
        cli.run(&["replicate", CASE, "--secondary-dir", "alias/child"], 2)?;
        assert!(!cli.path("home/vault/child").exists());
        fs::create_dir(cli.path("backup"))?;
        symlink(cli.path("backup"), cli.path("link"))?;
        cli.run(&["replicate", CASE, "--secondary-dir", "link/."], 2)?;
        symlink(cli.path("home/vault/objects"), cli.path("backup/objects"))?;
        cli.run(&REPLICATE, 2)?;
        fs::create_dir(cli.path("linked"))?;
        fs::hard_link(
            cli.path("backup/vault.meta.json"),
            cli.path("linked/vault.meta.json"),
        )?;
        cli.run(&["replicate", CASE, "--secondary-dir", "linked"], 2)?;
    }
    verify_gc_replication(&cli, false)
}

#[test]
fn replicate_cli_checks_recipients_and_ref_before_advancing() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let metadata = cli.path("home/vault/vault.meta.json");
    let original = fs::read(&metadata)?;
    let mut meta: Value = serde_json::from_slice(&original)?;
    let sanitized = meta["sanitized_recipient"]
        .as_str()
        .ok_or("missing recipient")?;
    for invalid in [
        meta["sanitized_recipient"].clone(),
        Value::from(""),
        Value::from(format!(" {sanitized} ")),
    ] {
        meta["raw_recipient"] = invalid;
        fs::write(&metadata, serde_json::to_vec(&meta)?)?;
        cli.run(&REPLICATE, 1)?;
    }
    fs::write(&metadata, original)?;
    fs::create_dir_all(cli.path("backup"))?;
    let other = cli.path("backup/vault.meta.json");
    meta["raw_recipient"] = "different".into();
    fs::write(&other, serde_json::to_vec(&meta)?)?;
    cli.run(&REPLICATE, 1)?;
    assert!(!cli.path("backup/objects").exists());
    fs::copy(&metadata, &other)?;
    let keys = AgeSanitizedKeyRing::load_file(&cli.path("home/keys/sanitized.agekey"))?;
    let wrong = tv_vault::SanitizedKeyRing::encrypt_sanitized(&keys, b"{}")?;
    fs::write(
        cli.path(&format!("home/vault/refs/{CASE}/rev-1.json.age")),
        wrong,
    )?;
    assert!(cli.run(&REPLICATE, 1)?.contains("sha256 mismatch"));
    assert!(!cli.path("backup/refs").exists());
    verify_gc_replication(&cli, false)
}

#[test]
fn replicate_cli_advances_only_the_selected_revision() -> TestResult {
    let cli = CliFixture::uploaded()?;
    cli.collect()?;
    cli.run(&REPLICATE, 1)?;
    let result = cli.json(&[
        "replicate",
        CASE,
        "--secondary-dir",
        "another/nested/backup",
        "--revision",
        "1",
        "--secondary-backend-id",
        "external",
    ])?;
    assert_eq!(result["revision"], 1);
    assert_eq!(result["secondary_backend_id"], "external");
    let gc = cli.json(&["gc", "--dry-run"])?;
    let rows = gc["candidates"].as_array().ok_or("missing GC candidates")?;
    assert_eq!(rows.len(), 4);
    for row in rows {
        let expected = if row["revision"] == 1 {
            "replicated_secondary"
        } else {
            "distilled"
        };
        assert_eq!(row["state"], expected);
    }
    assert_eq!(gc["delete_locked"], true);
    Ok(())
}
