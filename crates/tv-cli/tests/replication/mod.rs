use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Barrier;

use tempfile::TempDir;

use super::{CASE, CliFixture, TestResult, TestValue, verify_gc_replication};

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
        cli.run(&super::REPLICATE, 1)?;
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
