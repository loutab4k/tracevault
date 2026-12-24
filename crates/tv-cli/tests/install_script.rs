#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

fn sha256_hex(bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("shasum");
        c.args(["-a", "256"]);
        c
    } else {
        Command::new("sha256sum")
    };
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(bytes)?;
    }
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    let line = String::from_utf8(out.stdout)?;
    Ok(line
        .split_whitespace()
        .next()
        .ok_or("missing digest")?
        .to_owned())
}

fn write_exec(path: &Path, body: &str) -> TestResult {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn build_tar_gz(dir: &Path, archive_path: &Path, members: &[&str]) -> TestResult {
    let mut cmd = Command::new("tar");
    cmd.args(["-czf"]).arg(archive_path).arg("-C").arg(dir);
    for m in members {
        cmd.arg(m);
    }
    let out = cmd.output()?;
    assert!(
        out.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn fake_target() -> &'static str {
    if cfg!(target_os = "macos") {
        "aarch64-apple-darwin"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    }
}

struct StubEnv {
    tmp: TempDir,
    bin: PathBuf,
    install_dir: PathBuf,
    payload_dir: PathBuf,
}

impl StubEnv {
    fn new(version_printed: &str, sums_override: Option<String>, gh_exit: i32) -> TestResult<Self> {
        let tmp = TempDir::new()?;
        let bin = tmp.path().join("bin");
        let install_dir = tmp.path().join("install");
        let payload_dir = tmp.path().join("payload");
        let server_dir = tmp.path().join("server");
        fs::create_dir_all(&bin)?;
        fs::create_dir_all(&install_dir)?;
        fs::create_dir_all(&payload_dir)?;
        fs::create_dir_all(&server_dir)?;

        write_exec(
            &payload_dir.join("tracevault"),
            &format!("#!/bin/sh\nprintf '%s\\n' '{version_printed}'\n"),
        )?;
        fs::write(payload_dir.join("LICENSE"), "Apache-2.0\n")?;

        let target = fake_target();
        let archive_name = format!("tracevault-v0.2.0-{target}.tar.gz");
        let archive_path = server_dir.join(&archive_name);
        build_tar_gz(&payload_dir, &archive_path, &["LICENSE", "tracevault"])?;
        let digest = sha256_hex(&fs::read(&archive_path)?)?;
        let sums = sums_override.unwrap_or_else(|| format!("{digest}  {archive_name}\n"));
        fs::write(server_dir.join("SHA256SUMS.txt"), sums)?;

        write_exec(
            &bin.join("curl"),
            &format!(
                r#"#!/bin/sh
url=""
out=""
write_out=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -w) write_out="$2"; shift 2 ;;
        --proto|--connect-timeout|--max-time) shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
case "$url" in
    */releases/latest)
        if [ -n "$write_out" ]; then
            printf 'https://github.com/loutab4k/tracevault/releases/tag/v0.2.0'
        fi
        ;;
    */SHA256SUMS.txt)
        cp "{server}/SHA256SUMS.txt" "$out"
        ;;
    *tracevault-v0.2.0-*.tar.gz)
        cp "{server}/{archive_name}" "$out"
        ;;
    *)
        exit 22
        ;;
esac
"#,
                server = server_dir.display(),
            ),
        )?;

        write_exec(
            &bin.join("gh"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{log}\"\nexit {gh_exit}\n",
                log = tmp.path().join("gh.log").display()
            ),
        )?;

        Ok(Self {
            tmp,
            bin,
            install_dir,
            payload_dir,
        })
    }

    fn run(&self, extra_env: &[(&str, &str)]) -> TestResult<Output> {
        let orig_path = std::env::var("PATH").unwrap_or_default();
        let path = format!("{}:{orig_path}", self.bin.display());
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(repo_root().join("install.sh"))
            .env("PATH", path)
            .env("HOME", self.tmp.path())
            .env("TRACEVAULT_INSTALL_DIR", &self.install_dir)
            .env_remove("TRACEVAULT_VERSION")
            .env_remove("TRACEVAULT_LIBC")
            .env_remove("TRACEVAULT_VERIFY_ATTESTATION");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        Ok(cmd.output()?)
    }
}

#[test]
fn install_script_verifies_checksum_version_and_attestation() -> TestResult {
    let env = StubEnv::new("tracevault 0.2.0", None, 0)?;
    let out = env.run(&[])?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let installed = env.install_dir.join("tracevault");
    assert!(installed.is_file());
    assert_eq!(
        fs::metadata(&installed)?.permissions().mode() & 0o777,
        0o755
    );
    let ver = Command::new(&installed).arg("--version").output()?;
    assert_eq!(String::from_utf8(ver.stdout)?, "tracevault 0.2.0\n");

    let attested = env.run(&[("TRACEVAULT_VERIFY_ATTESTATION", "1")])?;
    assert!(
        attested.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&attested.stderr)
    );
    let gh_log = fs::read_to_string(env.tmp.path().join("gh.log"))?;
    assert!(gh_log.contains("attestation verify"), "{gh_log}");
    assert!(gh_log.contains(".tar.gz"), "{gh_log}");
    assert!(
        gh_log.contains("--signer-workflow loutab4k/tracevault/.github/workflows/release.yml"),
        "{gh_log}"
    );

    let fail_attest = StubEnv::new("tracevault 0.2.0", None, 1)?;
    let bad_att = fail_attest.run(&[("TRACEVAULT_VERIFY_ATTESTATION", "1")])?;
    assert!(!bad_att.status.success());
    assert!(!fail_attest.install_dir.join("tracevault").exists());

    let crlf_env = StubEnv::new("tracevault 0.2.0", None, 0)?;
    let target = fake_target();
    let archive_name = format!("tracevault-v0.2.0-{target}.tar.gz");
    let crlf_digest = sha256_hex(&fs::read(
        crlf_env.tmp.path().join("server").join(&archive_name),
    )?)?;
    fs::write(
        crlf_env.tmp.path().join("server/SHA256SUMS.txt"),
        format!("{crlf_digest}  {archive_name}\r\n"),
    )?;
    let crlf_out = crlf_env.run(&[])?;
    assert!(
        crlf_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&crlf_out.stderr)
    );
    Ok(())
}

#[test]
fn install_script_rejects_adversarial_inputs_and_archives() -> TestResult {
    let target = fake_target();
    let archive_name = format!("tracevault-v0.2.0-{target}.tar.gz");
    let env = StubEnv::new("tracevault 0.2.0", None, 0)?;

    for bad_ver in [
        "../v0.2.0",
        "v0.2.0\n",
        "v0.2.0\n../../evil",
        "0.2.0",
        "v1..2.0",
    ] {
        let out = env.run(&[("TRACEVAULT_VERSION", bad_ver)])?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success()
                && (stderr.contains("invalid release tag format")
                    || stderr.contains("must not contain '..'")),
            "accepted or wrong error for {bad_ver:?}: {stderr}"
        );
    }
    assert!(
        !env.run(&[("TRACEVAULT_VERIFY_ATTESTATION", "true")])?
            .status
            .success()
    );

    let ww_dir = env.tmp.path().join("world-writable");
    fs::create_dir_all(&ww_dir)?;
    fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777))?;
    let ww_str = ww_dir.display().to_string();
    assert!(
        !env.run(&[("TRACEVAULT_INSTALL_DIR", &ww_str)])?
            .status
            .success()
    );
    for bad_dir in ["relative/bin", "/tmp/foo/../bar"] {
        assert!(
            !env.run(&[("TRACEVAULT_INSTALL_DIR", bad_dir)])?
                .status
                .success(),
            "accepted {bad_dir:?}"
        );
    }

    let bad_redir = StubEnv::new("tracevault 0.2.0", None, 0)?;
    write_exec(
        &bad_redir.bin.join("curl"),
        "#!/bin/sh\nprintf 'https://evil.example/releases/tag/v0.2.0'\n",
    )?;
    assert!(!bad_redir.run(&[])?.status.success());

    let bad_sum = StubEnv::new(
        "tracevault 0.2.0",
        Some(format!("{}  {archive_name}\n", "0".repeat(64))),
        0,
    )?;
    assert!(!bad_sum.run(&[])?.status.success());
    assert!(!bad_sum.install_dir.join("tracevault").exists());

    let dup_sum = StubEnv::new("tracevault 0.2.0", None, 0)?;
    let dup_digest = sha256_hex(&fs::read(
        dup_sum.tmp.path().join("server").join(&archive_name),
    )?)?;
    fs::write(
        dup_sum.tmp.path().join("server/SHA256SUMS.txt"),
        format!("{dup_digest}  {archive_name}\n{dup_digest}  {archive_name}\n"),
    )?;
    let dup_out = dup_sum.run(&[])?;
    assert!(!dup_out.status.success());
    assert!(
        String::from_utf8_lossy(&dup_out.stderr).contains("duplicated"),
        "{}",
        String::from_utf8_lossy(&dup_out.stderr)
    );

    let daemon_ver = StubEnv::new("tracevaultd 0.2.0", None, 0)?;
    assert!(!daemon_ver.run(&[])?.status.success());
    assert!(!daemon_ver.install_dir.join("tracevault").exists());

    let sym_env = StubEnv::new("tracevault 0.2.0", None, 0)?;
    let real_dir = sym_env.tmp.path().join("real");
    let link_dir = sym_env.tmp.path().join("link");
    fs::create_dir_all(&real_dir)?;
    symlink(&real_dir, &link_dir)?;
    let trailing = format!("{}/", link_dir.display());
    assert!(
        !sym_env
            .run(&[("TRACEVAULT_INSTALL_DIR", &trailing)])?
            .status
            .success()
    );

    let dest_dir_env = StubEnv::new("tracevault 0.2.0", None, 0)?;
    fs::create_dir_all(dest_dir_env.install_dir.join("tracevault"))?;
    assert!(!dest_dir_env.run(&[])?.status.success());

    let dest_sym_env = StubEnv::new("tracevault 0.2.0", None, 0)?;
    let decoy = dest_sym_env.tmp.path().join("decoy");
    fs::write(&decoy, b"keep")?;
    symlink(&decoy, dest_sym_env.install_dir.join("tracevault"))?;
    assert!(!dest_sym_env.run(&[])?.status.success());
    Ok(())
}

#[test]
fn install_script_rejects_bad_archives_and_platforms() -> TestResult {
    let target = fake_target();
    let archive_name = format!("tracevault-v0.2.0-{target}.tar.gz");

    let extra_env = StubEnv::new("tracevault 0.2.0", None, 0)?;
    fs::write(extra_env.payload_dir.join("extra"), "bad")?;
    let extra_archive = extra_env.tmp.path().join("server").join(&archive_name);
    build_tar_gz(
        &extra_env.payload_dir,
        &extra_archive,
        &["LICENSE", "tracevault", "extra"],
    )?;
    let extra_digest = sha256_hex(&fs::read(&extra_archive)?)?;
    fs::write(
        extra_env.tmp.path().join("server/SHA256SUMS.txt"),
        format!("{extra_digest}  {archive_name}\n"),
    )?;
    assert!(!extra_env.run(&[])?.status.success());

    let sym_tar_env = StubEnv::new("tracevault 0.2.0", None, 0)?;
    fs::remove_file(sym_tar_env.payload_dir.join("LICENSE"))?;
    symlink("/etc/passwd", sym_tar_env.payload_dir.join("LICENSE"))?;
    let sym_archive = sym_tar_env.tmp.path().join("server").join(&archive_name);
    build_tar_gz(
        &sym_tar_env.payload_dir,
        &sym_archive,
        &["LICENSE", "tracevault"],
    )?;
    let sym_digest = sha256_hex(&fs::read(&sym_archive)?)?;
    fs::write(
        sym_tar_env.tmp.path().join("server/SHA256SUMS.txt"),
        format!("{sym_digest}  {archive_name}\n"),
    )?;
    assert!(!sym_tar_env.run(&[])?.status.success());

    let uname_env = StubEnv::new("tracevault 0.2.0", None, 0)?;
    write_exec(
        &uname_env.bin.join("uname"),
        "#!/bin/sh\nif [ \"$1\" = \"-s\" ]; then echo Linux; else echo aarch64; fi\n",
    )?;
    assert!(
        !uname_env
            .run(&[("TRACEVAULT_LIBC", "musl")])?
            .status
            .success()
    );
    write_exec(
        &uname_env.bin.join("uname"),
        "#!/bin/sh\nif [ \"$1\" = \"-s\" ]; then echo Darwin; else echo x86_64; fi\n",
    )?;
    assert!(!uname_env.run(&[])?.status.success());
    write_exec(
        &uname_env.bin.join("uname"),
        "#!/bin/sh\nif [ \"$1\" = \"-s\" ]; then echo FreeBSD; else echo amd64; fi\n",
    )?;
    assert!(!uname_env.run(&[])?.status.success());
    Ok(())
}
