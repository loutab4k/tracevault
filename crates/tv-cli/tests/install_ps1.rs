#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

fn available_shells() -> Vec<&'static str> {
    let mut shells = Vec::new();
    for shell in ["pwsh", "powershell.exe"] {
        if Command::new(shell)
            .args(["-NoProfile", "-Command", "exit 0"])
            .output()
            .is_ok_and(|o| o.status.success())
        {
            shells.push(shell);
        }
    }
    shells
}

fn run_harness_with_shell(
    shell: &str,
    tmp: &Path,
    mock_body: &str,
    envs: &[(&str, &str)],
    install_dir: Option<&Path>,
    prepend_path: Option<&Path>,
) -> TestResult<Output> {
    let script = repo_root().join("install.ps1");
    let harness = tmp.join("harness.ps1");
    let body = format!(
        "Set-StrictMode -Version Latest\n\
         $ErrorActionPreference = 'Stop'\n\
         {mock_body}\n\
         $global:LASTEXITCODE = 0\n\
         & '{}'\n\
         if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n\
         if (-not $?) {{ exit 1 }}\n",
        script.display().to_string().replace('\'', "''")
    );
    fs::write(&harness, body)?;
    let mut cmd = Command::new(shell);
    cmd.args([
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        &harness.to_string_lossy(),
    ]);
    cmd.env_remove("TRACEVAULT_VERSION");
    cmd.env_remove("TRACEVAULT_INSTALL_DIR");
    cmd.env_remove("TRACEVAULT_VERIFY_ATTESTATION");
    cmd.env("USERPROFILE", tmp);
    if let Some(dir) = install_dir {
        cmd.env("TRACEVAULT_INSTALL_DIR", dir);
    }
    if let Some(prefix) = prepend_path {
        let current = std::env::var_os("PATH").unwrap_or_default();
        let joined = std::env::join_paths(
            std::iter::once(prefix.to_path_buf()).chain(std::env::split_paths(&current)),
        )?;
        cmd.env("PATH", joined);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

fn create_zip_fixture(
    shell: &str,
    tmp: &Path,
    zip_path: &Path,
    bin_path: &Path,
    extra_member: Option<(&str, &str)>,
) -> TestResult<String> {
    let extra_ps = match extra_member {
        Some((name, content)) => format!(
            "$e = $z.CreateEntry('{}')\n\
             $s = $e.Open()\n\
             $b = [Text.Encoding]::UTF8.GetBytes('{}')\n\
             $s.Write($b, 0, $b.Length)\n\
             $s.Dispose()\n",
            name.replace('\'', "''"),
            content.replace('\'', "''")
        ),
        None => String::new(),
    };
    let ps = format!(
        "Add-Type -AssemblyName System.IO.Compression.FileSystem\n\
         $z = [System.IO.Compression.ZipFile]::Open('{}', [System.IO.Compression.ZipArchiveMode]::Create)\n\
         try {{\n\
           [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, '{}', 'tracevault.exe') | Out-Null\n\
           $l = $z.CreateEntry('LICENSE')\n\
           $ls = $l.Open()\n\
           $lb = [Text.Encoding]::UTF8.GetBytes('Apache-2.0')\n\
           $ls.Write($lb, 0, $lb.Length)\n\
           $ls.Dispose()\n\
           {extra_ps}\n\
         }} finally {{ $z.Dispose() }}\n\
         $sha = [System.Security.Cryptography.SHA256]::Create()\n\
         $fs = [System.IO.File]::OpenRead('{}')\n\
         try {{ [System.BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '').ToLowerInvariant() }} finally {{ $fs.Dispose(); $sha.Dispose() }}\n",
        zip_path.display().to_string().replace('\'', "''"),
        bin_path.display().to_string().replace('\'', "''"),
        zip_path.display().to_string().replace('\'', "''"),
    );
    let helper = tmp.join("mkzip.ps1");
    fs::write(&helper, ps)?;
    let out = Command::new(shell)
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &helper.to_string_lossy(),
        ])
        .output()?;
    assert!(
        out.status.success(),
        "mkzip failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

fn mock_web_request(
    redirect_location: &str,
    zip_path: &Path,
    sums_path: &Path,
    emulate_ps51_redirect_error: bool,
) -> String {
    let redirect_block = if emulate_ps51_redirect_error {
        "  $fakeResp = [pscustomobject]@{ StatusCode = 302; Headers = @{ Location = $targetLoc } }\n\
           Write-Error -Exception (New-Object System.InvalidOperationException 'The maximum redirection count has been exceeded.') -ErrorId 'MaximumRedirectExceeded' -Category InvalidOperation -TargetObject ([pscustomobject]@{ RequestUri = $Uri })\n\
           if ($OutFile) {\n\
             [System.IO.File]::WriteAllText($OutFile, '<html>302 Found</html>')\n\
             if ($PassThru) { return $fakeResp }\n\
             return $null\n\
           }\n\
           return $fakeResp\n"
    } else {
        "  $fakeResp = [pscustomobject]@{ StatusCode = 302; Headers = @{ Location = $targetLoc } }\n\
           if ($OutFile) {\n\
             [System.IO.File]::WriteAllText($OutFile, '<html>302 Found</html>')\n\
             if ($PassThru) { return $fakeResp }\n\
             return $null\n\
           }\n\
           return $fakeResp\n"
    };
    format!(
        "function Invoke-WebRequest {{\n\
           [CmdletBinding()]\n\
           param([string]$Uri, [switch]$UseBasicParsing, [int]$MaximumRedirection, [int]$TimeoutSec, [string]$Method, [string]$OutFile, [switch]$PassThru)\n\
           if ($Method -eq 'Head') {{\n\
             $targetLoc = '{}'\n\
             {redirect_block}\
           }}\n\
           if ($Uri.StartsWith('https://github.com/loutab4k/tracevault/releases/download/') -and $Uri.EndsWith('.zip')) {{\n\
             $targetLoc = 'https://release-assets.githubusercontent.com/dl/archive.zip'\n\
             {redirect_block}\
           }}\n\
           if ($Uri.EndsWith('/SHA256SUMS.txt')) {{\n\
             Copy-Item -LiteralPath '{}' -Destination $OutFile -Force\n\
             if ($PassThru) {{ return [pscustomobject]@{{ StatusCode = 200; Headers = @{{}} }} }}\n\
             return $null\n\
           }}\n\
           if ($Uri -eq 'https://release-assets.githubusercontent.com/dl/archive.zip') {{\n\
             Copy-Item -LiteralPath '{}' -Destination $OutFile -Force\n\
             if ($PassThru) {{ return [pscustomobject]@{{ StatusCode = 200; Headers = @{{}} }} }}\n\
             return $null\n\
           }}\n\
           Write-Error \"unexpected URI: $Uri\"\n\
           return $null\n\
         }}\n",
        redirect_location.replace('\'', "''"),
        sums_path.display().to_string().replace('\'', "''"),
        zip_path.display().to_string().replace('\'', "''"),
    )
}

struct InstallFixture {
    tmp: TempDir,
    shells: Vec<&'static str>,
    primary_shell: &'static str,
    bin: PathBuf,
    version: &'static str,
    tag: String,
    archive_name: String,
    zip_path: PathBuf,
    sha: String,
    sums_path: PathBuf,
}

impl InstallFixture {
    fn new() -> TestResult<Self> {
        let shells = available_shells();
        assert!(!shells.is_empty(), "expected pwsh or powershell.exe");
        let primary_shell = shells[0];
        let tmp = TempDir::new()?;
        let bin = PathBuf::from(env!("CARGO_BIN_EXE_tracevault"));
        let version = env!("CARGO_PKG_VERSION");
        let tag = format!("v{version}");
        let archive_name = format!("tracevault-{tag}-x86_64-pc-windows-msvc.zip");
        let zip_path = tmp.path().join(&archive_name);
        let sha = create_zip_fixture(primary_shell, tmp.path(), &zip_path, &bin, None)?;
        let sums_path = tmp.path().join("SHA256SUMS.txt");
        fs::write(&sums_path, format!("{sha}  {archive_name}\n"))?;
        Ok(Self {
            tmp,
            shells,
            primary_shell,
            bin,
            version,
            tag,
            archive_name,
            zip_path,
            sha,
            sums_path,
        })
    }

    fn mock_ok(&self) -> String {
        mock_web_request(
            &format!(
                "https://github.com/loutab4k/tracevault/releases/tag/{}",
                self.tag
            ),
            &self.zip_path,
            &self.sums_path,
            false,
        )
    }

    fn mock_ps51_err(&self) -> String {
        mock_web_request(
            &format!(
                "https://github.com/loutab4k/tracevault/releases/tag/{}",
                self.tag
            ),
            &self.zip_path,
            &self.sums_path,
            true,
        )
    }
}

#[test]
fn install_ps1_installs_and_upgrades_across_available_shells() -> TestResult {
    let fx = InstallFixture::new()?;
    let mock_ok = fx.mock_ok();
    let mock_ps51_err = fx.mock_ps51_err();

    for (idx, shell) in fx.shells.iter().enumerate() {
        let install_dir = fx.tmp.path().join(format!("tools[{idx}]")).join("bin");
        let mock = if *shell == "powershell.exe" {
            &mock_ps51_err
        } else {
            &mock_ok
        };
        let out =
            run_harness_with_shell(shell, fx.tmp.path(), mock, &[], Some(&install_dir), None)?;
        assert!(
            out.status.success(),
            "{shell} valid install failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let installed = install_dir.join("tracevault.exe");
        assert!(installed.is_file());
        let ver = Command::new(&installed).arg("--version").output()?;
        assert!(ver.status.success());
        assert_eq!(
            String::from_utf8(ver.stdout)?.trim(),
            format!("tracevault {}", fx.version)
        );

        let out2 = run_harness_with_shell(
            shell,
            fx.tmp.path(),
            &mock_ps51_err,
            &[("TRACEVAULT_VERSION", &fx.tag)],
            Some(&install_dir),
            None,
        )?;
        assert!(
            out2.status.success(),
            "{shell} upgrade install with PS51 302 ErrorRecord failed: {}",
            String::from_utf8_lossy(&out2.stderr)
        );
    }
    Ok(())
}

#[test]
fn install_ps1_enforces_attestation_and_tag_guards() -> TestResult {
    let fx = InstallFixture::new()?;
    let mock_ok = fx.mock_ok();

    let gh_ok_dir = fx.tmp.path().join("gh-ok");
    let gh_fail_dir = fx.tmp.path().join("gh-fail");
    fs::create_dir_all(&gh_ok_dir)?;
    fs::create_dir_all(&gh_fail_dir)?;
    fs::write(gh_ok_dir.join("gh.cmd"), "@echo off\r\nexit /b 0\r\n")?;
    fs::write(gh_fail_dir.join("gh.cmd"), "@echo off\r\nexit /b 1\r\n")?;

    let att_ok = run_harness_with_shell(
        fx.primary_shell,
        fx.tmp.path(),
        &mock_ok,
        &[
            ("TRACEVAULT_VERSION", &fx.tag),
            ("TRACEVAULT_VERIFY_ATTESTATION", "1"),
        ],
        Some(&fx.tmp.path().join("att-ok-bin")),
        Some(&gh_ok_dir),
    )?;
    assert!(
        att_ok.status.success(),
        "attestation pass failed: {}",
        String::from_utf8_lossy(&att_ok.stderr)
    );

    let att_fail = run_harness_with_shell(
        fx.primary_shell,
        fx.tmp.path(),
        &mock_ok,
        &[
            ("TRACEVAULT_VERSION", &fx.tag),
            ("TRACEVAULT_VERIFY_ATTESTATION", "1"),
        ],
        Some(&fx.tmp.path().join("att-fail-bin")),
        Some(&gh_fail_dir),
    )?;
    assert!(!att_fail.status.success());
    assert!(
        !fx.tmp
            .path()
            .join("att-fail-bin")
            .join("tracevault.exe")
            .exists()
    );

    for bad_tag in ["../v1.0.0", "v1.0.0\nbad", "1.0.0", "v1.0.0;calc"] {
        let res = run_harness_with_shell(
            fx.primary_shell,
            fx.tmp.path(),
            &mock_ok,
            &[("TRACEVAULT_VERSION", bad_tag)],
            Some(&fx.tmp.path().join("bad-tag-bin")),
            None,
        )?;
        assert!(
            !res.status.success(),
            "expected refusal for tag {bad_tag:?}"
        );
    }
    Ok(())
}

#[test]
fn install_ps1_enforces_redirect_and_http_error_guards() -> TestResult {
    let fx = InstallFixture::new()?;

    for (label, redir) in [
        (
            "http-bin",
            format!(
                "http://github.com/loutab4k/tracevault/releases/tag/{}",
                fx.tag
            ),
        ),
        (
            "evil-host-bin",
            format!(
                "https://evil.example/loutab4k/tracevault/releases/tag/{}",
                fx.tag
            ),
        ),
    ] {
        let mock = mock_web_request(&redir, &fx.zip_path, &fx.sums_path, false);
        let res = run_harness_with_shell(
            fx.primary_shell,
            fx.tmp.path(),
            &mock,
            &[],
            Some(&fx.tmp.path().join(label)),
            None,
        )?;
        assert!(!res.status.success(), "expected refusal for {label}");
    }

    let mock_http_error = "function Invoke-WebRequest {\n\
        [CmdletBinding()]\n\
        param([string]$Uri, [switch]$UseBasicParsing, [int]$MaximumRedirection, [int]$TimeoutSec, [string]$Method, [string]$OutFile, [switch]$PassThru)\n\
        Write-Error '404 Not Found'\n\
        return $null\n\
    }\n";
    let err_res = run_harness_with_shell(
        fx.primary_shell,
        fx.tmp.path(),
        mock_http_error,
        &[("TRACEVAULT_VERSION", &fx.tag)],
        Some(&fx.tmp.path().join("http-404-bin")),
        None,
    )?;
    assert!(
        !err_res.status.success(),
        "expected refusal on non-redirect Write-Error"
    );
    Ok(())
}

#[test]
fn install_ps1_rejects_bad_checksums_archives_and_version_mismatch() -> TestResult {
    let fx = InstallFixture::new()?;
    let redirect = format!(
        "https://github.com/loutab4k/tracevault/releases/tag/{}",
        fx.tag
    );

    for (label, content) in [
        (
            "missing-sha-bin",
            format!(
                "{}  tracevault-{}-x86_64-unknown-linux-gnu.tar.gz\n",
                fx.sha, fx.tag
            ),
        ),
        (
            "bad-sha-bin",
            format!("{}  {}\n", "0".repeat(64), fx.archive_name),
        ),
        (
            "dup-sha-bin",
            format!(
                "{}  {}\n{}  {}\n",
                fx.sha, fx.archive_name, fx.sha, fx.archive_name
            ),
        ),
    ] {
        let sums = fx.tmp.path().join(format!("{label}.txt"));
        fs::write(&sums, content)?;
        let mock = mock_web_request(&redirect, &fx.zip_path, &sums, false);
        let out_dir = fx.tmp.path().join(label);
        let res = run_harness_with_shell(
            fx.primary_shell,
            fx.tmp.path(),
            &mock,
            &[("TRACEVAULT_VERSION", &fx.tag)],
            Some(&out_dir),
            None,
        )?;
        assert!(!res.status.success(), "expected refusal for {label}");
        assert!(!out_dir.join("tracevault.exe").exists());
    }

    for (label, extra_name) in [
        ("zip-slip", "../evil.exe"),
        ("unexpected-entry", "extra.txt"),
    ] {
        let evil_zip = fx.tmp.path().join(format!("{label}.zip"));
        let evil_sha = create_zip_fixture(
            fx.primary_shell,
            fx.tmp.path(),
            &evil_zip,
            &fx.bin,
            Some((extra_name, "bad")),
        )?;
        let evil_sums = fx.tmp.path().join(format!("{label}-SUMS.txt"));
        fs::write(&evil_sums, format!("{evil_sha}  {}\n", fx.archive_name))?;
        let mock = mock_web_request(&redirect, &evil_zip, &evil_sums, false);
        let out_dir = fx.tmp.path().join(format!("{label}-bin"));
        let res = run_harness_with_shell(
            fx.primary_shell,
            fx.tmp.path(),
            &mock,
            &[("TRACEVAULT_VERSION", &fx.tag)],
            Some(&out_dir),
            None,
        )?;
        assert!(!res.status.success(), "expected refusal for {label}");
        assert!(!out_dir.join("tracevault.exe").exists());
    }

    let wrong_tag = "v9.9.9";
    let wrong_name = format!("tracevault-{wrong_tag}-x86_64-pc-windows-msvc.zip");
    let wrong_sums = fx.tmp.path().join("WRONGSUMS.txt");
    fs::write(&wrong_sums, format!("{}  {wrong_name}\n", fx.sha))?;
    let mock_wrong_ver = mock_web_request(
        &format!("https://github.com/loutab4k/tracevault/releases/tag/{wrong_tag}"),
        &fx.zip_path,
        &wrong_sums,
        false,
    );
    let res = run_harness_with_shell(
        fx.primary_shell,
        fx.tmp.path(),
        &mock_wrong_ver,
        &[("TRACEVAULT_VERSION", wrong_tag)],
        Some(&fx.tmp.path().join("wrong-ver-bin")),
        None,
    )?;
    assert!(!res.status.success());
    Ok(())
}

#[test]
fn install_ps1_rejects_unsafe_install_dirs_and_junctions() -> TestResult {
    let fx = InstallFixture::new()?;
    let mock_ok = fx.mock_ok();

    for bad_dir in [
        r"relative\bin",
        r"C:relative\bin",
        r"\\server\share\bin",
        r"C:\",
        r"C:\tmp\..\bin",
        r"C:\tmp\bin:ads",
        r"C:\tmp\CON\bin",
    ] {
        let res = run_harness_with_shell(
            fx.primary_shell,
            fx.tmp.path(),
            &mock_ok,
            &[
                ("TRACEVAULT_VERSION", &fx.tag),
                ("TRACEVAULT_INSTALL_DIR", bad_dir),
            ],
            None,
            None,
        )?;
        assert!(
            !res.status.success(),
            "expected refusal for install dir {bad_dir}"
        );
    }

    let real_target = fx.tmp.path().join("real-junc-target");
    fs::create_dir_all(&real_target)?;
    let junc_dir = fx.tmp.path().join("junc-ancestor");
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc_dir.to_string_lossy(),
            &real_target.to_string_lossy(),
        ])
        .output()?;
    assert!(mklink.status.success());
    let res = run_harness_with_shell(
        fx.primary_shell,
        fx.tmp.path(),
        &mock_ok,
        &[("TRACEVAULT_VERSION", &fx.tag)],
        Some(&junc_dir.join("bin")),
        None,
    )?;
    assert!(
        !res.status.success(),
        "expected refusal for junction ancestor"
    );
    assert!(!real_target.join("bin").join("tracevault.exe").exists());
    Ok(())
}
