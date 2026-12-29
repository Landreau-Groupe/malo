use crate::common::{TestResult, repo_root};
#[cfg(unix)]
use std::io::{Read, Seek, SeekFrom};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
struct BoundedOutput {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

#[cfg(unix)]
fn run_bounded(cmd: &mut Command, timeout: Duration) -> std::io::Result<BoundedOutput> {
    let mut out_file = tempfile::tempfile()?;
    let mut err_file = tempfile::tempfile()?;
    let out_dup = out_file.try_clone()?;
    let err_dup = err_file.try_clone()?;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(out_dup))
        .stderr(Stdio::from(err_dup));

    let mut child = cmd.spawn()?;
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "subprocess exceeded bounded timeout",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    out_file.seek(SeekFrom::Start(0))?;
    err_file.seek(SeekFrom::Start(0))?;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    out_file.read_to_end(&mut stdout_bytes)?;
    err_file.read_to_end(&mut stderr_bytes)?;

    Ok(BoundedOutput {
        status,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body)?;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(unix)]
fn base_path_env() -> String {
    std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned())
}

#[test]
#[cfg(unix)]
fn install_and_uninstall_sh_pass_bash_syntax_check() -> TestResult {
    for rel in ["scripts/install.sh", "scripts/uninstall.sh"] {
        let script = repo_root().join(rel);
        let mut cmd = Command::new("bash");
        cmd.arg("-n").arg(&script);
        let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
        assert!(
            out.status.success(),
            "bash -n failed for {rel}: {}",
            out.stderr
        );
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn install_sh_help_and_argument_errors() -> TestResult {
    let script = repo_root().join("scripts/install.sh");
    let tmp = tempfile::tempdir()?;

    for flag in ["-h", "--help"] {
        let mut cmd = Command::new("bash");
        cmd.arg(&script).arg(flag);
        let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
        assert_eq!(out.status.code(), Some(0), "help flag {flag} must exit 0");
        for expected in [
            "--prefix",
            "--from-binary",
            "--no-build",
            "--no-desktop",
            "--init-repo",
            "--import-ssh",
            "--no-doctor",
            "-h, --help",
        ] {
            assert!(
                out.stdout.contains(expected),
                "install.sh {flag} missing option {expected}"
            );
        }
    }

    for bad_args in [
        vec!["--does-not-exist"],
        vec!["--prefix"],
        vec!["--from-binary"],
        vec!["--init-repo"],
    ] {
        let mut cmd = Command::new("bash");
        cmd.arg(&script).args(&bad_args);
        let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "install.sh {bad_args:?} must exit 2, got {:?} ({})",
            out.status.code(),
            out.stderr
        );
        assert!(!out.stderr.trim().is_empty());
    }

    let missing_bin = tmp.path().join("missing-malo");
    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(tmp.path().join("prefix"))
        .arg("--from-binary")
        .arg(&missing_bin)
        .arg("--no-desktop")
        .arg("--no-doctor");
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert_eq!(out.status.code(), Some(2));

    let non_exec = tmp.path().join("non-exec-malo");
    std::fs::write(&non_exec, "#!/usr/bin/env bash\necho nope\n")?;
    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(tmp.path().join("prefix"))
        .arg("--from-binary")
        .arg(&non_exec)
        .arg("--no-desktop")
        .arg("--no-doctor");
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert_eq!(out.status.code(), Some(2));
    Ok(())
}

#[test]
#[cfg(unix)]
fn install_sh_installs_binary_hermetically_with_path_status() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let script = repo_root().join("scripts/install.sh");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    std::fs::create_dir_all(&home)?;

    let fake_bin = tmp.path().join("fake-malo");
    let fake_body = "#!/usr/bin/env bash\necho \"malo 0.1.0\"\n";
    write_executable(&fake_bin, fake_body)?;

    // First run: prefix/bin not in PATH.
    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-desktop")
        .arg("--no-doctor")
        .env("HOME", &home)
        .env("PATH", base_path_env());
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", out.stderr);

    let bin_dir = prefix.join("bin");
    let target = bin_dir.join("malo");
    assert!(target.is_file());
    let mode = std::fs::metadata(&target)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);
    assert_eq!(std::fs::read_to_string(&target)?, fake_body);

    for entry in std::fs::read_dir(&bin_dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".tmp"), "unexpected leftover tmp: {name}");
    }
    assert!(out.stdout.contains("malo 0.1.0"));
    assert!(out.stdout.contains("NOTE : ajoutez"));

    // Second run: self-reinstall (--from-binary == installed target) with bin_dir in PATH.
    let path_with_bin = format!("{}:{}", bin_dir.display(), base_path_env());
    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&target)
        .arg("--no-desktop")
        .arg("--no-doctor")
        .env("HOME", &home)
        .env("PATH", path_with_bin);
    let out2 = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert_eq!(out2.status.code(), Some(0), "stderr: {}", out2.stderr);
    assert!(out2.stdout.contains("PATH OK"));
    assert_eq!(std::fs::read_to_string(&target)?, fake_body);
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn install_sh_linux_desktop_launcher_and_icon_match_contract() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let script = repo_root().join("scripts/install.sh");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    std::fs::create_dir_all(&home)?;

    let fake_bin = tmp.path().join("fake-malo");
    write_executable(&fake_bin, "#!/usr/bin/env bash\necho \"malo 0.1.0\"\n")?;

    // With --no-desktop, no launcher or icon files are created.
    let mut no_desk = Command::new("bash");
    no_desk
        .arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-desktop")
        .arg("--no-doctor")
        .env("HOME", &home);
    let out_no = run_bounded(&mut no_desk, Duration::from_secs(5))?;
    assert_eq!(out_no.status.code(), Some(0), "stderr: {}", out_no.stderr);
    let desktop_file = home.join(".local/share/applications/malo.desktop");
    let icon_file = home.join(".local/share/icons/hicolor/128x128/apps/malo.png");
    assert!(!desktop_file.exists());
    assert!(!icon_file.exists());

    // Default desktop integration creates icon + .desktop with 0644 permissions.
    let mut desk = Command::new("bash");
    desk.arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-doctor")
        .env("HOME", &home);
    let out = run_bounded(&mut desk, Duration::from_secs(5))?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", out.stderr);

    assert!(icon_file.is_file());
    assert_eq!(
        std::fs::metadata(&icon_file)?.permissions().mode() & 0o777,
        0o644
    );
    let expected_icon = repo_root().join("crates/malo-os/assets/malo-icon-128.png");
    assert_eq!(std::fs::read(&icon_file)?, std::fs::read(expected_icon)?);

    assert!(desktop_file.is_file());
    assert_eq!(
        std::fs::metadata(&desktop_file)?.permissions().mode() & 0o777,
        0o644
    );
    let target = prefix.join("bin/malo");
    let content = std::fs::read_to_string(&desktop_file)?;
    let lines: Vec<&str> = content.lines().collect();
    assert!(lines.contains(&"[Desktop Entry]"));
    assert!(lines.contains(&"Type=Application"));
    assert!(lines.contains(&"Name=Malo"));
    assert!(lines.contains(&"Icon=malo"));
    assert!(lines.contains(&"Terminal=false"));
    assert!(lines.contains(&"Categories=System;Security;Utility;"));
    assert!(lines.contains(&"StartupWMClass=malo"));
    let exec_plain = format!("Exec={} gui", target.display());
    let exec_quoted = format!("Exec=\"{}\" gui", target.display());
    assert!(
        lines.iter().any(|l| *l == exec_plain || *l == exec_quoted),
        "unexpected Exec line in malo.desktop: {content}"
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn install_sh_post_install_hooks_invoke_expected_subcommands() -> TestResult {
    let script = repo_root().join("scripts/install.sh");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    let repo = tmp.path().join("sample-repo");
    let log = tmp.path().join("calls.log");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&repo)?;

    let fake_bin = tmp.path().join("fake-malo");
    write_executable(
        &fake_bin,
        "#!/usr/bin/env bash\n\
         (IFS='|'; printf '%s\\n' \"$*\") >> \"$FAKE_LOG\"\n\
         if [ \"${1:-}\" = \"--version\" ]; then echo \"malo 0.1.0\"; fi\n",
    )?;

    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-desktop")
        .arg("--import-ssh")
        .arg("--init-repo")
        .arg(&repo)
        .env("HOME", &home)
        .env("FAKE_LOG", &log);
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", out.stderr);

    let recorded = std::fs::read_to_string(&log)?;
    let calls: Vec<&str> = recorded.lines().collect();
    assert_eq!(calls.len(), 4, "expected 4 invocations, got: {calls:?}");
    assert_eq!(calls.first().copied(), Some("--version"));
    assert_eq!(calls.get(1).copied(), Some("ssh|host|import"));
    let init_parts: Vec<&str> = calls.get(2).copied().unwrap_or("").split('|').collect();
    assert_eq!(init_parts.first().copied(), Some("init"));
    let repo_str = repo.to_string_lossy();
    assert!(init_parts.contains(&repo_str.as_ref()));
    assert!(init_parts.contains(&"--install-hook"));
    assert_eq!(calls.get(3).copied(), Some("doctor"));
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn install_sh_auto_detects_release_bundle_binary_and_icon() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let bundle = tmp.path().join("release");
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    std::fs::create_dir_all(&bundle)?;
    std::fs::create_dir_all(&home)?;

    let copied_script = bundle.join("install.sh");
    std::fs::copy(repo_root().join("scripts/install.sh"), &copied_script)?;
    let bundle_bin = bundle.join("malo");
    let bin_body = "#!/usr/bin/env bash\necho \"malo 0.1.0-bundle\"\n";
    write_executable(&bundle_bin, bin_body)?;
    let bundle_icon = bundle.join("malo-icon.png");
    let icon_bytes = b"dummy-png-bytes";
    std::fs::write(&bundle_icon, icon_bytes)?;

    let mut cmd = Command::new("bash");
    cmd.arg(&copied_script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--no-doctor")
        .env("HOME", &home);
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", out.stderr);
    assert_eq!(std::fs::read_to_string(prefix.join("bin/malo"))?, bin_body);
    assert_eq!(
        std::fs::read(home.join(".local/share/icons/hicolor/128x128/apps/malo.png"))?,
        icon_bytes
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn uninstall_sh_help_and_argument_errors() -> TestResult {
    let script = repo_root().join("scripts/uninstall.sh");
    for flag in ["-h", "--help"] {
        let mut cmd = Command::new("bash");
        cmd.arg(&script).arg(flag);
        let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
        assert_eq!(out.status.code(), Some(0));
        for expected in ["--prefix", "--purge", "-h, --help"] {
            assert!(
                out.stdout.contains(expected),
                "uninstall.sh {flag} missing {expected}"
            );
        }
    }
    for bad_args in [vec!["--unknown"], vec!["--prefix"]] {
        let mut cmd = Command::new("bash");
        cmd.arg(&script).args(&bad_args);
        let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
        assert_eq!(out.status.code(), Some(2));
        assert!(!out.stderr.trim().is_empty());
    }
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn uninstall_sh_preserves_state_by_default_and_purges_with_flag() -> TestResult {
    let script = repo_root().join("scripts/uninstall.sh");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    let xdg_cfg = tmp.path().join("xdg-config");
    let xdg_state = tmp.path().join("xdg-state");

    let bin_path = prefix.join("bin/malo");
    let desktop_path = home.join(".local/share/applications/malo.desktop");
    let icon_path = home.join(".local/share/icons/hicolor/128x128/apps/malo.png");
    let cfg_file = xdg_cfg.join("malo/malo.toml");
    let state_file = xdg_state.join("malo/audit.jsonl");

    for p in [&bin_path, &desktop_path, &icon_path, &cfg_file, &state_file] {
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(p, "data")?;
    }

    // Default uninstall keeps config & state.
    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state);
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", out.stderr);
    assert!(!bin_path.exists());
    assert!(!desktop_path.exists());
    assert!(!icon_path.exists());
    assert!(cfg_file.exists());
    assert!(state_file.exists());
    assert!(out.stdout.contains("conservés"));

    // Recreate binary & desktop entries and run --purge.
    for p in [&bin_path, &desktop_path, &icon_path] {
        std::fs::write(p, "data")?;
    }
    let mut purge = Command::new("bash");
    purge
        .arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--purge")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state);
    let out_purge = run_bounded(&mut purge, Duration::from_secs(5))?;
    assert_eq!(
        out_purge.status.code(),
        Some(0),
        "stderr: {}",
        out_purge.stderr
    );
    assert!(!bin_path.exists());
    assert!(!desktop_path.exists());
    assert!(!icon_path.exists());
    assert!(!xdg_cfg.join("malo").exists());
    assert!(!xdg_state.join("malo").exists());
    assert!(out_purge.stdout.contains("purgés"));
    Ok(())
}

#[test]
fn shell_scripts_static_safety_and_cargo_version_contract() -> TestResult {
    let root = repo_root();
    let install_sh = std::fs::read_to_string(root.join("scripts/install.sh"))?;
    let uninstall_sh = std::fs::read_to_string(root.join("scripts/uninstall.sh"))?;
    let cargo_toml = std::fs::read_to_string(root.join("Cargo.toml"))?;

    for (name, src) in [
        ("install.sh", &install_sh),
        ("uninstall.sh", &uninstall_sh),
    ] {
        assert!(
            src.starts_with("#!/usr/bin/env bash\n"),
            "{name} missing env bash shebang"
        );
        assert!(
            src.contains("set -euo pipefail"),
            "{name} missing set -euo pipefail"
        );
        for forbidden in ["curl ", "wget ", "base64 -d", "eval "] {
            assert!(!src.contains(forbidden), "{name} contains {forbidden}");
        }
    }

    assert!(install_sh.contains("cargo build --release --locked"));
    assert!(install_sh.contains("trap ") && install_sh.contains("TMP_BIN"));
    assert!(install_sh.contains("com.landreau.malo"));
    assert!(install_sh.contains("Cargo.toml"));
    let first_version_line = cargo_toml
        .lines()
        .find(|l| l.starts_with("version = \""))
        .ok_or("Cargo.toml missing workspace version line")?;
    assert_eq!(first_version_line, "version = \"0.1.0\"");

    assert!(uninstall_sh.contains("Library/Application Support/Malo"));
    assert!(uninstall_sh.contains("XDG_CONFIG_HOME"));
    assert!(uninstall_sh.contains("XDG_STATE_HOME"));
    Ok(())
}

#[test]
fn powershell_scripts_static_contracts_and_no_encoded_commands() -> TestResult {
    let root = repo_root();
    let install_ps1 = std::fs::read_to_string(root.join("scripts/install.ps1"))?;
    let uninstall_ps1 = std::fs::read_to_string(root.join("scripts/uninstall.ps1"))?;

    for (name, src) in [
        ("install.ps1", &install_ps1),
        ("uninstall.ps1", &uninstall_ps1),
    ] {
        assert!(
            src.starts_with("#Requires -Version 5.1"),
            "{name} missing #Requires -Version 5.1"
        );
        assert!(
            src.contains("$ErrorActionPreference = \"Stop\""),
            "{name} missing Stop preference"
        );
        let lower = src.to_ascii_lowercase();
        for forbidden in [
            "invoke-expression",
            "iex ",
            "invoke-webrequest",
            "curl ",
            "wget ",
        ] {
            assert!(!lower.contains(forbidden), "{name} contains {forbidden}");
        }
        // Only the doc comment mentions `-EncodedCommand` ("Zéro `-EncodedCommand`").
        let code_lines: String = src
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.starts_with('#') && !t.contains("Zéro `-EncodedCommand`")
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code_lines.to_ascii_lowercase().contains("-encodedcommand"),
            "{name} invokes -EncodedCommand"
        );
    }

    for required in [
        "[string]$FromBinary",
        "[string]$InstallRoot",
        "[switch]$SkipShortcut",
        "[switch]$SkipDoctor",
        "[string]$InitRepo",
        "cargo build --release --locked",
        "if ($LASTEXITCODE -ne 0)",
        "Copy-Item -LiteralPath",
        "Move-Item -LiteralPath",
        "HKCU:\\Software\\Classes\\AppUserModelId\\Malo.Security",
        "DisplayName",
        "ShowInSettings",
        "IconBackgroundColor",
        "IconUri",
    ] {
        assert!(
            install_ps1.contains(required),
            "install.ps1 missing {required}"
        );
    }

    for required in [
        "[string]$InstallRoot",
        "[switch]$Purge",
        "[switch]$KeepPath",
        "function Resolve-SafeInstallRoot",
        "$env:USERPROFILE",
        "$env:LOCALAPPDATA",
        "$env:APPDATA",
        "GetPathRoot",
        "Malo.lnk",
        "malo-icon.png",
        "HKCU:\\Software\\Classes\\AppUserModelId\\Malo.Security",
        "if ($Purge)",
    ] {
        assert!(
            uninstall_ps1.contains(required),
            "uninstall.ps1 missing {required}"
        );
    }
    Ok(())
}
