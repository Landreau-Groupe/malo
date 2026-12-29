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
    stderr: String,
}

#[cfg(unix)]
fn run_bounded(cmd: &mut Command, timeout: Duration) -> std::io::Result<BoundedOutput> {
    let mut err_file = tempfile::tempfile()?;
    let err_dup = err_file.try_clone()?;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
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

    err_file.seek(SeekFrom::Start(0))?;
    let mut stderr_bytes = Vec::new();
    err_file.read_to_end(&mut stderr_bytes)?;

    Ok(BoundedOutput {
        status,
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

/// HARDENING-ID: shard_097-H01 | RISK: Overflow | TARGET: scripts/install.ps1:82 add_user_path
#[test]
fn install_ps1_single_entry_user_path_must_not_concatenate_as_scalar_string() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("scripts/install.ps1"))?;
    let unarrayed_pipeline =
        src.contains("$entries = $userPath.Split(\";\") | Where-Object") && src.contains("$entries + $binDir");
    assert!(
        !unarrayed_pipeline,
        "install.ps1:82 unwraps single-element Where-Object output into scalar [string], \
         turning `$entries + $binDir` on line 85 into string concatenation without `;` separator"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H02 | RISK: Injection | TARGET: scripts/install.sh:144 desktop_entry
#[test]
#[cfg(target_os = "linux")]
fn install_sh_desktop_exec_must_quote_prefix_containing_spaces() -> TestResult {
    let script = repo_root().join("scripts/install.sh");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("my apps");
    std::fs::create_dir_all(&home)?;

    let fake_bin = tmp.path().join("fake-malo");
    write_executable(&fake_bin, "#!/usr/bin/env bash\necho \"malo 0.1.0\"\n")?;

    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-doctor")
        .env("HOME", &home);
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    if !out.status.success() {
        return Ok(());
    }

    let desktop_path = home.join(".local/share/applications/malo.desktop");
    let content = std::fs::read_to_string(&desktop_path)?;
    let exec_line = content
        .lines()
        .find(|l| l.starts_with("Exec="))
        .ok_or("malo.desktop missing Exec= line")?;
    let target = prefix.join("bin/malo");
    assert!(
        exec_line.starts_with("Exec=\"") && exec_line.contains(&*target.to_string_lossy()),
        "malo.desktop Exec= leaves path with spaces unquoted: {exec_line} (stderr: {})",
        out.stderr
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H03 | RISK: Injection | TARGET: scripts/install.sh:144 desktop_entry
#[test]
#[cfg(target_os = "linux")]
fn install_sh_desktop_exec_must_prevent_newline_key_injection() -> TestResult {
    let script = repo_root().join("scripts/install.sh");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let evil_prefix = tmp.path().join("bad\nTerminal=true\nX-Pad=1");
    std::fs::create_dir_all(&home)?;

    let fake_bin = tmp.path().join("fake-malo");
    write_executable(&fake_bin, "#!/usr/bin/env bash\necho \"malo 0.1.0\"\n")?;

    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(&evil_prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-doctor")
        .env("HOME", &home);
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    if !out.status.success() {
        return Ok(());
    }

    let content = std::fs::read_to_string(home.join(".local/share/applications/malo.desktop"))?;
    assert!(
        !content.lines().any(|l| l == "Terminal=true"),
        "newline in --prefix injected `Terminal=true` key into malo.desktop:\n{content}"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H04 | RISK: Leak | TARGET: scripts/install.sh:157 macos_iconset
#[test]
#[cfg(unix)]
fn install_sh_macos_iconset_tmpdir_must_be_cleaned_when_sips_fails() -> TestResult {
    let script = repo_root().join("scripts/install.sh");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    let fake_sys = tmp.path().join("fake-sys");
    let work_tmpdir = tmp.path().join("tmpdir");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&fake_sys)?;
    std::fs::create_dir_all(&work_tmpdir)?;

    let fake_bin = tmp.path().join("fake-malo");
    write_executable(&fake_bin, "#!/usr/bin/env bash\necho \"malo 0.1.0\"\n")?;
    #[cfg(not(target_os = "macos"))]
    write_executable(
        &fake_sys.join("uname"),
        "#!/usr/bin/env bash\necho Darwin\n",
    )?;
    write_executable(&fake_sys.join("sips"), "#!/usr/bin/env bash\nexit 1\n")?;
    write_executable(&fake_sys.join("iconutil"), "#!/usr/bin/env bash\nexit 0\n")?;

    let path_env = format!("{}:{}", fake_sys.display(), base_path_env());
    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-doctor")
        .env("HOME", &home)
        .env("TMPDIR", &work_tmpdir)
        .env("PATH", path_env);
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert!(
        !out.status.success(),
        "install.sh must fail when sips fails during macOS iconset build"
    );

    let leftovers: Vec<_> = std::fs::read_dir(&work_tmpdir)?
        .filter_map(std::result::Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        leftovers.is_empty(),
        "install.sh:157 leaked temporary iconset dir(s) in TMPDIR after sips failed: {leftovers:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H05 | RISK: Injection | TARGET: scripts/install.sh:196 macos_info_plist
#[test]
#[cfg(unix)]
fn install_sh_macos_info_plist_must_escape_or_reject_xml_in_version() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let release_scripts = tmp.path().join("release/scripts");
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    let fake_sys = tmp.path().join("fake-sys");
    std::fs::create_dir_all(&release_scripts)?;
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&fake_sys)?;

    // Copy without Cargo.toml so install.sh falls back to `$TARGET_BIN --version`.
    let copied_script = release_scripts.join("install.sh");
    std::fs::copy(repo_root().join("scripts/install.sh"), &copied_script)?;

    let fake_bin = tmp.path().join("fake-malo");
    write_executable(
        &fake_bin,
        "#!/usr/bin/env bash\nprintf 'malo 1.0.0&<x>\\n'\n",
    )?;
    #[cfg(not(target_os = "macos"))]
    write_executable(
        &fake_sys.join("uname"),
        "#!/usr/bin/env bash\necho Darwin\n",
    )?;

    let path_env = format!("{}:{}", fake_sys.display(), base_path_env());
    let mut cmd = Command::new("bash");
    cmd.arg(&copied_script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-doctor")
        .env("HOME", &home)
        .env("PATH", path_env);
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    if !out.status.success() {
        return Ok(());
    }

    let plist_path = home.join("Applications/Malo.app/Contents/Info.plist");
    let plist = std::fs::read_to_string(&plist_path)?;
    assert!(
        !plist.contains("1.0.0&<x>"),
        "install.sh:196 interpolated unescaped XML characters into Info.plist:\n{plist}"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H06 | RISK: Injection | TARGET: scripts/install.sh:229 init_repo_argv
#[test]
#[cfg(unix)]
fn install_sh_init_repo_must_not_allow_cli_option_injection() -> TestResult {
    let script = repo_root().join("scripts/install.sh");
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    let log = tmp.path().join("calls.log");
    std::fs::create_dir_all(&home)?;

    let fake_bin = tmp.path().join("fake-malo");
    write_executable(
        &fake_bin,
        "#!/usr/bin/env bash\n\
         if [ \"${1:-}\" = \"--version\" ]; then echo \"malo 0.1.0\"; exit 0; fi\n\
         (IFS='|'; printf '%s\\n' \"$*\") >> \"$FAKE_LOG\"\n",
    )?;

    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--from-binary")
        .arg(&fake_bin)
        .arg("--no-desktop")
        .arg("--no-doctor")
        .arg("--init-repo")
        .arg("--dry-run")
        .env("HOME", &home)
        .env("FAKE_LOG", &log);
    let out = run_bounded(&mut cmd, Duration::from_secs(5))?;
    if !out.status.success() {
        return Ok(());
    }

    let recorded = std::fs::read_to_string(&log)?;
    let init_line = recorded
        .lines()
        .find(|l| l.starts_with("init|"))
        .ok_or("missing recorded init invocation")?;
    let parts: Vec<&str> = init_line.split('|').collect();
    let sep_pos = parts.iter().position(|p| *p == "--");
    let arg_pos = parts.iter().position(|p| *p == "--dry-run");
    assert!(
        matches!((sep_pos, arg_pos), (Some(s), Some(a)) if a > s),
        "install.sh:229 passed leading-hyphen --init-repo without `--` separator: {parts:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H07 | RISK: Leak | TARGET: scripts/install.ps1:51 tmp_bin_cleanup
#[test]
fn install_ps1_must_clean_up_tmp_binary_on_copy_or_move_failure() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("scripts/install.ps1"))?;
    let start = src
        .find("$tmpBin =")
        .ok_or("install.ps1 missing $tmpBin assignment")?;
    let tail = src.get(start..).unwrap_or("");
    let end = tail
        .find("Write-Host \"[malo] Binaire installé")
        .ok_or("install.ps1 missing post-install marker")?;
    let block = tail.get(..end).unwrap_or("");
    assert!(
        (block.contains("finally") || block.contains("catch"))
            && block.contains("Remove-Item")
            && block.contains("$tmpBin"),
        "install.ps1:51-53 copies/moves $tmpBin with no try/finally cleanup on failure: {block}"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H08 | RISK: IO | TARGET: scripts/install.ps1:106 post_install_exit_codes
#[test]
fn install_ps1_must_check_lastexitcode_after_post_install_commands() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("scripts/install.ps1"))?;
    let start = src
        .find("& $targetBin --version")
        .ok_or("install.ps1 missing `& $targetBin --version`")?;
    let tail = src.get(start..).unwrap_or("");
    let exit_checks = tail.matches("$LASTEXITCODE").count();
    assert!(
        exit_checks >= 3,
        "install.ps1:106-112 must check $LASTEXITCODE after --version, init, and doctor (found {exit_checks})"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H09 | RISK: IO | TARGET: scripts/install.ps1:86 user_path_reg_expand_sz
#[test]
fn windows_install_and_uninstall_must_preserve_reg_expand_sz_user_path() -> TestResult {
    for rel in ["scripts/install.ps1", "scripts/uninstall.ps1"] {
        let src = std::fs::read_to_string(repo_root().join(rel))?;
        let uses_flattening_api =
            src.contains("[Environment]::SetEnvironmentVariable(\"Path\",");
        let preserves_expand_kind =
            src.contains("DoNotExpandEnvironmentNames") || src.contains("ExpandString");
        assert!(
            !uses_flattening_api || preserves_expand_kind,
            "{rel} overwrites HKCU\\Environment\\Path via SetEnvironmentVariable (flattens REG_EXPAND_SZ to REG_SZ)"
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_097-H10 | RISK: Injection | TARGET: scripts/uninstall.ps1:99 purge_reparse_check
#[test]
fn uninstall_ps1_purge_must_check_reparse_point_before_recursive_delete() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("scripts/uninstall.ps1"))?;
    let start = src
        .find("if ($Purge)")
        .ok_or("uninstall.ps1 missing `if ($Purge)` block")?;
    let purge_block = src.get(start..).unwrap_or("");
    assert!(
        purge_block.contains("ReparsePoint"),
        "uninstall.ps1:99,103 calls Remove-Item -Recurse -Force under PowerShell 5.1 without checking ReparsePoint"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H11 | RISK: Injection | TARGET: scripts/uninstall.sh:57 xdg_relative_purge
#[test]
#[cfg(target_os = "linux")]
fn uninstall_sh_purge_must_not_delete_relative_xdg_config_path() -> TestResult {
    let script = repo_root().join("scripts/uninstall.sh");
    let tmp = tempfile::tempdir()?;
    let cwd = tmp.path().join("cwd");
    let home = tmp.path().join("home");
    let prefix = tmp.path().join("prefix");
    let xdg_state = tmp.path().join("state");
    let sentinel = cwd.join("rel_cfg/malo/sentinel.txt");
    std::fs::create_dir_all(sentinel.parent().ok_or("sentinel parent missing")?)?;
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&xdg_state)?;
    std::fs::write(&sentinel, "do-not-delete")?;

    let mut cmd = Command::new("bash");
    cmd.current_dir(&cwd)
        .arg(&script)
        .arg("--prefix")
        .arg(&prefix)
        .arg("--purge")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", "rel_cfg")
        .env("XDG_STATE_HOME", &xdg_state);
    let _ = run_bounded(&mut cmd, Duration::from_secs(5))?;
    assert!(
        sentinel.exists(),
        "uninstall.sh:57 deleted relative path ./rel_cfg/malo/sentinel.txt via unvalidated XDG_CONFIG_HOME"
    );
    Ok(())
}

/// HARDENING-ID: shard_097-H12 | RISK: Injection | TARGET: scripts/install.ps1:108 init_repo_argv
#[test]
fn install_ps1_init_repo_must_guard_against_cli_option_injection() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("scripts/install.ps1"))?;
    let has_separator = src.contains("init --install-hook '--' $InitRepo")
        || src.contains("init --install-hook -- $InitRepo")
        || src.contains("init \"--install-hook\" \"--\" $InitRepo");
    let rejects_leading_hyphen = src.contains("$InitRepo.StartsWith('-')");
    assert!(
        has_separator || rejects_leading_hyphen,
        "install.ps1:108 invokes `& $targetBin init $InitRepo --install-hook` without `--` separator or leading-hyphen rejection"
    );
    Ok(())
}
