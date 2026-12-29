use crate::common::{TestResult, repo_root};

/// QUARANTINE: scripts/install.sh:129 | Desktop launcher and icon paths ignore XDG_DATA_HOME and overwrite ~/.local/share even for a custom --prefix (and uninstall.sh:45 deletes them unconditionally) | Should install.sh and uninstall.sh honor XDG_DATA_HOME and scope desktop integration to the default prefix?
#[test]
#[ignore = "QUARANTINE_PREPROD: XDG_DATA_HOME and custom --prefix desktop scope policy"]
fn q_install_and_uninstall_sh_ignore_xdg_data_home_and_custom_prefix_desktop_scope() -> TestResult {
    let install_sh = std::fs::read_to_string(repo_root().join("scripts/install.sh"))?;
    assert!(install_sh.contains("XDG_DATA_HOME"));
    Ok(())
}

/// QUARANTINE: scripts/uninstall.sh:57 | `--purge` removes XDG_CONFIG_HOME/malo and XDG_STATE_HOME/malo but leaves XDG_RUNTIME_DIR/malo behind | Should uninstall.sh --purge also remove ${XDG_RUNTIME_DIR}/malo?
#[test]
#[ignore = "QUARANTINE_PREPROD: whether --purge should also delete XDG_RUNTIME_DIR/malo"]
fn q_uninstall_sh_purge_leaves_xdg_runtime_dir_behind() -> TestResult {
    let uninstall_sh = std::fs::read_to_string(repo_root().join("scripts/uninstall.sh"))?;
    assert!(uninstall_sh.contains("XDG_RUNTIME_DIR"));
    Ok(())
}

/// QUARANTINE: scripts/uninstall.ps1:96 | `-Purge` with a custom `-InstallRoot` deletes %APPDATA%\Malo and $InstallRoot recursively while leaving %LOCALAPPDATA%\Malo intact (doc mentions %LOCALAPPDATA%\Malo) | Should -Purge align %LOCALAPPDATA%\Malo handling and confirm before deleting non-Malo contents under a custom -InstallRoot?
#[test]
#[ignore = "QUARANTINE_PREPROD: custom -InstallRoot purge scope vs documented %LOCALAPPDATA%\\Malo"]
fn q_uninstall_ps1_purge_custom_install_root_scope() -> TestResult {
    let uninstall_ps1 = std::fs::read_to_string(repo_root().join("scripts/uninstall.ps1"))?;
    assert!(uninstall_ps1.contains("LOCALAPPDATA") && uninstall_ps1.contains("if ($Purge)"));
    Ok(())
}

/// QUARANTINE: scripts/install.sh:112 | Both install.sh (.malo.install.$$.tmp) and install.ps1 (.malo.install.$PID.tmp) use predictable PID-based temp names and do not check whether target directories are symlinks or shared/writable | Should install scripts use mktemp/random temp names and reject symlinked or world-writable install directories?
#[test]
#[ignore = "QUARANTINE_PREPROD: predictable PID temp filename and shared-prefix symlink policy"]
fn q_install_scripts_predictable_pid_tmp_and_no_dir_symlink_check() -> TestResult {
    let install_sh = std::fs::read_to_string(repo_root().join("scripts/install.sh"))?;
    assert!(install_sh.contains("mktemp \"$BIN_DIR"));
    Ok(())
}

/// QUARANTINE: scripts/install.ps1:73 | install.ps1 sets IconBackgroundColor to FF1D4ED8 while crates/malo-os/src/notify.rs:121 sets FF0D1320 | Should install.ps1 and notify.rs share the same IconBackgroundColor value?
#[test]
#[ignore = "QUARANTINE_PREPROD: cosmetic IconBackgroundColor mismatch between install.ps1 and notify.rs"]
fn q_install_ps1_icon_background_color_differs_from_notify_rs() -> TestResult {
    let install_ps1 = std::fs::read_to_string(repo_root().join("scripts/install.ps1"))?;
    assert!(install_ps1.contains("FF0D1320"));
    Ok(())
}

/// QUARANTINE: scripts/uninstall.sh:44 | uninstall.sh lacks an equivalent to uninstall.ps1's Resolve-SafeInstallRoot guard against empty --prefix, /, or empty HOME (e.g. --prefix "" targets /bin/malo and empty HOME targets /Applications/Malo.app on macOS) | Should uninstall.sh reject empty/root --prefix and empty HOME with exit code 2?
#[test]
#[ignore = "QUARANTINE_PREPROD: safe-prefix guard parity between uninstall.sh and uninstall.ps1"]
fn q_uninstall_sh_lacks_safe_prefix_guard_unlike_uninstall_ps1() -> TestResult {
    let uninstall_sh = std::fs::read_to_string(repo_root().join("scripts/uninstall.sh"))?;
    assert!(uninstall_sh.contains("[ -n \"$PREFIX\" ]"));
    Ok(())
}

/// QUARANTINE: scripts/install.sh:162 | macOS iconset loop checks `if [ "$sz2" -le 512 ]`, skipping icon_512x512@2x.png (1024x1024) | Should install.sh also generate 1024x1024 Retina icon when source resolution allows?
#[test]
#[ignore = "QUARANTINE_PREPROD: optional 512@2x macOS Retina icns asset generation"]
fn q_install_sh_macos_iconset_omits_512_at_2x() -> TestResult {
    let install_sh = std::fs::read_to_string(repo_root().join("scripts/install.sh"))?;
    assert!(install_sh.contains("-le 1024"));
    Ok(())
}

/// QUARANTINE: scripts/install.sh:144 | Relative --prefix / -InstallRoot paths are written verbatim into Exec=, IconUri, User PATH, and Malo.lnk | Should install scripts canonicalize relative prefixes to absolute paths before writing desktop launchers, registry values, or User PATH?
#[test]
#[ignore = "QUARANTINE_PREPROD: relative prefix normalization vs staging workflow compatibility"]
fn q_install_scripts_allow_relative_prefix_for_launchers() -> TestResult {
    let install_ps1 = std::fs::read_to_string(repo_root().join("scripts/install.ps1"))?;
    assert!(install_ps1.contains("[System.IO.Path]::GetFullPath($InstallRoot)"));
    Ok(())
}
