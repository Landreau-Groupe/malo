use std::path::PathBuf;

#[cfg(target_os = "windows")]
use crate::common::TestResult;
use malo_core::hex::sha256_hex;
use malo_core::paths::{
    OsPathFlavor, lexical_normalize_str, windows_has_gui_session, windows_level3_killswitch_path,
};

#[test]
fn level3_killswitch_path_delegation_contract() {
    assert_eq!(
        windows_level3_killswitch_path(None),
        PathBuf::from(r"C:\ProgramData\Malo\disable")
    );
    assert_eq!(
        windows_level3_killswitch_path(Some(r"D:\ProgramData")),
        PathBuf::from(r"D:\ProgramData\Malo\disable")
    );
    assert_eq!(
        windows_level3_killswitch_path(Some("e:/programdata/")),
        PathBuf::from(r"e:\ProgramData\Malo\disable")
    );
    for invalid in [
        "",
        "relative",
        r"C:ProgramData",
        r"C:\ProgramData\Malo",
        r"C:\ProgramData\..\evil",
        r"C:\Users\alice\AppData\Local",
        r"\\server\share\ProgramData",
        r"\\?\C:\ProgramData",
        r"C:\ProgramData::$DATA",
        "/ProgramData",
    ] {
        assert_eq!(
            windows_level3_killswitch_path(Some(invalid)),
            PathBuf::from(r"C:\ProgramData\Malo\disable"),
            "expected strict fallback for {invalid:?}"
        );
    }
}

#[test]
fn windows_gui_session_delegation_contract() {
    assert!(windows_has_gui_session(Some("Console"), false));
    assert!(windows_has_gui_session(Some("RDP-Tcp#0"), false));
    assert!(!windows_has_gui_session(Some("Services"), false));
    assert!(!windows_has_gui_session(Some(" services "), false));
    assert!(!windows_has_gui_session(Some(""), false));
    assert!(!windows_has_gui_session(None, false));
    assert!(!windows_has_gui_session(Some("Console"), true));
    assert!(!windows_has_gui_session(Some("RDP-Tcp#0"), true));
}

#[test]
fn windows_named_pipe_hint_normalization_contract() {
    let normalize_hint = |raw: &str| {
        let normalized = lexical_normalize_str(raw, OsPathFlavor::Windows).to_ascii_lowercase();
        let digest = sha256_hex(normalized.as_bytes());
        let suffix = digest.get(..12).unwrap_or(&digest).to_owned();
        (normalized, suffix)
    };

    let (n1, s1) = normalize_hint(r"D:\a\_temp\malo\runtime\malo.pipe");
    let (n2, s2) = normalize_hint(r"D:/a/_temp/malo/runtime\malo.pipe");
    let (n3, s3) = normalize_hint(r"d:\a\_temp\malo\runtime\..\runtime\.\malo.pipe");
    let (n4, s4) = normalize_hint(r"\\?\D:\a\_temp\malo\runtime\malo.pipe");

    assert_eq!(n1, "d:/a/_temp/malo/runtime/malo.pipe");
    assert_eq!(n1, n2);
    assert_eq!(n2, n3);
    assert_eq!(n3, n4);
    assert_eq!(s1.len(), 12);
    assert_eq!(s1, s2);
    assert_eq!(s2, s3);
    assert_eq!(s3, s4);

    let (_, s_other) = normalize_hint(r"C:\a\_temp\malo\runtime\malo.pipe");
    assert_ne!(s1, s_other);
}

#[test]
#[cfg(target_os = "windows")]
fn windows_level3_killswitch_constant_and_path_contract() {
    assert_eq!(
        malo_os::windows::LEVEL3_KILLSWITCH_PATH,
        r"C:\ProgramData\Malo\disable"
    );
    let expected = windows_level3_killswitch_path(std::env::var("ProgramData").ok().as_deref());
    assert_eq!(malo_os::windows::level3_killswitch_path(), expected);
}

#[test]
#[cfg(target_os = "windows")]
fn windows_named_pipe_path_for_sid_validation_contract() -> TestResult {
    use malo_core::error::MaloError;
    use malo_os::windows::named_pipe_path_for_sid;

    assert_eq!(
        named_pipe_path_for_sid("S-1-5-18")?,
        r"\\.\pipe\malo-S-1-5-18"
    );
    assert_eq!(
        named_pipe_path_for_sid("S-1-5-21-3623811015-3361044348-30300820-1013")?,
        r"\\.\pipe\malo-S-1-5-21-3623811015-3361044348-30300820-1013"
    );
    // Locks current permissive character rule (ASCII alphanumeric and '-').
    assert_eq!(
        named_pipe_path_for_sid("dev-123")?,
        r"\\.\pipe\malo-dev-123"
    );

    let max_sid = "A".repeat(128);
    assert_eq!(
        named_pipe_path_for_sid(&max_sid)?,
        format!(r"\\.\pipe\malo-{max_sid}")
    );
    let over_sid = "A".repeat(129);
    assert!(matches!(
        named_pipe_path_for_sid(&over_sid),
        Err(MaloError::Ipc(_))
    ));

    for bad in [
        "",
        r"S-1-5-18\evil",
        "S-1-5-18/evil",
        "S-1-5-18.pipe",
        "S-1-5-18:ads",
        "S-1-5-18\0",
        "S-1-5-18 ",
        "S-1-5-18_x",
        "S-1-é",
    ] {
        assert!(
            matches!(named_pipe_path_for_sid(bad), Err(MaloError::Ipc(_))),
            "expected MaloError::Ipc for {bad:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg(target_os = "windows")]
fn windows_current_user_sid_elevation_and_process_info_contract() -> TestResult {
    use malo_os::windows::{
        current_user_sid_string, is_elevated, named_pipe_path_for_sid, read_process_info,
    };

    let sid = current_user_sid_string()?;
    assert!(sid.starts_with("S-1-"), "unexpected SID: {sid}");
    assert!(named_pipe_path_for_sid(&sid)?.starts_with(r"\\.\pipe\malo-S-1-"));
    assert!(is_elevated().is_some());

    let self_pid = std::process::id();
    let info = read_process_info(self_pid);
    assert_eq!(info.pid, self_pid);
    assert_eq!(info.ppid, 0);
    assert_eq!(info.uid, None);
    assert_eq!(info.gid, None);
    assert!(!info.name.is_empty());
    assert_ne!(info.name, "processus Windows");
    assert!(!info.cmdline_untrusted.is_empty());

    let missing = read_process_info(u32::MAX);
    assert_eq!(missing.pid, u32::MAX);
    assert_eq!(missing.ppid, 0);
    assert_eq!(missing.uid, None);
    assert_eq!(missing.gid, None);
    assert_eq!(missing.name, "processus Windows");
    assert!(missing.cmdline_untrusted.is_empty());
    Ok(())
}

#[test]
#[cfg(target_os = "windows")]
fn windows_resolve_named_pipe_path_contract() -> TestResult {
    use std::path::Path;

    use malo_os::windows::{
        current_user_sid_string, named_pipe_path_for_sid, resolve_named_pipe_path,
    };

    let sid = current_user_sid_string()?;
    let base = named_pipe_path_for_sid(&sid)?;
    assert_eq!(resolve_named_pipe_path(Path::new(""))?, base);

    let p1 = resolve_named_pipe_path(Path::new(r"D:\a\_temp\malo\runtime\malo.pipe"))?;
    let p2 = resolve_named_pipe_path(Path::new(r"D:/a/_temp/malo/runtime\malo.pipe"))?;
    let p3 = resolve_named_pipe_path(Path::new(r"d:\a\_temp\malo\runtime\..\runtime\.\malo.pipe"))?;
    let p4 = resolve_named_pipe_path(Path::new(r"\\?\D:\a\_temp\malo\runtime\malo.pipe"))?;
    assert_eq!(p1, p2);
    assert_eq!(p2, p3);
    assert_eq!(p3, p4);

    let expected_digest = sha256_hex(b"d:/a/_temp/malo/runtime/malo.pipe");
    let expected_suffix = expected_digest.get(..12).unwrap_or(&expected_digest);
    assert_eq!(p1, format!("{base}-{expected_suffix}"));
    Ok(())
}

#[test]
#[cfg(target_os = "windows")]
fn windows_has_gui_session_matches_core_classifier() {
    let session_name = std::env::var("SESSIONNAME").ok();
    let ssh_present = std::env::var_os("SSH_TTY").is_some()
        || std::env::var_os("SSH_CONNECTION").is_some()
        || std::env::var_os("SSH_CLIENT").is_some();
    assert_eq!(
        malo_os::windows::has_gui_session(),
        windows_has_gui_session(session_name.as_deref(), ssh_present)
    );
}

#[test]
#[cfg(target_os = "windows")]
fn windows_handle_regular_nlink1_and_lock_contract() -> TestResult {
    use malo_core::error::MaloError;
    use malo_os::windows::{
        apply_open_reparse_flag, lock_file_exclusive, unlock_file_exclusive,
        verify_handle_regular_and_nlink1,
    };

    let tmp = tempfile::tempdir()?;
    let target = tmp.path().join("target.txt");
    std::fs::write(&target, b"synthetic")?;

    let mut read_opts = std::fs::OpenOptions::new();
    read_opts.read(true);
    apply_open_reparse_flag(&mut read_opts);
    let file = read_opts.open(&target)?;
    verify_handle_regular_and_nlink1(&file, &target)?;
    drop(file);

    let link = tmp.path().join("hardlink.txt");
    std::fs::hard_link(&target, &link)?;
    let mut linked_opts = std::fs::OpenOptions::new();
    linked_opts.read(true);
    apply_open_reparse_flag(&mut linked_opts);
    let linked_file = linked_opts.open(&target)?;
    assert!(matches!(
        verify_handle_regular_and_nlink1(&linked_file, &target),
        Err(MaloError::Policy(msg)) if msg.contains("nNumberOfLinks=2")
    ));
    drop(linked_file);

    let lock_path = tmp.path().join("lock.bin");
    let mut lock_opts = std::fs::OpenOptions::new();
    lock_opts.read(true).write(true).create_new(true);
    apply_open_reparse_flag(&mut lock_opts);
    let lock_file = lock_opts.open(&lock_path)?;
    lock_file_exclusive(&lock_file)?;
    unlock_file_exclusive(&lock_file);
    Ok(())
}
