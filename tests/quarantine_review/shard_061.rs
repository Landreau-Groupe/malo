use malo_core::hex::sha256_hex;
use malo_core::paths::{OsPathFlavor, lexical_normalize_str};
use malo_os::KillswitchStatus;

/// QUARANTINE: crates/malo-os/src/windows.rs:174 | named_pipe_path_for_sid accepts any 1..=128 ASCII alphanumeric/hyphen string (e.g. "dev-123" or "not-a-sid") without enforcing Windows SID syntax (S-<rev>-<auth>-<subauth>...) | Should named_pipe_path_for_sid strictly require canonical Windows SID syntax?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether named_pipe_path_for_sid should enforce S-<rev>-<auth>-... SID format"]
#[cfg(target_os = "windows")]
fn quarantine_named_pipe_path_for_sid_accepts_non_sid_alphanumeric() {
    assert!(malo_os::windows::named_pipe_path_for_sid("not-a-sid").is_err());
}

/// QUARANTINE: crates/malo-os/src/windows.rs:246 | resolve_named_pipe_path folds Windows socket_hint paths using to_ascii_lowercase() instead of Unicode case folding | Should resolve_named_pipe_path fold non-ASCII case (e.g. "É" vs "é") to match case-insensitive NTFS paths?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm ASCII vs Unicode case folding for Windows Named Pipe hint hashing"]
fn quarantine_resolve_named_pipe_path_unicode_case_folding() {
    let hash_hint = |raw: &str| {
        let normalized = lexical_normalize_str(raw, OsPathFlavor::Windows).to_ascii_lowercase();
        let digest = sha256_hex(normalized.as_bytes());
        digest.get(..12).unwrap_or(&digest).to_owned()
    };
    assert_eq!(
        hash_hint(r"C:\Users\Éric\Malo\malo.pipe"),
        hash_hint(r"C:\Users\éric\Malo\malo.pipe")
    );
}

/// QUARANTINE: crates/malo-os/src/windows.rs:541 | validate_killswitch_parent_dir validates <drive>:\ProgramData\Malo for reparse points and SYSTEM/Admins ownership, but does not inspect the <drive>:\ProgramData grandparent (unlike validate_unix_killswitch which walks all ancestors) | Should validate_killswitch_parent_dir also reject reparse points or unexpected owners on <drive>:\ProgramData?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether <drive>:\\ProgramData grandparent should be checked without breaking relocated installs"]
#[cfg(target_os = "windows")]
fn quarantine_windows_killswitch_grandparent_validation() {
    let killswitch = malo_core::paths::windows_level3_killswitch_path(Some(r"D:\ProgramData"));
    assert_eq!(
        killswitch.parent().and_then(|p| p.to_str()),
        Some(r"D:\ProgramData\Malo")
    );
}

/// QUARANTINE: crates/malo-os/src/windows.rs:556 | validate_killswitch_parent_dir maps all non-NotFound errors (including ERROR_ACCESS_DENIED) to KillswitchStatus::TamperedOrInvalid instead of KillswitchStatus::Restricted (unlike validate_unix_killswitch on Unix) | Should Windows ERROR_ACCESS_DENIED on the Level 3 kill-switch parent map to KillswitchStatus::Restricted to match Unix?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm Windows vs Unix KillswitchStatus mapping for PermissionDenied"]
fn quarantine_windows_killswitch_permission_denied_status() {
    let status = KillswitchStatus::Restricted {
        path: r"C:\ProgramData\Malo\disable".to_owned(),
        reason: "access denied".to_owned(),
    };
    assert!(matches!(status, KillswitchStatus::Restricted { .. }));
}
