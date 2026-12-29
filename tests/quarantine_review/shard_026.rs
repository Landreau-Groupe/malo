use malo_core::config::{
    AccessKind, DirRule, FileRule, MaloConfig, is_overly_broad_normalized_prefix,
};
use malo_core::paths::OsPathFlavor;

/// QUARANTINE: crates/malo-core/src/config.rs:384 | is_overly_broad_file_glob tests only POSIX canary paths (/canary_a/canary_b.txt and /other_dir/plain.dat), so root-scoped and drive-wide globs such as /home/**, /etc/**, and C:\** pass validation | Should is_overly_broad_file_glob also reject system-prefix and Windows drive-root wildcard globs like /home/**, /etc/**, and C:\**?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision on rejecting system-prefix and drive-wide file globs"]
fn quarantine_broad_prefixed_file_globs() {
    for glob in ["/home/**", "/etc/**", r"C:\**"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_files = vec![FileRule {
            glob: glob.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        }];
        let flavor = if glob.starts_with("C:") {
            OsPathFlavor::Windows
        } else {
            OsPathFlavor::Linux
        };
        assert!(
            cfg.validate(flavor).is_err(),
            "policy question: should {glob:?} be rejected as overly broad?"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/config.rs:416 | is_overly_broad_normalized_prefix rejects /private/tmp and c:/users but accepts /tmp, c:/windows, /bin, /sbin, /lib, /lib64, /proc, /sys, and /dev (though strict=true rules cannot be bypassed by user exclusions) | Should is_overly_broad_normalized_prefix reject /tmp and the remaining OS directories listed in is_forbidden_protected_dir?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy parity between is_overly_broad_normalized_prefix and is_forbidden_protected_dir"]
fn quarantine_exclusion_tmp_and_windows_system_parity() {
    for (prefix, flavor) in [
        ("/tmp", OsPathFlavor::Linux),
        ("c:/windows", OsPathFlavor::Windows),
        ("/bin", OsPathFlavor::Linux),
        ("/sbin", OsPathFlavor::Linux),
        ("/lib", OsPathFlavor::Linux),
        ("/lib64", OsPathFlavor::Linux),
        ("/proc", OsPathFlavor::Linux),
        ("/sys", OsPathFlavor::Linux),
        ("/dev", OsPathFlavor::Linux),
    ] {
        assert!(
            is_overly_broad_normalized_prefix(prefix, flavor),
            "policy question: should {prefix:?} be rejected as an overly broad exclusion prefix?"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/config.rs:452 | is_forbidden_protected_dir rejects /home, /users, /etc, /var, /usr, /private/etc, and /private/var, yet allows /root, /private/tmp, /System, and C:\Windows\System32 | Should is_forbidden_protected_dir also forbid /root, /private/tmp, /System, and C:\Windows\System32?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy parity for protected_dirs on /root, /private/tmp, /System, and System32"]
fn quarantine_protected_dir_root_and_private_tmp_parity() {
    for (path, flavor) in [
        ("/root", OsPathFlavor::Linux),
        ("/private/tmp", OsPathFlavor::MacOs),
        ("/System", OsPathFlavor::MacOs),
        (r"C:\Windows\System32", OsPathFlavor::Windows),
    ] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs = vec![DirRule {
            path: path.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        }];
        assert!(
            cfg.validate(flavor).is_err(),
            "policy question: should {path:?} be forbidden as a protected_dir?"
        );
    }
}
