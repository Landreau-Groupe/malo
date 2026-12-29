use malo_core::config::SudoConfig;
use malo_core::sudo::validate_sudo_argv;

fn enabled_cfg() -> SudoConfig {
    SudoConfig {
        allow_sudo_approved: true,
        password_secret: Some("sudo-local".to_owned()),
    }
}

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|x| (*x).to_owned()).collect()
}

/// QUARANTINE: crates/malo-core/src/sudo.rs:13 | BLOCKED_SUDO_COMMANDS omits wrapper launchers and tools with shell/exec escapes (nice, ionice, stdbuf, taskset, chrt, prlimit, time, flock, script, watch, sed, tar, zip, rsync, gdb, strace, ltrace, docker) | Should malo sudo exec expand BLOCKED_SUDO_COMMANDS to block these wrappers/tools, or keep the current denylist behind the critical red-alert confirmation?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy tradeoff on expanding BLOCKED_SUDO_COMMANDS denylist"]
fn denylist_omits_wrapper_launchers_and_exec_capable_tools() {
    let cfg = enabled_cfg();
    for argv in [
        &["nice", "bash"][..],
        &["stdbuf", "-o0", "bash"][..],
        &["sed", "-n", "1e id"][..],
        &["tar", "--checkpoint-action=exec=id"][..],
        &["rsync", "-e", "sh", "/a", "/b"][..],
        &["docker", "run", "--rm", "alpine", "id"][..],
    ] {
        assert!(validate_sudo_argv(&cfg, &s(argv)).is_err(), "{argv:?}");
    }
}

/// QUARANTINE: crates/malo-core/src/sudo.rs:110 | is_blocked_sudo_binary matches .exe suffixes only for BLOCKED_SUDO_PREFIXES (bash.exe, sh.exe, python.exe), not BLOCKED_SUDO_COMMANDS (sudo.exe, visudo.exe, awk.exe) or git.exe/find.exe/rm.exe special rules | Should validate_sudo_argv strip a trailing .exe suffix before checking all command rules?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision on stripping .exe suffix for all sudo rules"]
fn exe_suffix_not_normalized_for_exact_blocked_commands() {
    let cfg = enabled_cfg();
    assert!(validate_sudo_argv(&cfg, &s(&["sudo.exe", "id"])).is_err());
    assert!(validate_sudo_argv(&cfg, &s(&["find.exe", "/tmp", "-delete"])).is_err());
    assert!(validate_sudo_argv(&cfg, &s(&["rm.exe", "-rf", "/"])).is_err());
}

/// QUARANTINE: crates/malo-core/src/sudo.rs:178 | find pre-filter blocks -exec, -execdir, -ok, -okdir, and -delete, but permits GNU find file-writing actions (-fprint, -fprint0, -fprintf, -fls) | Should validate_sudo_argv also reject find with -fprint/-fprint0/-fprintf/-fls?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision on blocking GNU find file-writing flags"]
fn find_allows_fprintf_file_writing_actions() {
    let cfg = enabled_cfg();
    for flag in ["-fprint", "-fprint0", "-fprintf", "-fls"] {
        assert!(
            validate_sudo_argv(&cfg, &s(&["find", "/tmp", flag, "/etc/cron.d/test"])).is_err(),
            "{flag}"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/sudo.rs:128 | touches_forbidden_sudo_target misses flag-attached .env values (e.g. --file=.env, --env-file=.env.prod) and relative sensitive paths without a leading slash (e.g. etc/sudoers, etc/shadow) | Should flag values after '=' and relative etc/sudoers-style paths also be rejected?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision on flag-attached .env and relative sensitive paths"]
fn forbidden_target_misses_flag_attached_env_and_relative_etc_paths() {
    let cfg = enabled_cfg();
    for argv in [
        &["cat", "--file=.env"][..],
        &["cat", "--env-file=.env.prod"][..],
        &["cat", "etc/sudoers"][..],
        &["cat", "etc/shadow"][..],
    ] {
        assert!(validate_sudo_argv(&cfg, &s(argv)).is_err(), "{argv:?}");
    }
}

/// QUARANTINE: crates/malo-core/src/sudo.rs:123 | is_catastrophic_root_arg only covers rm/chmod/chown against /, /*, ~, ~/, /home, /root, permitting /home/*, /root/*, top-level OS dirs (/etc, /usr, /var, /boot), and other mutating tools (mv, chgrp, rmdir, chattr, setfacl) | Should catastrophic-target checks expand to those paths and tools?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy scope for catastrophic paths and mutating commands"]
fn catastrophic_root_check_scope_question() {
    let cfg = enabled_cfg();
    for argv in [
        &["rm", "-rf", "/home/*"][..],
        &["rm", "-rf", "/root/*"][..],
        &["rm", "-rf", "/etc"][..],
        &["mv", "/etc", "/tmp/etc-old"][..],
        &["chgrp", "-R", "nogroup", "/"][..],
    ] {
        assert!(validate_sudo_argv(&cfg, &s(argv)).is_err(), "{argv:?}");
    }
}

/// QUARANTINE: crates/malo-core/src/sudo.rs:167 | validate_sudo_argv permits whitespace-only argv[0] (" "), trailing-slash directory executables ("/usr/bin/", "/bin/bash/"), and skips touches_forbidden_sudo_target on argv[0] | Should validate_sudo_argv reject whitespace/trailing-slash executables and check argv[0] against forbidden targets?
#[test]
#[ignore = "QUARANTINE_PREPROD: soft validation decision on malformed argv[0] values"]
fn executable_name_accepts_blank_trailing_slash_and_sensitive_path() {
    let cfg = enabled_cfg();
    for argv in [
        &[" "][..],
        &["/usr/bin/"][..],
        &["/bin/bash/"][..],
        &["/etc/sudoers"][..],
    ] {
        assert!(validate_sudo_argv(&cfg, &s(argv)).is_err(), "{argv:?}");
    }
}
