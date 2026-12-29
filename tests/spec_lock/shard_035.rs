use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use malo_core::config::{AccessKind, DirRule, FileRule, MAX_ALLOW_TTL_SECONDS, MaloConfig};
use malo_core::error::MaloError;
use malo_core::paths::{OsPathFlavor, is_case_insensitive_mount_linux};
use malo_core::policy::{
    GuardPolicy, PolicyDecision, TtlCache, immutable_os_exclusions, reserved_read_target,
};

use crate::common::TestResult;

#[test]
fn policy_decision_json_schema_is_snake_case_tagged() -> TestResult {
    let allow = PolicyDecision::Allow {
        reason: "ok".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(&allow)?,
        serde_json::json!({ "decision": "allow", "reason": "ok" })
    );

    let excluded = PolicyDecision::Excluded {
        reason: "sys".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(&excluded)?,
        serde_json::json!({ "decision": "excluded", "reason": "sys" })
    );

    let protected = PolicyDecision::Protected {
        rule_label: "Secrets".to_owned(),
        action: AccessKind::Write,
        strict: true,
        allow_ttl_seconds: 0,
        canonical_path: "/srv/app/.env".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(&protected)?,
        serde_json::json!({
            "decision": "protected",
            "rule_label": "Secrets",
            "action": "write",
            "strict": true,
            "allow_ttl_seconds": 0,
            "canonical_path": "/srv/app/.env"
        })
    );

    let deny = PolicyDecision::DenyError {
        reason: "bad".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(&deny)?,
        serde_json::json!({ "decision": "deny_error", "reason": "bad" })
    );
    Ok(())
}

#[test]
fn reserved_read_target_enforces_builtin_names_and_ssh_dirs() {
    let reserved = [
        "/tmp/project/.env",
        "/tmp/project/.ENV",
        "/tmp/project/.env.local",
        "/tmp/project/.envrc",
        "/tmp/project/site_config.json",
        "/home/u/.ssh/known_hosts",
        "/home/u/.SSH/custom_file",
        "/home/u/ssh-grants/active.json",
        "/home/u/SSH-GRANTS/active.json",
        "/tmp/app/cert.pem",
        "/tmp/app/private.key",
        "/home/u/.aws/credentials",
        "/home/u/.kube/config",
        "/home/u/.docker/config.json",
        "/home/u/.netrc",
        "/home/u/.npmrc",
        "/home/u/.pypirc",
        "/home/u/.git-credentials",
        "/home/u/.config/gh/hosts.yml",
        "/tmp/vault.enc.json",
        "/tmp/vault.key",
    ];
    for p in reserved {
        assert!(reserved_read_target(Path::new(p)), "must reserve {p}");
    }

    let allowed = [
        "",
        "/tmp/project/README.md",
        "/tmp/project/src/main.rs",
        "/tmp/project/environment.txt",
        "/tmp/project/ssh-grants-notes.txt",
    ];
    for p in allowed {
        assert!(!reserved_read_target(Path::new(p)), "must not reserve {p}");
    }
}

#[test]
fn immutable_os_exclusions_match_platform_contract() {
    let linux = immutable_os_exclusions(OsPathFlavor::Linux);
    assert_eq!(
        linux,
        vec![
            PathBuf::from("/usr/lib"),
            PathBuf::from("/usr/lib64"),
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/usr/libexec"),
            PathBuf::from("/usr/share"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/etc/nsswitch.conf"),
            PathBuf::from("/sys"),
            PathBuf::from("/dev"),
            PathBuf::from("/run/dbus"),
        ]
    );
    assert!(!linux.iter().any(|p| p == Path::new("/proc")));

    assert_eq!(
        immutable_os_exclusions(OsPathFlavor::MacOs),
        vec![
            PathBuf::from("/System"),
            PathBuf::from("/Library/Frameworks"),
            PathBuf::from("/usr/lib"),
            PathBuf::from("/dev"),
        ]
    );

    assert_eq!(
        immutable_os_exclusions(OsPathFlavor::Windows),
        vec![
            PathBuf::from(r"C:\Windows"),
            PathBuf::from(r"C:\Windows\System32"),
        ]
    );
}

#[test]
fn disabled_policy_allows_even_sensitive_and_relative_paths() -> TestResult {
    let mut cfg = MaloConfig::default();
    cfg.guard.enabled = false;
    let policy = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[], OsPathFlavor::Linux)?;
    assert!(!policy.is_enabled());
    assert!(matches!(
        policy.evaluate(Path::new("/srv/app/.env"), AccessKind::Read),
        PolicyDecision::Allow { .. }
    ));
    assert!(matches!(
        policy.evaluate(Path::new("./relative.env"), AccessKind::Write),
        PolicyDecision::Allow { .. }
    ));
    Ok(())
}

#[test]
fn compile_rejects_relative_config_dir_nul_and_broad_runtime_exclusion() -> TestResult {
    let cfg = MaloConfig::default();
    assert!(matches!(
        GuardPolicy::compile(&cfg, Path::new("./rel"), &[], OsPathFlavor::Linux),
        Err(MaloError::Config(_))
    ));
    assert!(matches!(
        GuardPolicy::compile(&cfg, Path::new("/tmp/a\0b"), &[], OsPathFlavor::Linux),
        Err(MaloError::InvalidPath { .. })
    ));
    assert!(matches!(
        GuardPolicy::compile(&cfg, Path::new("/tmp"), &[PathBuf::from("/")], OsPathFlavor::Linux),
        Err(MaloError::Config(_))
    ));

    let tmp = tempfile::tempdir()?;
    let mut cfg_dir = MaloConfig::default();
    cfg_dir.guard.protected_dirs.push(DirRule {
        path: "./vault".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: "Vault".to_owned(),
    });
    assert!(matches!(
        GuardPolicy::compile(&cfg_dir, tmp.path(), &[tmp.path().to_path_buf()], OsPathFlavor::Linux),
        Err(MaloError::Config(_))
    ));
    Ok(())
}

#[test]
#[cfg(unix)]
fn compile_rejects_user_exclusion_symlink_resolving_to_root() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let link = tmp.path().join("to_root");
    std::os::unix::fs::symlink("/", &link)?;

    let mut cfg = MaloConfig::default();
    cfg.guard.exclusions.push("./to_root".to_owned());
    assert!(matches!(
        GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::Linux),
        Err(MaloError::Config(_))
    ));
    Ok(())
}

#[test]
fn runtime_exclusion_inside_protected_dir_takes_precedence() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let runtime_sub = tmp.path().join("vault").join("runtime");
    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: "./vault".to_owned(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "Vault".to_owned(),
    });

    let policy = GuardPolicy::compile(&cfg, tmp.path(), &[runtime_sub.clone()], OsPathFlavor::Linux)?;
    assert!(matches!(
        policy.evaluate(&runtime_sub.join("daemon.sock"), AccessKind::Read),
        PolicyDecision::Excluded { .. }
    ));
    assert!(matches!(
        policy.evaluate(&tmp.path().join("vault").join("secret.txt"), AccessKind::Read),
        PolicyDecision::Protected { strict: true, .. }
    ));
    Ok(())
}

#[test]
fn evaluate_linux_dev_shm_exempted_from_dev_and_proc_not_excluded() -> TestResult {
    let cfg = MaloConfig::default();
    let policy = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[], OsPathFlavor::Linux)?;

    assert!(matches!(
        policy.evaluate(Path::new("/dev/null"), AccessKind::Write),
        PolicyDecision::Excluded { .. }
    ));
    assert!(matches!(
        policy.evaluate(Path::new("/usr/lib/libc.so.6"), AccessKind::Read),
        PolicyDecision::Excluded { .. }
    ));
    assert!(matches!(
        policy.evaluate(Path::new("/dev/shm/.env"), AccessKind::Read),
        PolicyDecision::Protected { strict: true, .. }
    ));
    assert!(matches!(
        policy.evaluate(Path::new("/dev/shm_other/.env"), AccessKind::Read),
        PolicyDecision::Excluded { .. }
    ));
    assert!(matches!(
        policy.evaluate(Path::new("/proc/malo_nonexistent/.env"), AccessKind::Read),
        PolicyDecision::Protected { strict: true, .. }
    ));
    Ok(())
}

#[test]
fn evaluate_rule_precedence_label_fallback_and_any_action_strictness() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let soft_dir = tmp.path().join("soft");
    let excl_dir = tmp.path().join("excluded_area");
    let write_only = tmp.path().join("write_only");
    let both_dir = tmp.path().join("both");

    let mut cfg = MaloConfig::default();
    cfg.guard.allow_ttl_seconds = 123;
    cfg.guard.exclusions.push(excl_dir.to_string_lossy().into_owned());
    cfg.guard.protected_dirs = vec![
        DirRule {
            path: soft_dir.to_string_lossy().into_owned(),
            actions: vec![AccessKind::Read],
            strict: false,
            label: String::new(),
        },
        DirRule {
            path: write_only.to_string_lossy().into_owned(),
            actions: vec![AccessKind::Write],
            strict: true,
            label: "WriteOnly".to_owned(),
        },
        DirRule {
            path: both_dir.to_string_lossy().into_owned(),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict: true,
            label: "DirStrict".to_owned(),
        },
    ];
    cfg.guard.protected_files = vec![
        FileRule {
            glob: "**/*.log".to_owned(),
            actions: vec![AccessKind::Read],
            strict: false,
            label: String::new(),
        },
        FileRule {
            glob: "**/secret.txt".to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: "FileStrict".to_owned(),
        },
    ];

    let policy = GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::Linux)?;
    assert!(policy.is_enabled());
    assert_eq!(policy.rule_count(), 5);
    assert_eq!(policy.allow_ttl_seconds(), 123);

    match policy.evaluate(&soft_dir.join("note.txt"), AccessKind::Read) {
        PolicyDecision::Protected {
            rule_label,
            strict,
            allow_ttl_seconds,
            ..
        } => {
            assert_eq!(rule_label, soft_dir.to_string_lossy().as_ref());
            assert!(!strict);
            assert_eq!(allow_ttl_seconds, 123);
        }
        other => return Err(format!("unexpected decision: {other:?}").into()),
    }

    match policy.evaluate(&tmp.path().join("app.log"), AccessKind::Read) {
        PolicyDecision::Protected {
            rule_label,
            strict,
            allow_ttl_seconds,
            ..
        } => {
            assert_eq!(rule_label, "**/*.log");
            assert!(!strict);
            assert_eq!(allow_ttl_seconds, 123);
        }
        other => return Err(format!("unexpected decision: {other:?}").into()),
    }

    // User exclusion overrides non-strict file rule, not strict file rule.
    assert!(matches!(
        policy.evaluate(&excl_dir.join("app.log"), AccessKind::Read),
        PolicyDecision::Excluded { .. }
    ));
    assert!(matches!(
        policy.evaluate(&excl_dir.join("secret.txt"), AccessKind::Read),
        PolicyDecision::Protected {
            rule_label,
            strict: true,
            allow_ttl_seconds: 0,
            ..
        } if rule_label == "FileStrict"
    ));

    // Strict file rule beats non-strict dir rule.
    assert!(matches!(
        policy.evaluate(&soft_dir.join("secret.txt"), AccessKind::Read),
        PolicyDecision::Protected {
            rule_label,
            strict: true,
            allow_ttl_seconds: 0,
            ..
        } if rule_label == "FileStrict"
    ));

    // When both dir and file rules are strict, dir rule wins (checked first).
    assert!(matches!(
        policy.evaluate(&both_dir.join("secret.txt"), AccessKind::Read),
        PolicyDecision::Protected {
            rule_label,
            strict: true,
            ..
        } if rule_label == "DirStrict"
    ));

    // evaluate_any_action picks Write when Write is stricter than Read.
    assert!(matches!(
        policy.evaluate(&write_only.join("data.txt"), AccessKind::Read),
        PolicyDecision::Allow { .. }
    ));
    assert!(matches!(
        policy.evaluate_any_action(&write_only.join("data.txt")),
        PolicyDecision::Protected {
            rule_label,
            action: AccessKind::Write,
            strict: true,
            allow_ttl_seconds: 0,
            ..
        } if rule_label == "WriteOnly"
    ));

    // On equal strictness, Read wins.
    assert!(matches!(
        policy.evaluate_any_action(&both_dir.join("data.txt")),
        PolicyDecision::Protected {
            action: AccessKind::Read,
            strict: true,
            ..
        }
    ));

    // DenyError always beats Allow / Excluded / Protected.
    assert!(matches!(
        policy.evaluate_any_action(Path::new("relative/secret.txt")),
        PolicyDecision::DenyError { .. }
    ));
    Ok(())
}

#[test]
#[cfg(unix)]
fn evaluate_rejects_non_utf8_and_nul_paths_fail_closed() -> TestResult {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let cfg = MaloConfig::default();
    let policy = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[], OsPathFlavor::Linux)?;
    let non_utf8 = Path::new(OsStr::from_bytes(b"/tmp/\xff\xfe.txt"));
    assert!(matches!(
        policy.evaluate(non_utf8, AccessKind::Read),
        PolicyDecision::DenyError { .. }
    ));
    assert!(matches!(
        policy.evaluate(Path::new("/tmp/a\0b"), AccessKind::Read),
        PolicyDecision::DenyError { .. }
    ));
    Ok(())
}

#[test]
fn evaluate_case_sensitivity_by_os_flavor() -> TestResult {
    let cfg = MaloConfig::default();

    let mac = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[], OsPathFlavor::MacOs)?;
    assert!(matches!(
        mac.evaluate(Path::new("/Users/alice/demo/.ENV"), AccessKind::Read),
        PolicyDecision::Protected { strict: true, .. }
    ));
    assert!(matches!(
        mac.evaluate(Path::new("/System/Library/CoreServices/x"), AccessKind::Read),
        PolicyDecision::Excluded { .. }
    ));

    let win = GuardPolicy::compile(&cfg, Path::new(r"C:\app"), &[], OsPathFlavor::Windows)?;
    assert!(matches!(
        win.evaluate(Path::new(r"C:\Projects\Demo\.ENV"), AccessKind::Read),
        PolicyDecision::Protected { strict: true, .. }
    ));
    assert!(matches!(
        win.evaluate(Path::new(r"C:\Windows\System32\cmd.exe"), AccessKind::Read),
        PolicyDecision::Excluded { .. }
    ));
    assert!(matches!(
        win.evaluate(Path::new(r"\\.\pipe\demo"), AccessKind::Read),
        PolicyDecision::DenyError { .. }
    ));
    assert!(matches!(
        win.evaluate(Path::new(r"C:relative.env"), AccessKind::Read),
        PolicyDecision::DenyError { .. }
    ));

    let probe = Path::new("/tmp/malo_cs_probe/.ENV");
    if !is_case_insensitive_mount_linux(probe) {
        let linux = GuardPolicy::compile(&cfg, Path::new("/tmp"), &[], OsPathFlavor::Linux)?;
        assert!(matches!(
            linux.evaluate(probe, AccessKind::Read),
            PolicyDecision::Allow { .. }
        ));
    }
    Ok(())
}

#[test]
fn ttl_cache_caps_expires_at_exact_boundary_evicts_oldest_and_invalidates() {
    let t0 = Instant::now();
    let mut cache = TtlCache::new();

    // ttl_seconds == 0 is not stored.
    cache.record_allow_at("pid:1", "/tmp/a", AccessKind::Read, 0, t0);
    assert!(!cache.is_allowed_at("pid:1", "/tmp/a", AccessKind::Read, t0));

    // ttl_seconds > MAX_ALLOW_TTL_SECONDS is capped to MAX_ALLOW_TTL_SECONDS.
    cache.record_allow_at("pid:1", "/tmp/max", AccessKind::Read, u64::MAX, t0);
    assert!(cache.is_allowed_at(
        "pid:1",
        "/tmp/max",
        AccessKind::Read,
        t0 + Duration::from_secs(MAX_ALLOW_TTL_SECONDS - 1)
    ));
    assert!(!cache.is_allowed_at(
        "pid:1",
        "/tmp/max",
        AccessKind::Read,
        t0 + Duration::from_secs(MAX_ALLOW_TTL_SECONDS)
    ));

    // Exact boundary: expires > now (false at exact deadline).
    cache.record_allow_at("pid:2", "/tmp/b", AccessKind::Write, 60, t0);
    assert!(cache.is_allowed_at(
        "pid:2",
        "/tmp/b",
        AccessKind::Write,
        t0 + Duration::from_secs(59)
    ));
    assert!(!cache.is_allowed_at(
        "pid:2",
        "/tmp/b",
        AccessKind::Write,
        t0 + Duration::from_secs(60)
    ));

    // Updating an existing key can shorten its expiry.
    cache.record_allow_at("pid:3", "/tmp/c", AccessKind::Read, 300, t0);
    cache.record_allow_at("pid:3", "/tmp/c", AccessKind::Read, 10, t0);
    assert!(!cache.is_allowed_at(
        "pid:3",
        "/tmp/c",
        AccessKind::Read,
        t0 + Duration::from_secs(10)
    ));

    // invalidate_all clears all entries.
    cache.record_allow_at("pid:4", "/tmp/d", AccessKind::Read, 60, t0);
    cache.invalidate_all();
    assert!(!cache.is_allowed_at("pid:4", "/tmp/d", AccessKind::Read, t0));

    // Capacity cap (4_096): expired entries are pruned first before evicting live entries.
    let mut prune_cache = TtlCache::new();
    prune_cache.record_allow_at("pid:exp", "/tmp/exp", AccessKind::Read, 5, t0);
    for i in 1..4_096_u64 {
        prune_cache.record_allow_at("pid:live", &format!("/tmp/live/{i}"), AccessKind::Read, 60, t0);
    }
    let t_later = t0 + Duration::from_secs(10);
    prune_cache.record_allow_at("pid:live", "/tmp/live/4096", AccessKind::Read, 60, t_later);
    assert!(prune_cache.is_allowed_at("pid:live", "/tmp/live/1", AccessKind::Read, t_later));
    assert!(prune_cache.is_allowed_at("pid:live", "/tmp/live/4096", AccessKind::Read, t_later));

    // Capacity cap (4_096): when all entries are live, the earliest-expiring entry is evicted.
    let mut evict_cache = TtlCache::new();
    for i in 0..4_096_u64 {
        evict_cache.record_allow_at(
            "pid:full",
            &format!("/tmp/full/{i}"),
            AccessKind::Read,
            60,
            t0 + Duration::from_millis(i),
        );
    }
    let t_insert = t0 + Duration::from_millis(4_096);
    evict_cache.record_allow_at("pid:full", "/tmp/full/4096", AccessKind::Read, 60, t_insert);
    assert!(!evict_cache.is_allowed_at("pid:full", "/tmp/full/0", AccessKind::Read, t_insert));
    assert!(evict_cache.is_allowed_at("pid:full", "/tmp/full/1", AccessKind::Read, t_insert));
    assert!(evict_cache.is_allowed_at("pid:full", "/tmp/full/4096", AccessKind::Read, t_insert));
}
