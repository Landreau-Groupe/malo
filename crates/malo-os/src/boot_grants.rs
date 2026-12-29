//! Boot-scoped ephemeral grants ("Autoriser jusqu'au redémarrage").
//!
//! Every grant is bound to the current OS kernel boot identifier (`/proc/sys/kernel/random/boot_id`
//! on Linux/WSL2, `kern.boottime` via `sysctl` on macOS, wall+uptime invariant via
//! `GetTickCount64` on Windows) and stored inside a private user directory (`0700`/`0600` on Unix)
//! with atomic writes and SHA-256 integrity checking. On reboot, every grant from any previous boot
//! is automatically invalidated.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use malo_core::error::{MaloError, Result};
use malo_core::sanitize::{is_dangerous_unicode, strip_unsafe_display_chars};
use malo_core::ssh_grants::checksum;

use crate::{AppPaths, fs_safe};

const MAX_GRANTS: usize = 512;
const MAX_FILE_BYTES: u64 = 131_072;
const MAX_SCOPE_CHARS: usize = 128;
const MAX_LABEL_CHARS: usize = 140;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootGrant {
    pub id: String,
    pub category: String,
    pub scope: String,
    pub label: String,
    pub created_secs: u64,
    pub use_count: u64,
}

/// Computes the deterministic SHA-256 identifier of a boot-session grant.
#[must_use]
pub fn compute_id(category: &str, scope: &str, canonical_material: &str) -> String {
    let mut payload =
        Vec::with_capacity(24 + category.len() + scope.len() + canonical_material.len());
    payload.extend_from_slice(b"malo:boot-grant:v1\0");
    payload.extend_from_slice(category.as_bytes());
    payload.push(0);
    payload.extend_from_slice(scope.as_bytes());
    payload.push(0);
    payload.extend_from_slice(canonical_material.as_bytes());
    checksum(&payload)
}

fn sanitize_field(raw: &str, max_chars: usize) -> String {
    let cleaned = strip_unsafe_display_chars(raw);
    let mut out = String::with_capacity(cleaned.len().min(max_chars));
    for ch in cleaned.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch == '\t' || ch == '\n' || ch == '\r' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "-".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn valid_category(cat: &str) -> bool {
    matches!(
        cat,
        "ssh_exec" | "ssh_cp" | "ssh_op" | "vault_exec" | "sudo_exec" | "guard_read"
    )
}

fn io(e: std::io::Error) -> MaloError {
    MaloError::io("accords session redémarrage", e)
}

fn invalid() -> MaloError {
    MaloError::Policy("accords de session : magasin invalide, inaccessible ou plein".into())
}

fn current_boot_token() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(io)?;
        let token = raw.trim();
        if token.is_empty() || token.len() > 64 || !token.is_ascii() {
            return Err(invalid());
        }
        Ok(format!("linux:{token}"))
    }
    #[cfg(target_os = "macos")]
    {
        let mut mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
        let mut tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let mut len = std::mem::size_of::<libc::timeval>();
        // SAFETY: `mib` has 2 valid elements (`CTL_KERN`, `KERN_BOOTTIME`), `tv` is a properly
        // aligned writable `timeval`, `len` holds its exact byte size, and no new value is written.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                std::ptr::from_mut(&mut tv).cast::<libc::c_void>(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || tv.tv_sec <= 0 {
            return Err(invalid());
        }
        Ok(format!("macos:{}:{}", tv.tv_sec, tv.tv_usec))
    }
    #[cfg(target_os = "windows")]
    {
        // SAFETY: `GetTickCount64` takes no arguments and returns milliseconds since system boot.
        let up_secs =
            unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() } / 1_000;
        let now_secs = malo_core::time::now_epoch_secs();
        if now_secs == 0 {
            return Err(invalid());
        }
        Ok(format!("win:{now_secs}:{up_secs}"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(MaloError::LevelUnavailable(
            "accords jusqu'au redémarrage indisponibles sur cette plateforme".into(),
        ))
    }
}

fn same_boot(stored: &str, current: &str) -> bool {
    if let (Some(s_rest), Some(c_rest)) =
        (stored.strip_prefix("win:"), current.strip_prefix("win:"))
    {
        let parse_pair = |s: &str| -> Option<(u64, u64)> {
            let (a, b) = s.split_once(':')?;
            Some((a.parse().ok()?, b.parse().ok()?))
        };
        let (Some((s_wall, s_up)), Some((c_wall, c_up))) = (parse_pair(s_rest), parse_pair(c_rest))
        else {
            return false;
        };
        if c_up < s_up {
            return false;
        }
        let wall_delta = c_wall.saturating_sub(s_wall);
        let up_delta = c_up.saturating_sub(s_up);
        return wall_delta.abs_diff(up_delta) <= 15;
    }
    !stored.is_empty() && stored == current
}

fn encode(boot_token: &str, rows: &[BootGrant]) -> Result<String> {
    if rows.len() > MAX_GRANTS {
        return Err(invalid());
    }
    let mut body = format!("v1\t{boot_token}\n");
    for g in rows {
        writeln!(
            body,
            "{}\t{}\t{}\t{}\t{}\t{}",
            g.id, g.category, g.scope, g.label, g.created_secs, g.use_count
        )
        .map_err(|_| invalid())?;
    }
    if u64::try_from(body.len() + 65).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(invalid());
    }
    Ok(format!("{}\n{body}", checksum(body.as_bytes())))
}

fn decode(data: &str, current_boot: &str) -> Result<Vec<BootGrant>> {
    let mut lines = data.lines();
    let Some(expected_hash) = lines.next() else {
        return Err(invalid());
    };
    let Some(rest_offset) = data.find('\n') else {
        return Err(invalid());
    };
    let body = data.get(rest_offset + 1..).unwrap_or("");
    if checksum(body.as_bytes()) != expected_hash {
        return Err(invalid());
    }
    let Some(header) = lines.next() else {
        return Err(invalid());
    };
    let Some(stored_boot) = header.strip_prefix("v1\t") else {
        return Err(invalid());
    };
    // Any file written during an earlier OS boot is automatically expired.
    if !same_boot(stored_boot, current_boot) {
        return Ok(Vec::new());
    }
    let mut rows = Vec::new();
    for line in lines {
        let mut fields = line.split('\t');
        let (Some(id), Some(category), Some(scope), Some(label), Some(created), Some(uses), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(invalid());
        };
        if rows.len() >= MAX_GRANTS
            || !malo_core::hex::is_valid_sha256_hex(id)
            || !valid_category(category)
            || scope.is_empty()
            || label.is_empty()
            || scope.chars().any(is_dangerous_unicode)
            || label.chars().any(is_dangerous_unicode)
            || rows.iter().any(|g: &BootGrant| g.id == id)
        {
            return Err(invalid());
        }
        rows.push(BootGrant {
            id: id.to_owned(),
            category: category.to_owned(),
            scope: scope.to_owned(),
            label: label.to_owned(),
            created_secs: created.parse().map_err(|_| invalid())?,
            use_count: uses.parse().map_err(|_| invalid())?,
        });
    }
    Ok(rows)
}

#[cfg_attr(
    not(unix),
    allow(
        clippy::unnecessary_wraps,
        reason = "Unix builds validate owner/mode/nlink and can return Err"
    )
)]
fn private(meta: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != crate::current_euid()
            || meta.mode() & 0o077 != 0
            || (meta.is_file() && meta.nlink() != 1)
        {
            return Err(invalid());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }
    Ok(())
}

fn scope_dir(p: &AppPaths) -> Result<PathBuf> {
    let mut identity = vec![u8::from(p.portable)];
    identity.extend_from_slice(
        std::path::absolute(&p.config_file)
            .map_err(io)?
            .as_os_str()
            .as_encoded_bytes(),
    );
    Ok(p.config_dir.join("boot-grants").join(checksum(&identity)))
}

fn ensure_dir(dir: &Path, create: bool, config: bool) -> Result<bool> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(false);
            }
            #[cfg_attr(
                not(unix),
                allow(unused_mut, reason = "Unix builds configure 0700 mode on DirBuilder")
            )]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if let Err(e) = builder.create(dir)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(io(e));
            }
            fs::symlink_metadata(dir).map_err(io)?
        }
        Err(e) => return Err(io(e)),
    };
    if !meta.is_dir() {
        return Err(invalid());
    }
    if config {
        fs_safe::validate_secure_dir(dir)?;
    } else {
        private(&meta)?;
    }
    Ok(true)
}

fn load(path: &Path, current_boot: &str) -> Result<Vec<BootGrant>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(io(e)),
        Ok(meta) => {
            private(&meta)?;
            fs_safe::validate_secure_regular_file(path)?;
            decode(
                &fs_safe::read_regular_bounded(path, MAX_FILE_BYTES)?,
                current_boot,
            )
        }
    }
}

fn transaction<T>(
    p: &AppPaths,
    create: bool,
    f: impl FnOnce(&mut Vec<BootGrant>) -> Result<T>,
) -> Result<T> {
    let boot = current_boot_token()?;
    fs_safe::ensure_no_symlink_ancestors(&p.config_dir)?;
    if create {
        fs_safe::validate_nearest_existing_ancestor(&p.config_dir)?;
        let mut missing = Vec::new();
        for ancestor in p.config_dir.ancestors() {
            if ancestor.try_exists().map_err(io)? {
                break;
            }
            missing.push(ancestor);
        }
        for dir in missing.into_iter().rev() {
            ensure_dir(dir, true, true)?;
        }
    }
    let dir = scope_dir(p)?;
    if !ensure_dir(&p.config_dir, false, true)?
        || !ensure_dir(&p.config_dir.join("boot-grants"), create, false)?
        || !ensure_dir(&dir, create, false)?
    {
        if create {
            return Err(invalid());
        }
        return f(&mut Vec::new());
    }

    let lock_path = dir.join(".lock");
    match fs::symlink_metadata(&lock_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(invalid());
            }
            private(&meta)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let lock = opts.open(&lock_path).map_err(io)?;
    let lock_meta = lock.metadata().map_err(io)?;
    if !lock_meta.file_type().is_file() {
        return Err(invalid());
    }
    private(&lock_meta)?;
    let start = Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::Error(e)) => return Err(io(e)),
            Err(fs::TryLockError::WouldBlock) => {
                if start.elapsed() >= Duration::from_millis(350) {
                    return Err(MaloError::Policy(
                        "Magasin des accords de session occupé".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    let rules_path = dir.join("rules");
    let mut rows = load(&rules_path, &boot)?;
    let before = rows.clone();
    let result = f(&mut rows)?;
    if rows != before {
        fs_safe::write_atomic_nofollow(&rules_path, &encode(&boot, &rows)?, false)?;
    }
    Ok(result)
}

/// Lists all active boot-session grants for the current OS boot.
///
/// # Errors
/// Fails on unsafe storage permissions or corrupted files.
pub fn list(p: &AppPaths) -> Result<Vec<BootGrant>> {
    transaction(p, false, |rows| Ok(rows.clone()))
}

/// Returns `true` iff every ID in `ids` is granted for the current boot, incrementing their use
/// counts atomically.
///
/// # Errors
/// Fails on unsafe storage permissions or corruption.
pub fn has_all(p: &AppPaths, ids: &[String]) -> Result<bool> {
    if ids.is_empty() {
        return Ok(false);
    }
    transaction(p, false, |rows| {
        if !ids.iter().all(|id| rows.iter().any(|g| g.id == *id)) {
            return Ok(false);
        }
        for id in ids {
            if let Some(row) = rows.iter_mut().find(|g| g.id == *id) {
                row.use_count = row.use_count.saturating_add(1);
            }
        }
        Ok(true)
    })
}

/// Records one or more boot-session grants after explicit human approval ("Jusqu'au redémarrage").
///
/// # Errors
/// Fails on unsafe storage permissions, invalid category, or capacity overflow.
pub fn record_batch(p: &AppPaths, entries: &[(String, &str, &str, &str)]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    transaction(p, true, |rows| {
        let now_secs = malo_core::time::now_epoch_secs();
        for (id, category, scope, label) in entries {
            if !malo_core::hex::is_valid_sha256_hex(id) || !valid_category(category) {
                return Err(invalid());
            }
            if let Some(existing) = rows.iter_mut().find(|g| g.id == *id) {
                existing.use_count = existing.use_count.saturating_add(1);
            } else {
                if rows.len() >= MAX_GRANTS {
                    return Err(invalid());
                }
                rows.push(BootGrant {
                    id: id.clone(),
                    category: (*category).to_owned(),
                    scope: sanitize_field(scope, MAX_SCOPE_CHARS),
                    label: sanitize_field(label, MAX_LABEL_CHARS),
                    created_secs: now_secs,
                    use_count: 1,
                });
            }
        }
        Ok(())
    })
}

/// Revokes a single boot-session grant by full SHA-256 ID.
///
/// # Errors
/// Fails on unsafe storage permissions or write error.
pub fn revoke(p: &AppPaths, id: &str) -> Result<bool> {
    transaction(p, false, |rows| {
        let before = rows.len();
        rows.retain(|g| g.id != id);
        Ok(rows.len() != before)
    })
}

/// Clears all active boot-session grants immediately without waiting for reboot.
///
/// # Errors
/// Fails on unsafe storage permissions or write error.
pub fn clear(p: &AppPaths) -> Result<usize> {
    transaction(p, false, |rows| {
        let removed = rows.len();
        rows.clear();
        Ok(removed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_paths() -> Result<(tempfile::TempDir, AppPaths)> {
        let tmp = tempfile::tempdir().map_err(io)?;
        let root = tmp.path().canonicalize().map_err(io)?;
        let paths = AppPaths {
            portable: false,
            config_dir: root.clone(),
            state_dir: root.clone(),
            runtime_dir: root.clone(),
            config_file: root.join("malo.toml"),
            audit_file: root.join("audit.jsonl"),
            audit_state_file: root.join("audit.state"),
            audit_anchor_file: root.join("audit.head"),
            vault_file: root.join("vault.enc.json"),
            vault_key_file: root.join("vault.key"),
            socket_file: root.join("malo.sock"),
        };
        Ok((tmp, paths))
    }

    #[test]
    fn roundtrip_batch_revoke_and_reboot_invalidation() -> Result<()> {
        let (_tmp, p) = test_paths()?;
        let id1 = compute_id("ssh_exec", "leo", "ls -la");
        let id2 = compute_id("ssh_exec", "leo", "docker ps");
        let id3 = compute_id("ssh_exec", "leo", "rm -rf /tmp/x");

        assert!(!has_all(&p, std::slice::from_ref(&id1))?);
        record_batch(
            &p,
            &[
                (id1.clone(), "ssh_exec", "leo", "leo [prod] · ls -la"),
                (id2.clone(), "ssh_exec", "leo", "leo [prod] · docker ps"),
            ],
        )?;
        assert!(has_all(&p, &[id1.clone(), id2.clone()])?);
        assert!(!has_all(&p, &[id1.clone(), id3])?);
        assert_eq!(list(&p)?.len(), 2);

        // Simulate a previous OS boot by rewriting the header with a different boot token.
        let rules_path = scope_dir(&p)?.join("rules");
        let stale = encode("linux:00000000-0000-0000-0000-000000000000", &list(&p)?)?;
        fs_safe::write_atomic_nofollow(&rules_path, &stale, false)?;
        assert_eq!(list(&p)?, Vec::<BootGrant>::new());
        assert!(!has_all(&p, std::slice::from_ref(&id1))?);

        // New grant after reboot works and clears cleanly.
        record_batch(
            &p,
            &[(id1.clone(), "vault_exec", "gh", "git push origin main")],
        )?;
        assert!(revoke(&p, &id1)?);
        assert_eq!(list(&p)?, Vec::<BootGrant>::new());
        Ok(())
    }

    #[test]
    fn windows_boot_matcher_detects_reboots_and_tolerates_small_drift() {
        assert!(same_boot("win:1000:200", "win:1050:250"));
        assert!(same_boot("win:1000:200", "win:1053:250"));
        // Reboot resets uptime to 5s -> rejected.
        assert!(!same_boot("win:1000:200", "win:1060:5"));
        // Even if uptime exceeded old uptime after a long new boot, wall delta diverges -> rejected.
        assert!(!same_boot("win:1000:200", "win:5000:300"));
    }
}
