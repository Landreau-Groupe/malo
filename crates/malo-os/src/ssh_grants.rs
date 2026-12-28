//! Local grants. A stable directory locks read/modify/rename; the lock is
//! released during notification so revoke remains available.
use crate::{AppPaths, fs_safe};
use malo_core::{
    MaloError, Result,
    config::{
        DEFAULT_DEV_GRANT_COOLDOWN_SECONDS, MAX_DEV_GRANT_COOLDOWN_SECONDS,
        MIN_DEV_GRANT_COOLDOWN_SECONDS,
    },
    ssh_grants::{GrantKey, checksum, valid_alias, valid_label},
};
use std::{
    fmt::Write,
    fs::{self, OpenOptions},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const MAX: usize = 256;
const LIMIT: u64 = 65_536;

fn window_ns(cooldown_seconds: u64) -> u64 {
    cooldown_seconds
        .clamp(
            MIN_DEV_GRANT_COOLDOWN_SECONDS,
            MAX_DEV_GRANT_COOLDOWN_SECONDS,
        )
        .saturating_mul(1_000_000_000)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    pub alias: String,
    pub label: String,
    pub last_used_ns: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Claim {
    Absent,
    TooSoon(Duration),
    Usable,
}
fn invalid() -> MaloError {
    MaloError::Policy("autorisations SSH : magasin invalide, inaccessible ou plein".into())
}
fn io(e: std::io::Error) -> MaloError {
    MaloError::io("autorisations SSH", e)
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_nanos()
        .try_into()
        .map_err(|_| invalid())
}
fn encode(rows: &[Grant]) -> Result<String> {
    if rows.len() > MAX {
        return Err(invalid());
    }
    let mut body = String::from("v1\n");
    for g in rows {
        writeln!(
            body,
            "{}\t{}\t{}\t{}",
            g.id, g.alias, g.label, g.last_used_ns
        )
        .map_err(|_| invalid())?;
    }
    if body.len() + 65 > 65_536 {
        return Err(invalid());
    }
    Ok(format!("{}\n{body}", checksum(body.as_bytes())))
}
fn decode(data: &str) -> Result<Vec<Grant>> {
    let mut lines = data.lines();
    lines.next().ok_or_else(invalid)?;
    if lines.next() != Some("v1") {
        return Err(invalid());
    }
    let mut rows: Vec<Grant> = Vec::new();
    for line in lines {
        let mut fields = line.split('\t');
        let (Some(id), Some(alias), Some(label), Some(n), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(invalid());
        };
        if rows.len() >= MAX
            || id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !valid_alias(alias)
            || !valid_label(label)
            || rows.iter().any(|g| g.id == id)
        {
            return Err(invalid());
        }
        rows.push(Grant {
            id: id.into(),
            alias: alias.into(),
            label: label.into(),
            last_used_ns: n.parse().map_err(|_| invalid())?,
        });
    }
    if encode(&rows)? != data {
        return Err(invalid());
    }
    Ok(rows)
}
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
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Err(invalid())
    }
}
/// No automatic approval without verified private filesystem permissions.
pub const SUPPORTED: bool = cfg!(unix);

fn scope(p: &AppPaths) -> Result<std::path::PathBuf> {
    let mut identity = vec![u8::from(p.portable)];
    identity.extend_from_slice(
        std::path::absolute(&p.config_file)
            .map_err(io)?
            .as_os_str()
            .as_encoded_bytes(),
    );
    Ok(p.config_dir.join("ssh-grants").join(checksum(&identity)))
}

// mkdir is atomic. Never chmod an existing directory, even if another
// creator won the race: always inspect its ownership and permissions.
fn directory(dir: &Path, create: bool, config: bool) -> Result<bool> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(false);
            }
            let builder = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut b = fs::DirBuilder::new();
                    b.mode(0o700);
                    b
                }
                #[cfg(not(unix))]
                {
                    fs::DirBuilder::new()
                }
            };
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

fn transaction<T>(
    p: &AppPaths,
    create: bool,
    f: impl FnOnce(&mut Vec<Grant>) -> Result<T>,
) -> Result<T> {
    if !SUPPORTED {
        if create {
            return Err(MaloError::Policy("Autorisations SSH automatiques indisponibles sur cette plateforme ; utilisez l’approbation manuelle".into()));
        }
        return f(&mut Vec::new());
    }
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
            directory(dir, true, true)?;
        }
    }
    let dir = scope(p)?;
    if !directory(&p.config_dir, false, true)?
        || !directory(&p.config_dir.join("ssh-grants"), create, false)?
        || !directory(&dir, create, false)?
    {
        if create {
            return Err(invalid());
        }
        return f(&mut Vec::new());
    }
    // Lock the stable scope directory itself, not the atomically replaced file.
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    }
    let lock = options.open(&dir).map_err(io)?;
    private(&lock.metadata().map_err(io)?)?;
    let start = std::time::Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::Error(e)) => return Err(io(e)),
            Err(fs::TryLockError::WouldBlock) => {
                if start.elapsed() >= Duration::from_millis(350) {
                    return Err(MaloError::Policy(
                        "Magasin des autorisations SSH occupé".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
    let path = dir.join("rules");
    let mut rows = load(&path)?;
    let before = rows.clone();
    let result = f(&mut rows)?;
    if rows != before {
        fs_safe::write_atomic_nofollow(&path, &encode(&rows)?, false)?;
    }
    Ok(result)
}
fn load(path: &Path) -> Result<Vec<Grant>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(io(e)),
        Ok(meta) => {
            private(&meta)?;
            fs_safe::validate_secure_regular_file(path)?;
            decode(&fs_safe::read_regular_bounded(path, LIMIT)?)
        }
    }
}
/// # Errors
/// Fails on unsafe storage or corruption.
pub fn list(p: &AppPaths) -> Result<Vec<Grant>> {
    transaction(p, false, |rows| Ok(rows.clone()))
}
/// # Errors
/// Fails on unsafe storage, corruption or write failure.
pub fn revoke(p: &AppPaths, id: &str) -> Result<bool> {
    transaction(p, false, |rows| {
        let n = rows.len();
        rows.retain(|g| g.id != id);
        Ok(n != rows.len())
    })
}
fn id(p: &AppPaths, k: &GrantKey) -> Result<String> {
    let path = std::path::absolute(&p.config_file).map_err(io)?;
    Ok(k.id(&path, p.portable))
}
/// Call only after explicit human consent. Counts this use immediately.
/// # Errors
/// Fails on storage errors or clock rollback.
pub fn remember(p: &AppPaths, k: &GrantKey) -> Result<()> {
    remember_with_cooldown(p, k, DEFAULT_DEV_GRANT_COOLDOWN_SECONDS)
}

/// Call only after explicit human consent, enforcing `cooldown_seconds` (`15..=300 s`).
/// # Errors
/// Fails on storage errors or clock rollback.
pub fn remember_with_cooldown(p: &AppPaths, k: &GrantKey, cooldown_seconds: u64) -> Result<()> {
    let win = window_ns(cooldown_seconds);
    let id = id(p, k)?;
    transaction(p, true, |rows| {
        let t = now()?;
        if let Some(row) = rows.iter_mut().find(|g| g.id == id) {
            if t.checked_sub(row.last_used_ns).ok_or_else(invalid)? < win {
                return Err(invalid());
            }
            row.last_used_ns = t;
        } else {
            rows.push(Grant {
                id,
                alias: k.alias().into(),
                label: k.label().into(),
                last_used_ns: t,
            });
        }
        Ok(())
    })
}

/// Reserve before notifying; a failed notification consumes the cooldown.
/// Only Usable authorizes execution, after rechecking the reservation.
/// # Errors
/// Fails on notification, storage errors, superseded reservation or rollback.
pub fn claim(p: &AppPaths, k: &GrantKey, notify: impl FnOnce() -> Result<()>) -> Result<Claim> {
    claim_with_cooldown(p, k, DEFAULT_DEV_GRANT_COOLDOWN_SECONDS, notify)
}

/// Reserve before notifying using a configured minimum cooldown (`15..=300 s`).
/// # Errors
/// Fails on notification, storage errors, superseded reservation or rollback.
pub fn claim_with_cooldown(
    p: &AppPaths,
    k: &GrantKey,
    cooldown_seconds: u64,
    notify: impl FnOnce() -> Result<()>,
) -> Result<Claim> {
    let win = window_ns(cooldown_seconds);
    let id = id(p, k)?;
    let reservation = transaction(p, false, |rows| {
        let Some(row) = rows.iter_mut().find(|g| g.id == id) else {
            return Ok(Err(Claim::Absent));
        };
        if row.alias != k.alias() || row.label != k.label() {
            return Err(invalid());
        }
        let t = now()?;
        let elapsed = t.checked_sub(row.last_used_ns).ok_or_else(invalid)?;
        if elapsed < win {
            return Ok(Err(Claim::TooSoon(Duration::from_nanos(win - elapsed))));
        }
        row.last_used_ns = t;
        Ok(Ok(row.clone()))
    })?;
    let saved = match reservation {
        Ok(g) => g,
        Err(c) => return Ok(c),
    };
    notify()?;
    transaction(p, false, |rows| {
        let Some(row) = rows.iter_mut().find(|g| **g == saved) else {
            return Err(invalid());
        };
        let t = now()?;
        if t < saved.last_used_ns {
            return Err(invalid());
        }
        row.last_used_ns = t;
        Ok(Claim::Usable)
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use malo_core::{
        Environment, SshConfig, SshHost,
        ssh::{SshFilterOutcome, evaluate_ssh_for_host},
        ssh_grants::candidate,
    };
    fn fixture() -> Result<(tempfile::TempDir, AppPaths, GrantKey)> {
        let tmp = tempfile::tempdir().map_err(io)?;
        let mut p = crate::resolve_level3_system_paths()?;
        p.config_dir = tmp.path().canonicalize().map_err(io)?;
        p.config_file = p.config_dir.join("test.toml");
        let h = SshHost::simple("test".into(), Environment::Dev, "test.invalid".into());
        let cfg = SshConfig {
            allow_raw_approved: true,
            ..Default::default()
        };
        let SshFilterOutcome::AllowedForApproval(req) = evaluate_ssh_for_host(
            &cfg,
            &h,
            "test diagnostic",
            &["mariadb -e 'SELECT 1'".into()],
        ) else {
            return Err(invalid());
        };
        Ok((tmp, p, candidate("test", &h, &req).ok_or_else(invalid)?))
    }
    fn expire_by(p: &AppPaths, secs: u64) -> Result<()> {
        transaction(p, false, |rows| {
            rows.first_mut().ok_or_else(invalid)?.last_used_ns = now()? - secs * 1_000_000_000;
            Ok(())
        })
    }
    fn expire(p: &AppPaths) -> Result<()> {
        expire_by(p, DEFAULT_DEV_GRANT_COOLDOWN_SECONDS)
    }
    #[test]
    fn configurable_cooldown_enforces_minimum_floor() -> Result<()> {
        let (_tmp, p, k) = fixture()?;
        remember_with_cooldown(&p, &k, 15)?;
        // Out-of-bounds 1 s request is clamped up to 15 s fail-closed.
        expire_by(&p, 10)?;
        assert!(matches!(
            claim_with_cooldown(&p, &k, 1, || Ok(()))?,
            Claim::TooSoon(_)
        ));
        // After 15 s elapsed, 15 s cooldown succeeds while 60 s still blocks.
        expire_by(&p, 15)?;
        assert!(matches!(
            claim_with_cooldown(&p, &k, 60, || Ok(()))?,
            Claim::TooSoon(_)
        ));
        assert_eq!(claim_with_cooldown(&p, &k, 15, || Ok(()))?, Claim::Usable);
        Ok(())
    }
    #[test]
    fn races() -> Result<()> {
        let (_tmp, p, k) = fixture()?;
        remember(&p, &k)?;
        assert!(matches!(
            claim(&p, &k, || Err(invalid()))?,
            Claim::TooSoon(_)
        ));
        expire(&p)?;
        let wins = std::thread::scope(|s| {
            let jobs: Vec<_> = (0..8)
                .map(|_| s.spawn(|| claim(&p, &k, || Ok(()))))
                .collect();
            jobs.into_iter()
                .map(std::thread::ScopedJoinHandle::join)
                .filter(|x| matches!(x, Ok(Ok(Claim::Usable))))
                .count()
        });
        assert_eq!(wins, 1);
        expire(&p)?;
        assert!(claim(&p, &k, || Err(invalid())).is_err());
        assert!(matches!(claim(&p, &k, || Ok(()))?, Claim::TooSoon(_)));
        expire(&p)?;
        assert!(
            claim(&p, &k, || {
                assert!(revoke(&p, &id(&p, &k)?)?);
                Ok(())
            })
            .is_err()
        );
        assert_eq!(claim(&p, &k, || Err(invalid()))?, Claim::Absent);
        Ok(())
    }
    #[test]
    fn fresh_and_concurrent() -> Result<()> {
        let (_tmp, mut p, k) = fixture()?;
        p.config_dir.push("fresh");
        p.config_file = p.config_dir.join("first.toml");
        assert_eq!(list(&p)?, Vec::<Grant>::new());
        assert_eq!(claim(&p, &k, || Err(invalid()))?, Claim::Absent);
        assert!(!p.config_dir.exists());
        let successes = std::thread::scope(|s| {
            let jobs: Vec<_> = (0..8).map(|_| s.spawn(|| remember(&p, &k))).collect();
            jobs.into_iter()
                .map(std::thread::ScopedJoinHandle::join)
                .filter(|r| matches!(r, Ok(Ok(()))))
                .count()
        });
        assert_eq!(successes, 1);
        let first = id(&p, &k)?;
        p.config_file.set_file_name("second.toml");
        assert_eq!(list(&p)?, Vec::<Grant>::new());
        assert!(!revoke(&p, &first)?);
        assert!(!scope(&p)?.exists());
        remember(&p, &k)?;
        assert!(!revoke(&p, &first)?);
        p.config_file.set_file_name("first.toml");
        assert_eq!(list(&p)?.len(), 1);
        let held = fs::File::open(scope(&p)?).map_err(io)?;
        held.try_lock().map_err(|_| invalid())?;
        assert!(list(&p).is_err());
        drop(held);
        assert!(revoke(&p, &first)?);
        Ok(())
    }
    #[test]
    fn storage() -> Result<()> {
        let (_tmp, mut p, k) = fixture()?;
        remember(&p, &k)?;
        p.portable = true;
        assert_eq!(claim(&p, &k, || Err(invalid()))?, Claim::Absent);
        p.portable = false;
        p.config_file.set_file_name("other.toml");
        assert_eq!(claim(&p, &k, || Err(invalid()))?, Claim::Absent);
        p.config_file.set_file_name("test.toml");
        let rows = list(&p)?;
        let g = rows.first().ok_or_else(invalid)?;
        assert!(encode(&vec![g.clone(); MAX + 1]).is_err());
        assert!(!encode(&rows)?.contains("SELECT"));
        transaction(&p, false, |rows| {
            rows.first_mut().ok_or_else(invalid)?.last_used_ns = u64::MAX;
            Ok(())
        })?;
        assert!(claim(&p, &k, || Ok(())).is_err());
        assert!(remember(&p, &k).is_err());
        let path = scope(&p)?.join("rules");
        fs::write(&path, "broken").map_err(io)?;
        assert!(remember(&p, &k).is_err());
        fs::remove_file(&path).map_err(io)?;
        std::os::unix::fs::symlink("missing", &path).map_err(io)?;
        assert!(list(&p).is_err());
        Ok(())
    }
}
