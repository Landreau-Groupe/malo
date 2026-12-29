use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use malo_core::audit::{
    AuditEntry, AuditEventInput, AuditVerifyReport, GENESIS_HASH, build_entry,
    serialize_entry_jsonl, verify_jsonl_from,
};
use malo_core::error::{MaloError, Result};
use malo_core::hex::{ct_eq_hex, is_valid_sha256_hex};
use malo_core::sanitize::strip_unsafe_display_chars;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const TAIL_READ_BYTES: u64 = 16_384;

#[cfg(unix)]
static UMASK_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn disp(path: &Path) -> String {
    strip_unsafe_display_chars(&path.display().to_string())
}

/// Validates that `dir` is an absolute, non-symlink directory owned by the current user or root,
/// and not group/world-writable on Unix.
///
/// # Errors
/// Returns an error if missing, a symlink, wrong owner, or overly permissive.
pub fn validate_secure_dir(dir: &Path) -> Result<()> {
    if !dir.is_absolute() {
        return Err(MaloError::InvalidPath {
            path: disp(dir),
            reason: "chemin absolu attendu".to_owned(),
        });
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|err| MaloError::io(format!("stat dossier {}", disp(dir)), err))?;
    if meta.file_type().is_symlink() {
        return Err(MaloError::SymlinkRejected(dir.to_path_buf()));
    }
    if !meta.file_type().is_dir() {
        return Err(MaloError::InvalidPath {
            path: disp(dir),
            reason: "répertoire attendu".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = crate::current_euid();
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(MaloError::Policy(format!(
                "propriétaire non autorisé sur {} (uid={}, attendu {euid} ou 0)",
                disp(dir),
                meta.uid()
            )));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(MaloError::Policy(format!(
                "permissions trop larges sur {} (mode {:o}, écriture groupe/autres interdite)",
                disp(dir),
                meta.mode() & 0o777
            )));
        }
    }
    Ok(())
}

/// Validates that `file` is an absolute, non-symlink regular file (`nlink == 1` on Unix),
/// owned by current euid or root, and not group/world-writable on Unix.
///
/// # Errors
/// Returns an error if missing, relative, a symlink, non-regular, hard-linked, wrong owner, or permissive.
pub fn validate_secure_regular_file(file: &Path) -> Result<()> {
    if !file.is_absolute() {
        return Err(MaloError::InvalidPath {
            path: disp(file),
            reason: "chemin absolu attendu".to_owned(),
        });
    }
    let meta = std::fs::symlink_metadata(file)
        .map_err(|err| MaloError::io(format!("stat fichier {}", disp(file)), err))?;
    if meta.file_type().is_symlink() {
        return Err(MaloError::SymlinkRejected(file.to_path_buf()));
    }
    if !meta.file_type().is_file() {
        return Err(MaloError::InvalidPath {
            path: disp(file),
            reason: "fichier régulier attendu".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = crate::current_euid();
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(MaloError::Policy(format!(
                "propriétaire non autorisé sur {} (uid={})",
                disp(file),
                meta.uid()
            )));
        }
        if meta.nlink() != 1 {
            return Err(MaloError::Policy(format!(
                "lien physique multiple (nlink={}) refusé sur {}",
                meta.nlink(),
                disp(file)
            )));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(MaloError::Policy(format!(
                "permissions trop larges sur {} (mode {:o})",
                disp(file),
                meta.mode() & 0o777
            )));
        }
    }
    #[cfg(windows)]
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        crate::windows::apply_open_reparse_flag(&mut opts);
        let opened = opts
            .open(file)
            .map_err(|err| MaloError::io(format!("ouverture nofollow {}", disp(file)), err))?;
        crate::windows::verify_handle_regular_and_nlink1(&opened, file)?;
    }
    Ok(())
}

/// Checks every existing ancestor component of `dir` for symlinks (allowing immutable root-owned
/// macOS system symlinks `/var`, `/etc`, `/tmp` -> `/private/...`), rejecting `..` traversal
/// components that could skip symlink checks past non-existent directories.
///
/// # Errors
/// Returns `MaloError::InvalidPath` if `dir` contains `..`, or `MaloError::SymlinkRejected` if
/// any existing ancestor is a symlink.
pub fn ensure_no_symlink_ancestors(dir: &Path) -> Result<()> {
    let mut cursor = std::path::PathBuf::new();
    for comp in dir.components() {
        if comp == std::path::Component::ParentDir {
            return Err(MaloError::InvalidPath {
                path: disp(dir),
                reason: "composant parent '..' interdit".to_owned(),
            });
        }
        cursor.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cursor)
            && meta.file_type().is_symlink()
        {
            #[cfg(target_os = "macos")]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() == 0 && matches!(cursor.to_str(), Some("/var" | "/etc" | "/tmp")) {
                    continue;
                }
            }
            return Err(MaloError::SymlinkRejected(cursor));
        }
    }
    Ok(())
}

/// Validates that `dir` has no symlink ancestors AND that its nearest existing ancestor is owned by
/// the current user or root and not group/world-writable (exempting root-owned sticky dirs like `/tmp`).
///
/// # Errors
/// Returns an error if `dir` is relative, traverses a symlink, or sits beneath a `0777` parent.
pub fn validate_nearest_existing_ancestor(dir: &Path) -> Result<()> {
    if !dir.is_absolute() {
        return Err(MaloError::InvalidPath {
            path: disp(dir),
            reason: "chemin absolu attendu".to_owned(),
        });
    }
    ensure_no_symlink_ancestors(dir)?;
    let mut cur = dir.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MaloError::SymlinkRejected(cur));
                }
                if !meta.file_type().is_dir() {
                    return Err(MaloError::InvalidPath {
                        path: disp(&cur),
                        reason: "ancêtre non répertoire".to_owned(),
                    });
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let euid = crate::current_euid();
                    if meta.uid() != euid && meta.uid() != 0 {
                        return Err(MaloError::Policy(format!(
                            "propriétaire non autorisé sur l'ancêtre {} (uid={}, attendu {euid} ou 0)",
                            disp(&cur),
                            meta.uid()
                        )));
                    }
                    let mode = meta.mode();
                    let is_root_sticky = meta.uid() == 0 && (mode & 0o1000 != 0);
                    if (mode & 0o022 != 0) && !is_root_sticky {
                        return Err(MaloError::Policy(format!(
                            "permissions trop larges sur l'ancêtre {} (mode {:o}, écriture groupe/autres interdite)",
                            disp(&cur),
                            mode & 0o777
                        )));
                    }
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !cur.pop() {
                    return Err(MaloError::InvalidPath {
                        path: disp(dir),
                        reason: "aucun ancêtre existant trouvé".to_owned(),
                    });
                }
            }
            Err(err) => {
                return Err(MaloError::io(format!("stat ancêtre {}", disp(&cur)), err));
            }
        }
    }
}

#[cfg(unix)]
fn fchmod_fd(file: &std::fs::File, mode: libc::mode_t) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `file` is a valid open descriptor borrowed for this call.
    let rc = unsafe { libc::fchmod(file.as_raw_fd(), mode) };
    if rc != 0 {
        return Err(MaloError::io("fchmod", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates (if absent) and enforces owner-only permissions (`0700` on Unix via `O_DIRECTORY | O_NOFOLLOW`
/// + `fchmod`) on `dir`.
///
/// # Errors
/// Returns an error if `dir` or any ancestor is a symlink, cannot be created, or fails mode checks.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    ensure_no_symlink_ancestors(dir)?;
    if std::fs::symlink_metadata(dir).is_err() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|err| MaloError::io(format!("création dossier {}", disp(dir)), err))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
            .map_err(|err| MaloError::io(format!("open dir nofollow {}", disp(dir)), err))?;
        let meta = dir_file
            .metadata()
            .map_err(|err| MaloError::io("fstat dir", err))?;
        let euid = crate::current_euid();
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(MaloError::Policy(format!(
                "propriétaire non autorisé sur {} (uid={}, attendu {euid} ou 0)",
                disp(dir),
                meta.uid()
            )));
        }
        fchmod_fd(&dir_file, 0o700)?;
    }
    validate_secure_dir(dir)
}

/// Applies Level 2 opt-in hardening (`fchmod 0700` on Unix via `O_DIRECTORY | O_NOFOLLOW`).
///
/// # Errors
/// Returns an error if `dir` is a symlink, not a directory, or cannot be restricted.
pub fn chmod_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
            .map_err(|err| MaloError::io(format!("open dir nofollow {}", disp(dir)), err))?;
        let meta = dir_file
            .metadata()
            .map_err(|err| MaloError::io("fstat dir", err))?;
        let euid = crate::current_euid();
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(MaloError::Policy(format!(
                "propriétaire non autorisé sur {} (uid={})",
                disp(dir),
                meta.uid()
            )));
        }
        fchmod_fd(&dir_file, 0o700)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Err(MaloError::LevelUnavailable(
            "chmod 0700 n'est applicable que sur Unix ; utilisez les ACL NTFS sur Windows"
                .to_owned(),
        ))
    }
}

/// Validates a root-owned immutable Level 3 kill-switch file on Unix (walks every parent directory,
/// opens leaf with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, checks `S_ISREG`, `uid == 0`, `nlink == 1`,
/// `mode & 0o022 == 0`). Only `ErrorKind::NotFound` returns `Inactive`.
#[cfg(unix)]
#[must_use]
pub fn validate_unix_killswitch(path: &Path, expected_uid: u32) -> crate::KillswitchStatus {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path_s = disp(path);

    let leaf_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return crate::KillswitchStatus::Inactive;
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return crate::KillswitchStatus::Restricted {
                path: path_s,
                reason: "accès réservé à root (Niveau 3 actif)".to_owned(),
            };
        }
        Err(err) => {
            return crate::KillswitchStatus::TamperedOrInvalid {
                path: path_s,
                reason: format!("stat kill-switch échoué : {err}"),
            };
        }
    };

    let mut cursor = std::path::PathBuf::new();
    if let Some(parent) = path.parent() {
        for comp in parent.components() {
            cursor.push(comp.as_os_str());
            let Ok(meta) = std::fs::symlink_metadata(&cursor) else {
                return crate::KillswitchStatus::TamperedOrInvalid {
                    path: path_s,
                    reason: format!("parent illisible : {}", disp(&cursor)),
                };
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return crate::KillswitchStatus::TamperedOrInvalid {
                    path: path_s,
                    reason: format!("parent non-répertoire ou symlink : {}", disp(&cursor)),
                };
            }
            if meta.uid() != expected_uid || (meta.mode() & 0o022 != 0) {
                return crate::KillswitchStatus::TamperedOrInvalid {
                    path: path_s,
                    reason: format!(
                        "parent non sécurisé ({}, uid={}, mode={:o})",
                        disp(&cursor),
                        meta.uid(),
                        meta.mode() & 0o777
                    ),
                };
            }
        }
    }

    if leaf_meta.file_type().is_symlink() {
        return crate::KillswitchStatus::TamperedOrInvalid {
            path: path_s,
            reason: "kill-switch remplacé par un lien symbolique".to_owned(),
        };
    }

    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    else {
        return crate::KillswitchStatus::TamperedOrInvalid {
            path: path_s,
            reason: "échec ouverture O_NOFOLLOW du kill-switch".to_owned(),
        };
    };
    let Ok(fmeta) = file.metadata() else {
        return crate::KillswitchStatus::TamperedOrInvalid {
            path: path_s,
            reason: "échec fstat du kill-switch".to_owned(),
        };
    };
    if !fmeta.file_type().is_file()
        || fmeta.uid() != expected_uid
        || fmeta.nlink() != 1
        || (fmeta.mode() & 0o022 != 0)
    {
        return crate::KillswitchStatus::TamperedOrInvalid {
            path: path_s,
            reason: "fichier kill-switch invalide (type/uid/nlink/permissions)".to_owned(),
        };
    }

    crate::KillswitchStatus::Active { path: path_s }
}

/// Reads a regular file strictly without following symlinks (`O_NOFOLLOW | O_NONBLOCK` on Unix)
/// and bounded to `max_bytes`.
///
/// # Errors
/// Returns an error if the path is a symlink, FIFO/device, exceeds `max_bytes`, or fails UTF-8 decoding.
pub fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        crate::windows::apply_open_reparse_flag(&mut opts);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|err| MaloError::io(format!("stat {}", disp(path)), err))?;
        if meta.file_type().is_symlink() {
            return Err(MaloError::SymlinkRejected(path.to_path_buf()));
        }
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(MaloError::SymlinkRejected(path.to_path_buf()));
        }
        Err(err) => {
            return Err(MaloError::io(
                format!("ouverture nofollow {}", disp(path)),
                err,
            ));
        }
    };
    #[cfg(windows)]
    crate::windows::verify_handle_regular_and_nlink1(&file, path)?;
    let meta = file
        .metadata()
        .map_err(|err| MaloError::io(format!("fstat {}", disp(path)), err))?;
    if !meta.file_type().is_file() {
        return Err(MaloError::InvalidPath {
            path: disp(path),
            reason: "fichier régulier attendu".to_owned(),
        });
    }
    if meta.len() > max_bytes {
        return Err(MaloError::InvalidPath {
            path: disp(path),
            reason: format!("taille excessive (> {max_bytes} octets)"),
        });
    }

    let mut buf = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut buf)
        .map_err(|err| MaloError::io(format!("lecture {}", disp(path)), err))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(MaloError::InvalidPath {
            path: disp(path),
            reason: format!("taille excessive (> {max_bytes} octets)"),
        });
    }
    Ok(buf)
}

/// Atomically writes `content` without following symlinks (`O_NOFOLLOW` + unique temp `create_new`
/// + mode `0600`/`0700` on fd + `fsync` + cleanup on error + parent dir `fsync`).
///
/// # Errors
/// Returns an error if any parent or target is a symlink or any filesystem step fails.
pub fn write_atomic_nofollow(path: &Path, content: &str, executable: bool) -> Result<()> {
    write_atomic_nofollow_inner(path, content, executable, false)
}

/// Atomically writes a shared repository file (e.g. `AGENTS.md`, `CLAUDE.md`, `.git/hooks/pre-commit`)
/// without following symlinks, preserving standard readable repository permissions (`0644`/`0755`)
/// instead of forcing `0600`/`0700`.
///
/// # Errors
/// Returns an error if any parent or target is a symlink or any filesystem step fails.
pub fn write_repo_file_atomic_nofollow(path: &Path, content: &str, executable: bool) -> Result<()> {
    write_atomic_nofollow_inner(path, content, executable, true)
}

fn write_atomic_nofollow_inner(
    path: &Path,
    content: &str,
    executable: bool,
    repo_shared_mode: bool,
) -> Result<()> {
    let parent = path.parent().ok_or_else(|| MaloError::InvalidPath {
        path: disp(path),
        reason: "dossier parent absent".to_owned(),
    })?;
    ensure_no_symlink_ancestors(parent)?;
    if std::fs::symlink_metadata(parent).is_err() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(if repo_shared_mode { 0o755 } else { 0o700 });
        }
        builder
            .create(parent)
            .map_err(|err| MaloError::io(format!("création dossier {}", disp(parent)), err))?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(MaloError::SymlinkRejected(path.to_path_buf()));
    }

    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("malo-file");
    let suffix = format!(".{}.{seq}.{nanos}.tmp", std::process::id());
    let tmp_name = if file_name
        .len()
        .saturating_add(suffix.len())
        .saturating_add(1)
        <= 255
    {
        format!(".{file_name}{suffix}")
    } else {
        format!(".malo-tmp{suffix}")
    };
    let tmp_path = parent.join(tmp_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    let (open_mode, chmod_mode): (u32, libc::mode_t) = match (repo_shared_mode, executable) {
        (true, true) => (0o755, 0o755),
        (true, false) => (0o644, 0o644),
        (false, true) => (0o700, 0o700),
        (false, false) => (0o600, 0o600),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(open_mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|err| MaloError::io(format!("création temp {}", disp(&tmp_path)), err))?;

    let res = (|| -> Result<()> {
        file.write_all(content.as_bytes())
            .map_err(|err| MaloError::io("écriture temp", err))?;
        #[cfg(unix)]
        fchmod_fd(&file, chmod_mode)?;
        #[cfg(not(unix))]
        let _ = (executable, repo_shared_mode);
        file.sync_all()
            .map_err(|err| MaloError::io("fsync temp", err))?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaloError::io(format!("rename vers {}", disp(path)), err));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)
            .map_err(|err| MaloError::io("open parent nofollow pour fsync", err))?;
        dir.sync_all()
            .map_err(|err| MaloError::io("fsync dossier parent", err))?;
    }
    Ok(())
}

#[cfg(unix)]
struct UmaskGuard {
    prev: libc::mode_t,
}

#[cfg(unix)]
impl UmaskGuard {
    fn set(mask: libc::mode_t) -> Self {
        // SAFETY: callers hold `UMASK_GUARD` mutex to serialize mutations; `Drop` restores `prev`.
        let prev = unsafe { libc::umask(mask) };
        Self { prev }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: restores the exact previous process umask captured in `set`.
        unsafe {
            let _ = libc::umask(self.prev);
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn set_cloexec_and_nonblocking(fd: &std::os::fd::OwnedFd) -> Result<()> {
    use std::os::fd::AsRawFd;
    let raw = fd.as_raw_fd();
    // SAFETY: `fd` is a valid uniquely owned descriptor.
    let cloexec_rc = unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) };
    if cloexec_rc < 0 {
        return Err(MaloError::io(
            "fcntl FD_CLOEXEC socket de sonde",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: `fd` is a valid uniquely owned descriptor.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(MaloError::io(
            "fcntl F_GETFL socket de sonde",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: `fd` is a valid uniquely owned descriptor and `flags` came from `F_GETFL`.
    let nonblock_rc = unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if nonblock_rc < 0 {
        return Err(MaloError::io(
            "fcntl O_NONBLOCK socket de sonde",
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}

/// Probes an existing Unix domain socket with a non-blocking `connect()`.
///
/// Returns `Ok(true)` only when `ECONNREFUSED` proves no live listener is bound (safe to unlink),
/// `Ok(false)` if the entry vanished (`ENOENT`), and `Err` if a listener is active (including when
/// its accept backlog is full and non-blocking `connect()` returns `EAGAIN`/`EWOULDBLOCK`) or if the
/// state cannot be determined safely.
#[cfg(unix)]
fn probe_unix_socket_stale(socket_path: &Path) -> Result<bool> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(socket_path.as_os_str().as_bytes())
        .map_err(|_| MaloError::Ipc("chemin de socket contenant un octet NUL".to_owned()))?;
    // SAFETY: `libc::sockaddr_un` is a plain C struct where all-zero bytes are valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX)
        .map_err(|_| MaloError::Ipc("famille AF_UNIX invalide".to_owned()))?;
    let path_bytes = c_path.as_bytes_with_nul();
    if path_bytes.len() > addr.sun_path.len() {
        return Err(MaloError::Ipc(format!(
            "chemin de socket trop long : {}",
            disp(socket_path)
        )));
    }
    // SAFETY: `path_bytes.len() <= addr.sun_path.len()` was just verified, and `path_bytes`
    // does not overlap with stack-local `addr.sun_path`.
    unsafe {
        std::ptr::copy_nonoverlapping(
            path_bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            path_bytes.len(),
        );
    }
    let addr_len_usize = std::mem::offset_of!(libc::sockaddr_un, sun_path)
        .checked_add(path_bytes.len())
        .ok_or_else(|| MaloError::Ipc("longueur de sockaddr_un invalide".to_owned()))?;
    let addr_len = libc::socklen_t::try_from(addr_len_usize)
        .map_err(|_| MaloError::Ipc("longueur de sockaddr_un invalide".to_owned()))?;

    #[cfg(target_os = "linux")]
    // SAFETY: creates a local non-blocking close-on-exec AF_UNIX stream socket;
    // the descriptor is immediately checked and wrapped in `OwnedFd`.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    #[cfg(not(target_os = "linux"))]
    // SAFETY: creates a local AF_UNIX stream socket; the descriptor is immediately
    // checked and wrapped in `OwnedFd` before setting `FD_CLOEXEC` and `O_NONBLOCK`.
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return Err(MaloError::io(
            "création socket de sonde",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: `raw_fd` is a newly created, uniquely owned open socket descriptor (`>= 0`).
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    #[cfg(not(target_os = "linux"))]
    set_cloexec_and_nonblocking(&fd)?;

    // SAFETY: `fd` is a valid open non-blocking AF_UNIX stream socket and `addr` is
    // initialized for at least `addr_len` bytes.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if rc == 0 {
        return Err(MaloError::Ipc(format!(
            "un démon Malo est déjà actif sur le socket {}",
            disp(socket_path)
        )));
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ECONNREFUSED) => Ok(true),
        Some(libc::ENOENT) => Ok(false),
        Some(code)
            if code == libc::EAGAIN
                || code == libc::EWOULDBLOCK
                || code == libc::EINPROGRESS
                || code == libc::EALREADY
                || code == libc::EISCONN =>
        {
            Err(MaloError::Ipc(format!(
                "un démon Malo est déjà actif sur le socket {}",
                disp(socket_path)
            )))
        }
        _ => Err(MaloError::io(
            format!("sonde socket {}", disp(socket_path)),
            err,
        )),
    }
}

/// Binds a Unix domain stream socket inside a verified `0700` directory with `0600` mode,
/// refusing to unlink regular files or symlinks.
///
/// # Errors
/// Returns an error if the directory is insecure, a non-socket exists at `socket_path`, or bind fails.
#[cfg(unix)]
pub fn bind_unix_socket_0600(socket_path: &Path) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let parent = socket_path
        .parent()
        .ok_or_else(|| MaloError::Ipc("chemin de socket sans dossier parent".to_owned()))?;
    ensure_private_dir(parent)?;

    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if !meta.file_type().is_socket() {
            return Err(MaloError::Ipc(format!(
                "refus de supprimer une entrée non-socket existante : {}",
                disp(socket_path)
            )));
        }
        // Non-blocking connect avoids hanging indefinitely when a live listener has a full backlog.
        if probe_unix_socket_stale(socket_path)? {
            std::fs::remove_file(socket_path)
                .map_err(|err| MaloError::io("nettoyage socket obsolète", err))?;
        }
    }

    let mutex_guard = UMASK_GUARD
        .lock()
        .map_err(|_| MaloError::Ipc("verrou umask corrompu".to_owned()))?;
    // 0o077 strips all group/other bits at bind time without stripping owner +x from concurrent mkdirs.
    let umask_guard = UmaskGuard::set(0o077);
    let bind_res = std::os::unix::net::UnixListener::bind(socket_path);
    drop(umask_guard);
    drop(mutex_guard);

    let listener =
        bind_res.map_err(|err| MaloError::io(format!("bind socket {}", disp(socket_path)), err))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|err| MaloError::io("chmod 0600 socket", err))?;
    Ok(listener)
}

#[cfg(unix)]
struct FlockGuard<'a> {
    file: &'a std::fs::File,
}

#[cfg(unix)]
impl<'a> FlockGuard<'a> {
    fn lock(file: &'a std::fs::File, operation: libc::c_int, label: &str) -> Result<Self> {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: `file` is a valid open `File` borrowed for `'a`.
            let rc = unsafe { libc::flock(fd, operation) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(MaloError::io(label, err));
            }
        }
    }

    fn lock_exclusive(file: &'a std::fs::File) -> Result<Self> {
        Self::lock(file, libc::LOCK_EX, "flock LOCK_EX audit")
    }

    fn lock_shared(file: &'a std::fs::File) -> Result<Self> {
        Self::lock(file, libc::LOCK_SH, "flock LOCK_SH audit")
    }
}

#[cfg(unix)]
impl Drop for FlockGuard<'_> {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        let fd = self.file.as_raw_fd();
        // SAFETY: `self.file` is still open and locked by this guard.
        unsafe {
            let _ = libc::flock(fd, libc::LOCK_UN);
        }
    }
}

#[cfg(windows)]
struct WinLockGuard<'a> {
    file: &'a std::fs::File,
}

#[cfg(windows)]
impl<'a> WinLockGuard<'a> {
    fn lock_exclusive(file: &'a std::fs::File) -> Result<Self> {
        crate::windows::lock_file_exclusive(file)?;
        Ok(Self { file })
    }
}

#[cfg(windows)]
impl Drop for WinLockGuard<'_> {
    fn drop(&mut self) {
        crate::windows::unlock_file_exclusive(self.file);
    }
}

fn file_exists_strict(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(MaloError::io(format!("stat {}", disp(path)), err)),
    }
}

fn read_segment_state(state_path: &Path) -> Result<(u64, String)> {
    if !file_exists_strict(state_path)? {
        return Ok((1_u64, GENESIS_HASH.to_owned()));
    }
    let raw = read_regular_bounded(state_path, 256)?;
    let mut parts = raw.split_whitespace();
    let seq_s = parts
        .next()
        .ok_or_else(|| MaloError::Audit("audit.state vide".to_owned()))?;
    let hash_s = parts
        .next()
        .ok_or_else(|| MaloError::Audit("audit.state sans hash".to_owned()))?;
    let start_seq: u64 = seq_s
        .parse()
        .map_err(|_| MaloError::Audit("audit.state seq invalide".to_owned()))?;
    if start_seq == 0 || !is_valid_sha256_hex(hash_s) {
        return Err(MaloError::Audit("audit.state invalide".to_owned()));
    }
    Ok((start_seq, hash_s.to_owned()))
}

fn write_segment_state(state_path: &Path, start_seq: u64, start_prev_hash: &str) -> Result<()> {
    write_atomic_nofollow(
        state_path,
        &format!("{start_seq} {start_prev_hash}\n"),
        false,
    )
}

/// Reads the last non-empty UTF-8 line in raw bytes (never splitting a multi-byte UTF-8 sequence
/// across the seek boundary) and widens the window if the final line exceeds 16 KiB.
fn read_last_audit_line(file: &mut std::fs::File, file_len: u64) -> Result<Option<String>> {
    if file_len == 0 {
        return Ok(None);
    }
    let mut window = TAIL_READ_BYTES;
    loop {
        let seek_start = file_len.saturating_sub(window);
        file.seek(SeekFrom::Start(seek_start))
            .map_err(|err| MaloError::io("seek fin audit", err))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|err| MaloError::io("lecture queue audit", err))?;

        let slice = if seek_start > 0 {
            if let Some(first_nl) = bytes.iter().position(|&b| b == b'\n') {
                bytes.get(first_nl.saturating_add(1)..).unwrap_or(&[])
            } else if window >= malo_core::audit::MAX_AUDIT_FILE_BYTES {
                return Err(MaloError::Audit(
                    "ligne d'audit anormalement longue sans retour à la ligne".to_owned(),
                ));
            } else {
                window = window.saturating_mul(2);
                continue;
            }
        } else {
            bytes.as_slice()
        };

        let last_line_bytes = slice
            .rsplit(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .find(|line| !line.iter().all(u8::is_ascii_whitespace));

        let Some(raw_line) = last_line_bytes else {
            if seek_start == 0 {
                return Ok(None);
            }
            window = window.saturating_mul(2);
            continue;
        };
        let line_str = std::str::from_utf8(raw_line)
            .map_err(|err| MaloError::Audit(format!("dernière ligne UTF-8 invalide : {err}")))?;
        return Ok(Some(line_str.trim().to_owned()));
    }
}

#[cfg(unix)]
fn check_audit_file_security(file: &std::fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .map_err(|err| MaloError::io("fstat audit", err))?;
    if !meta.file_type().is_file() {
        return Err(MaloError::Audit(format!(
            "{} doit être un fichier régulier",
            disp(path)
        )));
    }
    let euid = crate::current_euid();
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(MaloError::Audit(format!(
            "propriétaire invalide sur {}",
            disp(path)
        )));
    }
    if meta.nlink() != 1 || (meta.mode() & 0o077 != 0) {
        return Err(MaloError::Audit(format!(
            "permissions ou nlink invalides sur {} (mode {:o}, 0600 strict requis)",
            disp(path),
            meta.mode() & 0o777
        )));
    }
    Ok(())
}

/// Appends one hash-chained audit entry safely under `O_APPEND | O_NOFOLLOW | O_NONBLOCK`, mode
/// `0600`, exclusive lock (`flock` on Unix), `fsync`, O(1) tail lineage check against `anchor_path`,
/// and non-destructive rotation keeping `audit.state` valid across segments.
///
/// # Errors
/// Returns an error if security checks fail, truncation/divergence is detected against `anchor_path`,
/// or I/O fails.
pub fn append_audit_entry(
    audit_path: &Path,
    anchor_path: &Path,
    input: &AuditEventInput<'_>,
) -> Result<AuditEntry> {
    let state_path = audit_path.with_file_name("audit.state");
    append_audit_entry_with_limit(
        audit_path,
        &state_path,
        anchor_path,
        input,
        malo_core::audit::MAX_AUDIT_FILE_BYTES,
    )
}

/// Inner implementation parameterized by rotation byte limit so rotation is directly unit-testable.
///
/// # Errors
/// Returns an error on symlink/permission violation, anchor mismatch, or I/O error.
pub fn append_audit_entry_with_limit(
    audit_path: &Path,
    state_path: &Path,
    anchor_path: &Path,
    input: &AuditEventInput<'_>,
    max_bytes: u64,
) -> Result<AuditEntry> {
    let parent = audit_path
        .parent()
        .ok_or_else(|| MaloError::Audit("chemin audit sans dossier parent".to_owned()))?;
    ensure_private_dir(parent)?;
    let state_parent = state_path.parent();
    if let Some(sp) = state_parent
        && sp != parent
    {
        ensure_private_dir(sp)?;
    }
    if let Some(anchor_parent) = anchor_path.parent()
        && anchor_parent != parent
        && state_parent != Some(anchor_parent)
    {
        ensure_private_dir(anchor_parent)?;
    }

    #[cfg(unix)]
    let lock_file = {
        use std::os::unix::fs::OpenOptionsExt;
        let lock_path = parent.join(".audit.lock");
        let lf = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&lock_path)
            .map_err(|err| MaloError::io(format!("ouverture verrou {}", disp(&lock_path)), err))?;
        check_audit_file_security(&lf, &lock_path)?;
        lf
    };
    #[cfg(unix)]
    let _lock = FlockGuard::lock_exclusive(&lock_file)?;
    #[cfg(windows)]
    let lock_file = {
        let lock_path = parent.join(".audit.lock");
        let mut lopts = std::fs::OpenOptions::new();
        lopts.read(true).write(true).create(true).truncate(false);
        crate::windows::apply_open_reparse_flag(&mut lopts);
        let lf = lopts
            .open(&lock_path)
            .map_err(|err| MaloError::io(format!("ouverture verrou {}", disp(&lock_path)), err))?;
        crate::windows::verify_handle_regular_and_nlink1(&lf, &lock_path)?;
        lf
    };
    #[cfg(windows)]
    let _lock = WinLockGuard::lock_exclusive(&lock_file)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        crate::windows::apply_open_reparse_flag(&mut opts);
    }
    let mut file = opts
        .open(audit_path)
        .map_err(|err| MaloError::io(format!("ouverture audit {}", disp(audit_path)), err))?;
    #[cfg(unix)]
    check_audit_file_security(&file, audit_path)?;
    #[cfg(windows)]
    crate::windows::verify_handle_regular_and_nlink1(&file, audit_path)?;

    let meta = file
        .metadata()
        .map_err(|err| MaloError::io("fstat audit", err))?;
    if !meta.file_type().is_file() {
        return Err(MaloError::Audit(
            "le journal d'audit doit être un fichier régulier".to_owned(),
        ));
    }

    let (start_seq, start_prev_hash) = read_segment_state(state_path)?;
    let (next_seq, prev_hash) = resolve_next_audit_state(
        &mut file,
        meta.len(),
        state_path,
        anchor_path,
        start_seq,
        &start_prev_hash,
    )?;

    let existing_len = if meta.len() >= max_bytes && max_bytes > 0 {
        file = rotate_audit_segment(file, parent, audit_path, state_path, next_seq, &prev_hash)?;
        0
    } else {
        if !file_exists_strict(state_path)? {
            write_segment_state(state_path, start_seq, &start_prev_hash)?;
        }
        meta.len()
    };

    let entry = build_entry(next_seq, &prev_hash, input)?;
    write_audit_entry_line(&mut file, existing_len, &entry)?;

    write_atomic_nofollow(anchor_path, &format!("{}\n", entry.entry_hash), false)?;
    Ok(entry)
}

fn write_audit_entry_line(
    file: &mut std::fs::File,
    existing_len: u64,
    entry: &AuditEntry,
) -> Result<()> {
    let mut line = serialize_entry_jsonl(entry)?;
    if existing_len > 0 {
        file.seek(SeekFrom::Start(existing_len.saturating_sub(1)))
            .map_err(|err| MaloError::io("seek dernier octet audit", err))?;
        let mut last_byte = [0_u8; 1];
        file.read_exact(&mut last_byte)
            .map_err(|err| MaloError::io("lecture dernier octet audit", err))?;
        if last_byte != *b"\n" {
            line.insert(0, '\n');
        }
    }
    file.write_all(line.as_bytes())
        .map_err(|err| MaloError::io("écriture audit JSONL", err))?;
    file.sync_all()
        .map_err(|err| MaloError::io("fsync audit", err))
}

fn resolve_next_audit_state(
    file: &mut std::fs::File,
    file_len: u64,
    state_path: &Path,
    anchor_path: &Path,
    start_seq: u64,
    start_prev_hash: &str,
) -> Result<(u64, String)> {
    let state_exists = file_exists_strict(state_path)?;
    let anchor_opt = if file_exists_strict(anchor_path)? {
        let a = read_regular_bounded(anchor_path, 128)?;
        let trimmed = a.trim();
        if !is_valid_sha256_hex(trimmed) {
            return Err(MaloError::Audit("ancre audit.head invalide".to_owned()));
        }
        Some(trimmed.to_owned())
    } else if file_len > 0 || state_exists {
        return Err(MaloError::Audit(
            "ancre audit.head manquante alors que audit.jsonl/audit.state existe (altération ou troncature suspectée)"
                .to_owned(),
        ));
    } else {
        None
    };

    match read_last_audit_line(file, file_len)? {
        None => {
            if let Some(ref anchor) = anchor_opt
                && !ct_eq_hex(anchor, start_prev_hash)
            {
                return Err(MaloError::Audit(
                    "troncature détectée : audit.jsonl vide alors que audit.head existe".to_owned(),
                ));
            }
            Ok((start_seq, start_prev_hash.to_owned()))
        }
        Some(last_line) => {
            let last_entry = malo_core::audit::deserialize_entry_jsonl(&last_line)?;
            if let Some(ref anchor) = anchor_opt
                && !ct_eq_hex(&last_entry.entry_hash, anchor)
            {
                return Err(MaloError::Audit(
                    "divergence détectée entre audit.jsonl et audit.head (altération ou troncature)"
                        .to_owned(),
                ));
            }
            let next_seq = last_entry.seq.checked_add(1).ok_or_else(|| {
                MaloError::Audit("dépassement de séquence d'audit (maximum u64 atteint)".to_owned())
            })?;
            Ok((next_seq, last_entry.entry_hash))
        }
    }
}

fn rotate_audit_segment(
    file: std::fs::File,
    parent: &Path,
    audit_path: &Path,
    state_path: &Path,
    next_seq: u64,
    prev_hash: &str,
) -> Result<std::fs::File> {
    let rotate_seq = next_seq.saturating_sub(1);
    let ts = malo_core::time::now_epoch_secs();
    let archived = parent.join(format!("audit.{ts}.{rotate_seq}.jsonl"));
    if std::fs::symlink_metadata(&archived).is_ok() {
        return Err(MaloError::Audit(format!(
            "archive déjà existante (refus d'écraser) : {}",
            disp(&archived)
        )));
    }
    drop(file);
    std::fs::rename(audit_path, &archived)
        .map_err(|err| MaloError::io("rotation archive audit", err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)
            .map_err(|err| MaloError::io("open parent nofollow après rotation", err))?;
        dir.sync_all()
            .map_err(|err| MaloError::io("fsync parent après rotation", err))?;
    }
    write_segment_state(state_path, next_seq, prev_hash)?;

    let mut fresh_opts = std::fs::OpenOptions::new();
    fresh_opts.write(true).create_new(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fresh_opts
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        crate::windows::apply_open_reparse_flag(&mut fresh_opts);
    }
    let reopened = fresh_opts
        .open(audit_path)
        .map_err(|err| MaloError::io("réouverture audit après rotation", err))?;
    #[cfg(windows)]
    crate::windows::verify_handle_regular_and_nlink1(&reopened, audit_path)?;
    Ok(reopened)
}

const MAX_AUDIT_LOCK_RETRIES: usize = 8;

fn open_existing_audit_lock_for_verify(lock_path: &Path) -> Result<Option<std::fs::File>> {
    let mut lopts = std::fs::OpenOptions::new();
    lopts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lopts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        lopts.write(true);
        crate::windows::apply_open_reparse_flag(&mut lopts);
    }
    let lf = match lopts.open(lock_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MaloError::io(
                format!("ouverture verrou {}", disp(lock_path)),
                err,
            ));
        }
    };
    #[cfg(unix)]
    check_audit_file_security(&lf, lock_path)?;
    #[cfg(windows)]
    crate::windows::verify_handle_regular_and_nlink1(&lf, lock_path)?;
    Ok(Some(lf))
}

/// Verifies the active audit segment using `audit.state` (rotation-aware) and `audit.head`.
///
/// Acquires the sibling `.audit.lock` (shared lock on Unix, exclusive on Windows) when present
/// and retries if a concurrent writer creates `.audit.lock` during an unlocked initial read,
/// preventing torn snapshots across `audit.state`, `audit.jsonl`, and `audit.head`.
///
/// # Errors
/// Returns an error if files cannot be read safely.
pub fn verify_audit_files(
    audit_path: &Path,
    state_path: &Path,
    anchor_path: &Path,
) -> Result<AuditVerifyReport> {
    let lock_path = audit_path.parent().map(|parent| parent.join(".audit.lock"));
    for _ in 0..MAX_AUDIT_LOCK_RETRIES {
        let lock_file = match lock_path.as_deref() {
            Some(path) => open_existing_audit_lock_for_verify(path)?,
            None => None,
        };
        #[cfg(unix)]
        let _lock = match lock_file.as_ref() {
            Some(lf) => Some(FlockGuard::lock_shared(lf)?),
            None => None,
        };
        #[cfg(windows)]
        let _lock = match lock_file.as_ref() {
            Some(lf) => Some(WinLockGuard::lock_exclusive(lf)?),
            None => None,
        };

        let report = verify_audit_files_unlocked(audit_path, state_path, anchor_path)?;

        // If `.audit.lock` did not exist before reading, a concurrent writer may have created it
        // and modified the audit files mid-read. Retry so the next pass synchronizes on the lock.
        if lock_file.is_none()
            && let Some(path) = lock_path.as_deref()
            && file_exists_strict(path)?
        {
            continue;
        }
        return Ok(report);
    }
    Err(MaloError::Audit(
        "impossible d'obtenir un instantané cohérent du journal d'audit".to_owned(),
    ))
}

fn verify_audit_files_unlocked(
    audit_path: &Path,
    state_path: &Path,
    anchor_path: &Path,
) -> Result<AuditVerifyReport> {
    let (start_seq, start_prev_hash) = read_segment_state(state_path)?;
    let content = if file_exists_strict(audit_path)? {
        read_regular_bounded(
            audit_path,
            malo_core::audit::MAX_AUDIT_FILE_BYTES.saturating_mul(2),
        )?
    } else {
        String::new()
    };
    let mut report = verify_jsonl_from(&content, start_seq, &start_prev_hash);
    if report.ok {
        let state_exists = file_exists_strict(state_path)?;
        if file_exists_strict(anchor_path)? {
            let anchor = read_regular_bounded(anchor_path, 128)?;
            let trimmed = anchor.trim();
            if !ct_eq_hex(&report.head_hash, trimmed) {
                report.ok = false;
                report.reason = Some(
                    "tête de chaîne divergente de audit.head (troncature ou altération)".to_owned(),
                );
            }
        } else if !content.trim().is_empty() || state_exists {
            report.ok = false;
            report.reason = Some(
                "ancre audit.head manquante alors que le journal d'audit existe (altération ou troncature suspectée)"
                    .to_owned(),
            );
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn ev(detail: &str) -> AuditEventInput<'_> {
        AuditEventInput {
            category: AuditCategory::Guard,
            action: "read",
            decision: AuditDecision::Deny,
            target: "/vault/.env",
            actor: "pid:99",
            risk: AuditRisk::High,
            detail,
        }
    }

    #[test]
    fn atomic_write_audit_rotation_and_truncation_detection() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let cfg_path = tmp.path().join("sample.toml");
        write_atomic_nofollow(&cfg_path, "schema_version = 1\n", false)?;
        assert_eq!(
            read_regular_bounded(&cfg_path, 1_024)?,
            "schema_version = 1\n"
        );
        assert!(read_regular_bounded(&cfg_path, 4).is_err());

        let dir = tmp.path().join("audit");
        let audit_path = dir.join("audit.jsonl");
        let state_path = dir.join("audit.state");
        let anchor_path = dir.join("audit.head");

        // Tiny limit forces immediate rotation before e2 and e3!
        let e1 =
            append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("one"), 50)?;
        let e2 =
            append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("two"), 50)?;
        let e3 = append_audit_entry_with_limit(
            &audit_path,
            &state_path,
            &anchor_path,
            &ev("three"),
            10_000,
        )?;
        assert_eq!((e1.seq, e2.seq, e3.seq), (1, 2, 3));
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(e3.prev_hash, e2.entry_hash);

        let report = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
        assert!(report.ok);
        assert_eq!(report.head_hash, e3.entry_hash);

        // Truncating audit.jsonl while audit.head exists must FAIL CLOSED on next append!
        std::fs::write(&audit_path, "")?;
        assert!(append_audit_entry(&audit_path, &anchor_path, &ev("tamper")).is_err());

        // Deleting audit.head while audit.jsonl / audit.state exist must FAIL CLOSED on both verify and append!
        let dir2 = tmp.path().join("audit_missing_head");
        let a2 = dir2.join("audit.jsonl");
        let s2 = dir2.join("audit.state");
        let h2 = dir2.join("audit.head");
        let _ = append_audit_entry(&a2, &h2, &ev("one"))?;
        let _ = append_audit_entry(&a2, &h2, &ev("two"))?;
        std::fs::remove_file(&h2)?;
        let rep2 = verify_audit_files(&a2, &s2, &h2)?;
        assert!(!rep2.ok);
        assert!(append_audit_entry(&a2, &h2, &ev("three")).is_err());
        Ok(())
    }

    #[test]
    fn tail_reader_handles_multibyte_utf8_past_16kib_boundary() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("audit_utf8");
        let audit_path = dir.join("audit.jsonl");
        let state_path = dir.join("audit.state");
        let anchor_path = dir.join("audit.head");

        // Write > 18 KiB of accented French details to cross the 16_384-byte seek boundary.
        let mut last_seq = 0_u64;
        let long_detail = "éàç—vérification sécurité déterministe ".repeat(6);
        for _ in 0..85 {
            let e = append_audit_entry(&audit_path, &anchor_path, &ev(&long_detail))?;
            last_seq = e.seq;
        }
        assert!(std::fs::metadata(&audit_path)?.len() > 16_384);
        assert_eq!(last_seq, 85);
        assert!(verify_audit_files(&audit_path, &state_path, &anchor_path)?.ok);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn enforces_0700_0600_rejects_symlinks_and_non_socket() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir()?;
        let priv_dir = tmp.path().join("priv");
        ensure_private_dir(&priv_dir)?;
        let mode = std::fs::symlink_metadata(&priv_dir)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let open_dir = tmp.path().join("world");
        std::fs::create_dir(&open_dir)?;
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777))?;
        assert!(validate_secure_dir(&open_dir).is_err());

        let reg = priv_dir.join("regular");
        std::fs::write(&reg, "x")?;
        assert!(bind_unix_socket_0600(&reg).is_err());

        let sock = priv_dir.join("malo.sock");
        let _listener = bind_unix_socket_0600(&sock)?;
        let sock_mode = std::fs::symlink_metadata(&sock)?.permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);

        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&reg, &link)?;
        assert!(read_regular_bounded(&link, 1_024).is_err());
        assert!(write_atomic_nofollow(&link, "overwrite", false).is_err());
        Ok(())
    }
}
