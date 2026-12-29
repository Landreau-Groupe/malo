//! Stockage sécurisé du coffre chiffré (`vault.enc.json` + clé CSPRNG `vault.key` en `0600`),
//! verrouillage exclusif `.vault.lock`, ouverture `O_NOFOLLOW` + `fstat` anti-TOCTOU,
//! et lecture sans écho sur terminal (`termios` RAII vérifié sur Unix, fail-closed hors Unix).

use std::io::Read;
use std::path::Path;

use malo_core::error::{MaloError, Result};
use malo_core::hex::{decode_hex, encode_lower};
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_core::vault::{MAX_SECRET_VALUE_BYTES, MAX_VAULT_FILE_BYTES, VaultFile};
use zeroize::Zeroizing;

use crate::fs_safe::{ensure_private_dir, write_atomic_nofollow};

fn disp(path: &Path) -> String {
    strip_unsafe_display_chars(&path.display().to_string())
}

#[cfg(unix)]
fn check_open_fd_strict_0600(file: &std::fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .map_err(|err| MaloError::io(format!("fstat {}", disp(path)), err))?;
    if !meta.file_type().is_file() {
        return Err(MaloError::Vault(format!(
            "{} doit être un fichier régulier",
            disp(path)
        )));
    }
    let euid = crate::current_euid();
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(MaloError::Vault(format!(
            "propriétaire non autorisé sur {} (uid={})",
            disp(path),
            meta.uid()
        )));
    }
    if meta.nlink() != 1 {
        return Err(MaloError::Vault(format!(
            "lien physique multiple (nlink={}) refusé sur {}",
            meta.nlink(),
            disp(path)
        )));
    }
    if meta.mode() & 0o7177 != 0 {
        return Err(MaloError::Vault(format!(
            "permissions trop larges ou spéciales sur {} (mode {:o}, 0600 strict requis)",
            disp(path),
            meta.mode() & 0o7777
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn check_open_fd_strict_0600(file: &std::fs::File, path: &Path) -> Result<()> {
    crate::windows::verify_handle_regular_and_nlink1(file, path)
}

#[cfg(not(any(unix, windows)))]
fn check_open_fd_strict_0600(file: &std::fs::File, path: &Path) -> Result<()> {
    let meta = file
        .metadata()
        .map_err(|err| MaloError::io(format!("stat {}", disp(path)), err))?;
    if !meta.file_type().is_file() {
        return Err(MaloError::Vault(format!(
            "{} doit être un fichier régulier",
            disp(path)
        )));
    }
    crate::fs_safe::validate_secure_regular_file(path)
}

fn open_nofollow_readonly(path: &Path) -> std::io::Result<std::fs::File> {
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
    opts.open(path)
}

fn read_strict_0600_bytes(path: &Path, max_bytes: u64) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let file = match open_nofollow_readonly(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(MaloError::SymlinkRejected(path.to_path_buf()));
        }
        Err(err) => return Err(MaloError::io(format!("ouverture {}", disp(path)), err)),
    };
    check_open_fd_strict_0600(&file, path)?;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| MaloError::io(format!("lecture {}", disp(path)), err))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(MaloError::Vault(format!(
            "fichier {} trop volumineux (> {max_bytes} octets)",
            disp(path)
        )));
    }
    Ok(Some(buf))
}

fn decode_vault_key_bytes(raw_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| MaloError::Vault("fichier vault.key non UTF-8".to_owned()))?;
    let decoded = Zeroizing::new(
        decode_hex(text.trim())
            .filter(|b| b.len() == 32)
            .ok_or_else(|| {
                MaloError::Vault("fichier vault.key corrompu (64 hex attendus)".to_owned())
            })?,
    );
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn create_vault_key_exclusive(key_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let parent = key_path
        .parent()
        .ok_or_else(|| MaloError::Vault("chemin vault.key sans dossier parent".to_owned()))?;
    ensure_private_dir(parent)?;

    // Serialize key creation on a dedicated lockfile (separate from `.vault.lock` to prevent
    // nested-flock deadlocks) so concurrent callers NEVER observe a half-written 0-byte key.
    let _key_lock = lock_named_in_dir(parent, ".vault.key.lock")?;

    if let Some(bytes) = read_strict_0600_bytes(key_path, 128)? {
        return decode_vault_key_bytes(&bytes);
    }

    let raw_key = Zeroizing::new(crate::generate_random_bytes::<32>()?);
    let hex_only = Zeroizing::new(encode_lower(raw_key.as_slice()));
    let mut hex_line = Zeroizing::new(String::with_capacity(65));
    hex_line.push_str(&hex_only);
    hex_line.push('\n');
    write_atomic_nofollow(key_path, &hex_line, false)?;
    Ok(raw_key)
}

/// Loads the 256-bit CSPRNG vault key from `key_path` (`O_NOFOLLOW` + `fstat` strict `0600`,
/// `nlink == 1`), or creates it atomically via `create_new(true)` (never overwriting an existing key
/// on concurrent creation). Fails closed on any symlink, permission leak, or corruption.
///
/// # Errors
/// Returns an error if validation, CSPRNG, I/O, or hex decoding fails.
pub fn load_or_create_vault_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if let Some(bytes) = read_strict_0600_bytes(key_path, 128)? {
        return decode_vault_key_bytes(&bytes);
    }
    create_vault_key_exclusive(key_path)
}

/// Loads the existing 256-bit CSPRNG vault key from `key_path` (`O_NOFOLLOW` + `fstat` strict
/// `0600`, `nlink == 1`) without ever creating a new key file. Fails closed if missing, a symlink,
/// wide-perm, wrong owner/`nlink`, or corrupted.
///
/// # Errors
/// Returns an error if missing, symlink, bad permissions/`nlink`/owner, I/O error, or invalid
/// 64-hex format.
pub fn load_existing_vault_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = read_strict_0600_bytes(key_path, 128)?
        .ok_or_else(|| MaloError::Vault("fichier vault.key absent".to_owned()))?;
    decode_vault_key_bytes(&bytes)
}

/// Validates an existing `vault.key` without ever creating it or returning its bytes (`malo doctor`).
///
/// # Errors
/// Returns an error if missing, symlink, bad permissions/`nlink`/owner, or invalid 64-hex format.
pub fn validate_existing_vault_key_strict(key_path: &Path) -> Result<()> {
    let _key = load_existing_vault_key(key_path)?;
    Ok(())
}

/// Loads `vault.enc.json` strictly via `O_NOFOLLOW` + `fstat` (`0600`, `nlink == 1`, owner check).
/// Only `NotFound` returns an empty vault; symlink, bad perms, or invalid JSON fails closed.
///
/// # Errors
/// Returns an error if security checks, I/O, or schema validation fail.
pub fn load_vault_strict(vault_path: &Path) -> Result<VaultFile> {
    let Some(bytes) = read_strict_0600_bytes(vault_path, MAX_VAULT_FILE_BYTES)? else {
        return Ok(VaultFile::default());
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| MaloError::Vault("fichier vault.enc.json non UTF-8".to_owned()))?;
    VaultFile::from_json_str(text)
}

/// Persists `vault.enc.json` atomically (`0600`, `O_NOFOLLOW`, `fsync` file + parent).
///
/// # Errors
/// Returns an error if serialization, size validation (`MAX_VAULT_FILE_BYTES`), or atomic write fails.
pub fn save_vault_atomic(vault_path: &Path, vault: &VaultFile) -> Result<()> {
    let json = vault.to_json_string()?;
    if u64::try_from(json.len()).unwrap_or(u64::MAX) > MAX_VAULT_FILE_BYTES {
        return Err(MaloError::Vault(format!(
            "fichier {} trop volumineux (> {MAX_VAULT_FILE_BYTES} octets)",
            disp(vault_path)
        )));
    }
    if let Some(parent) = vault_path.parent() {
        ensure_private_dir(parent)?;
    }
    write_atomic_nofollow(vault_path, &json, false)
}

/// Exclusive lock guard on `.vault.lock` preventing lost updates across concurrent CLI / GUI calls.
pub struct VaultLock {
    #[cfg(any(unix, windows))]
    file: std::fs::File,
}

#[cfg(unix)]
impl Drop for VaultLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `self.file` is open and exclusively locked by this guard.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(windows)]
impl Drop for VaultLock {
    fn drop(&mut self) {
        crate::windows::unlock_file_exclusive(&self.file);
    }
}

/// Acquires an exclusive advisory lock on `.vault.lock` adjacent to `vault_path`.
///
/// # Errors
/// Returns an error if directory hardening, lockfile security checks, or `flock` fail.
pub fn lock_vault(vault_path: &Path) -> Result<VaultLock> {
    let parent = vault_path
        .parent()
        .ok_or_else(|| MaloError::Vault("chemin coffre sans dossier parent".to_owned()))?;
    ensure_private_dir(parent)?;
    lock_named_in_dir(parent, ".vault.lock")
}

fn lock_named_in_dir(parent: &Path, lock_name: &str) -> Result<VaultLock> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let lock_path = parent.join(lock_name);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .map_err(|err| MaloError::io(format!("ouverture {lock_name}"), err))?;
        check_open_fd_strict_0600(&file, &lock_path)?;
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: `file` is a valid open descriptor owned by this function.
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                return Ok(VaultLock { file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(MaloError::io(format!("flock LOCK_EX {lock_name}"), err));
            }
        }
    }

    #[cfg(windows)]
    {
        let lock_path = parent.join(lock_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        crate::windows::apply_open_reparse_flag(&mut opts);
        let file = opts
            .open(&lock_path)
            .map_err(|err| MaloError::io(format!("ouverture {lock_name}"), err))?;
        crate::windows::verify_handle_regular_and_nlink1(&file, &lock_path)?;
        crate::windows::lock_file_exclusive(&file)?;
        Ok(VaultLock { file })
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (parent, lock_name);
        Ok(VaultLock {})
    }
}

/// Reloads `vault.enc.json` under exclusive `.vault.lock`, executes `mutate`, and persists
/// atomically if `mutate` returns `Ok((value, true))`. Prevents concurrent lost updates.
///
/// # Errors
/// Returns an error if locking, loading, mutation, or atomic persistence fails.
pub fn mutate_vault_locked<T, F>(vault_path: &Path, mutate: F) -> Result<T>
where
    F: FnOnce(&mut VaultFile) -> Result<(T, bool)>,
{
    let _lock = lock_vault(vault_path)?;
    let mut vault = load_vault_strict(vault_path)?;
    let (res, dirty) = mutate(&mut vault)?;
    if dirty {
        save_vault_atomic(vault_path, &vault)?;
    }
    Ok(res)
}

#[cfg(unix)]
struct TermiosEchoGuard {
    fd: std::os::fd::RawFd,
    orig: libc::termios,
}

#[cfg(unix)]
impl TermiosEchoGuard {
    fn disable_echo(fd: std::os::fd::RawFd) -> Result<Self> {
        let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is stdin (0); `orig` is valid aligned out-pointer.
        if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } != 0 {
            return Err(MaloError::Vault(
                "impossible de masquer l'écho terminal (stdin non-TTY) ; utilisez `malo vault request --name <nom> -m \"<pourquoi>\"`, `malo gui`, ou `--from-stdin` (tube humain uniquement)"
                    .to_owned(),
            ));
        }
        // SAFETY: `tcgetattr` succeeded and fully initialized `orig`.
        let orig = unsafe { orig.assume_init() };
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        // SAFETY: `no_echo` is a valid modified `termios` struct applied to `fd`.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const no_echo) } != 0 {
            return Err(MaloError::Vault(
                "échec de désactivation de l'écho terminal ; utilisez --from-stdin".to_owned(),
            ));
        }
        // Verify that ECHO is actually cleared before reading any secret bytes!
        let mut verify = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is stdin (0) and `verify` is a valid aligned out-pointer.
        let verify_rc = unsafe { libc::tcgetattr(fd, verify.as_mut_ptr()) };
        let ok = if verify_rc == 0 {
            // SAFETY: `tcgetattr` returned 0, guaranteeing `verify` is fully initialized.
            let verified = unsafe { verify.assume_init() };
            (verified.c_lflag & libc::ECHO) == 0
        } else {
            false
        };
        if !ok {
            // SAFETY: restore original termios before failing closed.
            unsafe {
                let _ = libc::tcsetattr(fd, libc::TCSANOW, &raw const orig);
            }
            return Err(MaloError::Vault(
                "vérification de masquage terminal échouée (fail-closed) ; utilisez --from-stdin"
                    .to_owned(),
            ));
        }
        Ok(Self { fd, orig })
    }
}

#[cfg(unix)]
impl Drop for TermiosEchoGuard {
    fn drop(&mut self) {
        // SAFETY: restores the exact `termios` state captured in `disable_echo`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.orig);
        }
    }
}

/// Reads a single secret line from `stdin` without an unzeroized intermediate `BufReader`.
/// When `from_pipe == false`, strictly requires verified terminal echo suppression (fail-closed
/// if stdin is not a TTY on Unix, or on non-Unix platforms where `--from-stdin` / `malo vault request`
/// / `malo gui` should be used instead).
///
/// # Errors
/// Returns an error if echo cannot be suppressed, reading fails, size exceeds 16 KiB, or empty.
pub fn read_secret_from_stdin(from_pipe: bool) -> Result<Zeroizing<String>> {
    #[cfg(unix)]
    let _echo_guard = if from_pipe {
        None
    } else {
        Some(TermiosEchoGuard::disable_echo(libc::STDIN_FILENO)?)
    };
    #[cfg(windows)]
    let _echo_guard = if from_pipe {
        None
    } else {
        Some(crate::windows::ConsoleEchoGuard::disable_echo()?)
    };
    #[cfg(not(any(unix, windows)))]
    if !from_pipe {
        return Err(MaloError::Vault(
            "saisie terminal masquée non prise en charge sur cette plateforme ; utilisez --from-stdin, `malo vault request` ou `malo gui`".to_owned(),
        ));
    }

    let cap = MAX_SECRET_VALUE_BYTES.saturating_add(2);
    // Pre-allocate full capacity so plaintext bytes are never copied across heap reallocations.
    let mut raw = Zeroizing::new(Vec::with_capacity(cap));
    let mut byte = Zeroizing::new([0_u8; 1]);

    #[cfg(unix)]
    {
        loop {
            // SAFETY: reads 1 byte directly from `STDIN_FILENO` into `byte` without any
            // hidden `std::io::stdin().lock()` 8 KiB BufReader leaving plaintext in heap memory.
            let n = unsafe {
                libc::read(
                    libc::STDIN_FILENO,
                    byte.as_mut_ptr().cast::<libc::c_void>(),
                    1,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(MaloError::io("lecture secret stdin", err));
            }
            if n == 0 || (!from_pipe && byte.as_slice() == b"\n") {
                break;
            }
            if raw.len() >= cap {
                return Err(MaloError::Vault(format!(
                    "valeur de secret trop volumineuse (> {MAX_SECRET_VALUE_BYTES} octets)"
                )));
            }
            raw.extend_from_slice(byte.as_slice());
        }
    }
    #[cfg(windows)]
    {
        while let Some(slot) = byte.get_mut(0) {
            let n = crate::windows::read_stdin_byte_unbuffered(slot)?;
            if n == 0 || (!from_pipe && byte.as_slice() == b"\n") {
                break;
            }
            if raw.len() >= cap {
                return Err(MaloError::Vault(format!(
                    "valeur de secret trop volumineuse (> {MAX_SECRET_VALUE_BYTES} octets)"
                )));
            }
            raw.extend_from_slice(byte.as_slice());
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let stdin = std::io::stdin();
        let mut handle = stdin.lock();
        loop {
            let n = handle
                .read(&mut *byte)
                .map_err(|err| MaloError::io("lecture secret stdin", err))?;
            if n == 0 || (!from_pipe && byte.as_slice() == b"\n") {
                break;
            }
            if raw.len() >= cap {
                return Err(MaloError::Vault(format!(
                    "valeur de secret trop volumineuse (> {MAX_SECRET_VALUE_BYTES} octets)"
                )));
            }
            raw.extend_from_slice(byte.as_slice());
        }
    }

    if raw.last() == Some(&b'\n') {
        let _ = raw.pop();
    }
    if raw.last() == Some(&b'\r') {
        let _ = raw.pop();
    }
    // Validate UTF-8 in place so `raw` stays inside `Zeroizing` even on UTF-8 errors.
    let valid_str = std::str::from_utf8(&raw)
        .map_err(|_| MaloError::Vault("valeur de secret non UTF-8".to_owned()))?;
    let line = Zeroizing::new(valid_str.to_owned());
    malo_core::vault::validate_secret_value(&line)?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use malo_core::vault::SecretKind;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn creates_0600_key_encrypts_reloads_and_rejects_symlink_or_wide_perms() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("vault_dir");
        let key_path = dir.join("vault.key");
        let vault_path = dir.join("vault.enc.json");

        let key1 = load_or_create_vault_key(&key_path)?;
        let key2 = load_or_create_vault_key(&key_path)?;
        assert_eq!(*key1, *key2);
        validate_existing_vault_key_strict(&key_path)?;

        let nonce = crate::generate_random_bytes::<12>()?;
        mutate_vault_locked(&vault_path, |vault| {
            vault.upsert_secret(
                &key1,
                &nonce,
                "stripe-dev",
                SecretKind::ApiKey,
                None,
                "Clé test",
                "sk_test_synthetic_00001",
            )?;
            Ok(((), true))
        })?;

        let reloaded = load_vault_strict(&vault_path)?;
        assert_eq!(
            reloaded.get_decrypted(&key2, "stripe-dev")?.as_str(),
            "sk_test_synthetic_00001"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::symlink_metadata(&key_path)?.permissions().mode() & 0o777,
                0o600
            );
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))?;
            assert!(load_or_create_vault_key(&key_path).is_err());
            assert!(validate_existing_vault_key_strict(&key_path).is_err());

            let link = tmp.path().join("link.enc.json");
            std::os::unix::fs::symlink(&vault_path, &link)?;
            assert!(load_vault_strict(&link).is_err());
        }
        Ok(())
    }
}
