use std::path::{Path, PathBuf};

use crate::error::{MaloError, Result};
use crate::sanitize::strip_unsafe_display_chars;

pub const MAX_PATH_BYTES: usize = 4_096;
const MAX_SYMLOOPS: usize = 40;

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Target-OS aware matching mode for case sensitivity and path normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsPathFlavor {
    Linux,
    MacOs,
    Windows,
}

impl OsPathFlavor {
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }

    #[must_use]
    pub const fn is_case_insensitive(self) -> bool {
        matches!(self, Self::Windows | Self::MacOs)
    }
}

fn safe_display(raw: &str) -> String {
    strip_unsafe_display_chars(raw)
}

/// Validates basic lexical invariants on a raw UTF-8 path string (fail-closed).
///
/// # Errors
/// Returns `MaloError::InvalidPath` on empty/oversized paths, NUL bytes, or unsafe Windows syntax.
pub fn validate_path_str(raw: &str, flavor: OsPathFlavor) -> Result<()> {
    if raw.is_empty() {
        return Err(MaloError::InvalidPath {
            path: String::new(),
            reason: "chemin vide".to_owned(),
        });
    }
    if raw.len() > MAX_PATH_BYTES {
        return Err(MaloError::InvalidPath {
            path: "<trop long>".to_owned(),
            reason: format!("longueur > {MAX_PATH_BYTES} octets"),
        });
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(MaloError::InvalidPath {
            path: "<octet NUL>".to_owned(),
            reason: "octet NUL interdit".to_owned(),
        });
    }
    if flavor == OsPathFlavor::Windows {
        validate_windows_path(raw)?;
    }
    Ok(())
}

fn validate_windows_path(raw: &str) -> Result<()> {
    let slash_norm = raw.replace('\\', "/");
    let lower = slash_norm.to_ascii_lowercase();

    if lower.starts_with("//?/unc/")
        || lower.starts_with("//./")
        || lower.starts_with("//?/globalroot/")
        || lower.starts_with("//?/global/")
        || lower.starts_with("//?/volume{")
    {
        return Err(MaloError::InvalidPath {
            path: safe_display(raw),
            reason: "préfixe Windows UNC/device/GLOBALROOT/Volume ambigu refusé".to_owned(),
        });
    }
    if slash_norm.starts_with("//") && !lower.starts_with("//?/") {
        return Err(MaloError::InvalidPath {
            path: safe_display(raw),
            reason: "chemin UNC réseau Windows refusé".to_owned(),
        });
    }

    let after_verbatim = if let Some(rest) = slash_norm.strip_prefix("//?/") {
        if strip_windows_drive(rest).is_none() {
            return Err(MaloError::InvalidPath {
                path: safe_display(raw),
                reason: "préfixe verbatim Windows sans lettre de lecteur refusé".to_owned(),
            });
        }
        rest
    } else {
        &slash_norm
    };
    // Reject drive-relative syntax like `C:secret.env` (must be `C:/...` or bare `C:`).
    let after_drive = if let Some(rest) = strip_windows_drive(after_verbatim) {
        if !rest.is_empty() && !rest.starts_with('/') {
            return Err(MaloError::InvalidPath {
                path: safe_display(raw),
                reason: "chemin Windows relatif au lecteur (ex. C:fichier) refusé".to_owned(),
            });
        }
        rest
    } else {
        after_verbatim
    };

    if after_drive.contains(':') {
        return Err(MaloError::InvalidPath {
            path: safe_display(raw),
            reason: "flux NTFS alternatif (ADS ':') refusé".to_owned(),
        });
    }

    for segment in after_drive.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            continue;
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(MaloError::InvalidPath {
                path: safe_display(raw),
                reason: "segment Windows terminé par point ou espace refusé".to_owned(),
            });
        }
        if is_windows_reserved_device(segment) {
            return Err(MaloError::InvalidPath {
                path: safe_display(raw),
                reason: "nom de périphérique Windows réservé refusé".to_owned(),
            });
        }
    }
    Ok(())
}

fn is_windows_reserved_device(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ');
    WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|dev| stem.eq_ignore_ascii_case(dev))
}

fn strip_windows_drive(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        s.get(2..)
    } else {
        None
    }
}

/// Returns true iff `raw` is absolute under `flavor` (independent of host OS).
#[must_use]
pub fn is_absolute_for_flavor(raw: &str, flavor: OsPathFlavor) -> bool {
    match flavor {
        OsPathFlavor::Linux | OsPathFlavor::MacOs => raw.starts_with('/'),
        OsPathFlavor::Windows => {
            let norm = raw.replace('\\', "/");
            let rest = norm.strip_prefix("//?/").unwrap_or(&norm);
            strip_windows_drive(rest).is_some_and(|after| after.starts_with('/'))
        }
    }
}

/// Validates a `Path` as strict UTF-8 and checks lexical invariants (fail-closed on non-UTF-8).
///
/// # Errors
/// Returns `MaloError::InvalidPath` on non-UTF-8 paths or invalid syntax.
pub fn path_to_strict_utf8(path: &Path, flavor: OsPathFlavor) -> Result<String> {
    let raw = path.to_str().ok_or_else(|| MaloError::InvalidPath {
        path: "<non-UTF-8>".to_owned(),
        reason: "chemin non UTF-8 refusé (fail-closed)".to_owned(),
    })?;
    validate_path_str(raw, flavor)?;
    Ok(raw.to_owned())
}

/// Resolves a relative path strictly against `base_dir` (never CWD), respecting `flavor`.
///
/// # Errors
/// Returns `MaloError::InvalidPath` if `raw` fails lexical validation.
pub fn resolve_relative_to(base_dir: &Path, raw: &str, flavor: OsPathFlavor) -> Result<PathBuf> {
    validate_path_str(raw, flavor)?;
    if is_absolute_for_flavor(raw, flavor) {
        Ok(PathBuf::from(raw))
    } else {
        Ok(base_dir.join(raw))
    }
}

/// Lexically collapses `.` and `..` for a normalized slash-separated path string under `flavor`.
/// Preserves root `/` and Windows drive root `C:/`.
#[must_use]
pub fn lexical_normalize_str(raw: &str, flavor: OsPathFlavor) -> String {
    let slash_raw = if flavor == OsPathFlavor::Windows {
        let s = raw.replace('\\', "/");
        s.strip_prefix("//?/").unwrap_or(&s).to_owned()
    } else {
        raw.to_owned()
    };

    let (prefix, is_abs, body) = if flavor == OsPathFlavor::Windows
        && let Some(after) = strip_windows_drive(&slash_raw)
    {
        let drive = slash_raw.get(..2).unwrap_or("");
        (
            drive.to_owned(),
            after.starts_with('/'),
            after.trim_start_matches('/'),
        )
    } else if let Some(after) = slash_raw.strip_prefix('/') {
        (String::new(), true, after)
    } else {
        (String::new(), false, slash_raw.as_str())
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in body.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = stack.last() {
                if last == ".." {
                    stack.push("..");
                } else {
                    let _ = stack.pop();
                }
            } else if !is_abs {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }

    let joined = stack.join("/");
    if is_abs {
        if joined.is_empty() {
            format!("{prefix}/")
        } else {
            format!("{prefix}/{joined}")
        }
    } else if joined.is_empty() {
        if prefix.is_empty() {
            ".".to_owned()
        } else {
            format!("{prefix}/")
        }
    } else {
        format!("{prefix}{joined}")
    }
}

fn strip_windows_verbatim_prefix(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    if let Some(rest) = slash.strip_prefix("//?/") {
        rest.to_owned()
    } else {
        slash
    }
}

fn reset_resolved_for_symlink_target(
    resolved: &mut PathBuf,
    target_str: &str,
    flavor: OsPathFlavor,
) {
    if is_absolute_for_flavor(target_str, flavor) {
        resolved.clear();
        if flavor == OsPathFlavor::Windows {
            let t_clean = strip_windows_verbatim_prefix(target_str);
            if let Some(drive) = t_clean.get(..3) {
                resolved.push(drive);
            }
        } else {
            resolved.push("/");
        }
    } else if flavor == OsPathFlavor::Windows
        && (target_str.starts_with('\\') || target_str.starts_with('/'))
        && let Some(cur_str) = resolved
            .to_str()
            .and_then(|s| s.get(..3))
            .map(str::to_owned)
    {
        resolved.clear();
        resolved.push(cur_str);
    }
}

#[cfg(windows)]
fn expand_windows_short_names_best_effort(resolved: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(resolved) {
        return real;
    }
    // Walk up to the longest existing ancestor so 8.3 short names (e.g. `MYSECR~1`) are expanded
    // even when creating a new file or pointing at a non-existent leaf.
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = resolved.to_path_buf();
    while let Some(name) = cur.file_name().map(std::ffi::OsStr::to_os_string) {
        if !cur.pop() {
            break;
        }
        suffix.push(name);
        if let Ok(real_prefix) = std::fs::canonicalize(&cur) {
            let mut out = real_prefix;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
    }
    resolved.to_path_buf()
}

/// Resolves `path` component-by-component from the root, following **every** existing and dangling
/// symlink BEFORE collapsing `..`, preventing `<symlink>/../secret` and dangling-symlink bypasses.
/// Fails closed on `EACCES` / non-`NotFound` metadata errors so unreadable symlink parents cannot bypass rules.
///
/// # Errors
/// Returns `MaloError::InvalidPath` on non-UTF-8 paths, invalid Windows syntax, `EACCES`, or symlink loops.
pub fn canonicalize_best_effort(path: &Path, flavor: OsPathFlavor) -> Result<PathBuf> {
    let raw = path_to_strict_utf8(path, flavor)?;
    let cleaned = if flavor == OsPathFlavor::Windows {
        strip_windows_verbatim_prefix(&raw)
    } else {
        raw
    };

    // On non-matching host OS (e.g. unit testing Windows paths on Linux), normalize lexically.
    if flavor != OsPathFlavor::current() {
        return Ok(PathBuf::from(lexical_normalize_str(&cleaned, flavor)));
    }

    let initial_parts: Vec<String> = split_pending_components(&cleaned, flavor);
    let mut resolved = PathBuf::new();
    let mut pending: Vec<String> = initial_parts.into_iter().rev().collect();
    let mut symloops = 0_usize;

    if is_absolute_for_flavor(&cleaned, flavor) {
        if flavor == OsPathFlavor::Windows {
            if let Some(drive) = cleaned.get(..3) {
                resolved.push(drive);
            }
        } else {
            resolved.push("/");
        }
    }

    while let Some(part) = pending.pop() {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if is_absolute_for_flavor(&cleaned, flavor) {
                let _ = resolved.pop();
            } else if resolved.as_os_str().is_empty()
                || resolved.file_name().is_some_and(|n| n == "..")
            {
                resolved.push("..");
            } else {
                let _ = resolved.pop();
            }
            continue;
        }
        let candidate = if resolved.as_os_str().is_empty() {
            PathBuf::from(&part)
        } else {
            resolved.join(&part)
        };

        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                symloops = symloops.saturating_add(1);
                if symloops > MAX_SYMLOOPS {
                    return Err(MaloError::InvalidPath {
                        path: safe_display(&cleaned),
                        reason: format!("boucle de liens symboliques (> {MAX_SYMLOOPS})"),
                    });
                }
                let target =
                    std::fs::read_link(&candidate).map_err(|err| MaloError::InvalidPath {
                        path: safe_display(&cleaned),
                        reason: format!("lecture de lien symbolique impossible : {err}"),
                    })?;
                let target_str = path_to_strict_utf8(&target, flavor)?;
                reset_resolved_for_symlink_target(&mut resolved, &target_str, flavor);
                let target_parts = split_pending_components(&target_str, flavor);
                for tp in target_parts.into_iter().rev() {
                    pending.push(tp);
                }
                continue;
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(MaloError::InvalidPath {
                    path: safe_display(&cleaned),
                    reason: format!(
                        "inspection du composant '{}' refusée (fail-closed) : {err}",
                        safe_display(&candidate.display().to_string())
                    ),
                });
            }
        }

        resolved = candidate;
    }

    if resolved.as_os_str().is_empty() {
        resolved.push(".");
    }

    // On native Windows, resolve 8.3 short names (e.g. `VAULT~1`) even when leaf does not exist yet.
    #[cfg(windows)]
    if flavor == OsPathFlavor::Windows {
        resolved = expand_windows_short_names_best_effort(&resolved);
    }

    let resolved_str = path_to_strict_utf8(&resolved, flavor)?;
    let stripped = if flavor == OsPathFlavor::Windows {
        strip_windows_verbatim_prefix(&resolved_str)
    } else {
        resolved_str
    };
    Ok(PathBuf::from(stripped))
}

/// Detects whether a Linux path resides on a case-insensitive filesystem mount (such as WSL2
/// `drvfs`/`9p` under `/mnt/*`, NTFS, VFAT, exFAT, or SMB/CIFS) by inspecting `/proc/self/mountinfo`.
#[must_use]
pub fn is_case_insensitive_mount_linux(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Some(path_str) = path.to_str() else {
            return false;
        };
        let Ok(content) = std::fs::read_to_string("/proc/self/mountinfo") else {
            return false;
        };
        is_case_insensitive_in_mountinfo(path_str, &content)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_case_insensitive_in_mountinfo(path_str: &str, mountinfo: &str) -> bool {
    let norm = lexical_normalize_str(path_str, OsPathFlavor::Linux);
    let mut best_len = 0_usize;
    let mut best_ci = false;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        let Some(raw_mp) = left_fields.nth(4) else {
            continue;
        };
        let mp = unescape_mountinfo_field(raw_mp);
        let Some(fstype) = right.split_whitespace().next() else {
            continue;
        };
        if is_subpath_normalized(&norm, &mp) && mp.len() >= best_len {
            best_len = mp.len();
            best_ci = matches!(
                fstype,
                "9p" | "drvfs"
                    | "vfat"
                    | "msdos"
                    | "ntfs"
                    | "ntfs3"
                    | "fuseblk"
                    | "cifs"
                    | "smb3"
                    | "exfat"
            );
        }
    }
    best_ci
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mountinfo_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\134", "\\")
}

fn split_pending_components(raw: &str, flavor: OsPathFlavor) -> Vec<String> {
    let slash_norm = if flavor == OsPathFlavor::Windows {
        let s = raw.replace('\\', "/");
        s.strip_prefix("//?/").unwrap_or(&s).to_owned()
    } else {
        raw.to_owned()
    };
    let body = if flavor == OsPathFlavor::Windows {
        strip_windows_drive(&slash_norm).unwrap_or(&slash_norm)
    } else {
        &slash_norm
    };
    body.split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Converts a validated path string into a normalized `/` form for deterministic glob matching.
/// Backslashes are converted to `/` **only** on Windows (Linux filenames may contain `\`).
///
/// # Errors
/// Returns `MaloError::InvalidPath` if `raw` fails validation.
pub fn normalize_for_glob(raw: &str, flavor: OsPathFlavor) -> Result<String> {
    validate_path_str(raw, flavor)?;
    let normalized = lexical_normalize_str(raw, flavor);
    let collapsed = collapse_slashes_preserving_root(&normalized, flavor);
    if flavor.is_case_insensitive() {
        Ok(collapsed.to_lowercase())
    } else {
        Ok(collapsed)
    }
}

fn collapse_slashes_preserving_root(s: &str, flavor: OsPathFlavor) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    if out == "/" {
        return out;
    }
    if flavor == OsPathFlavor::Windows && out.len() == 3 && strip_windows_drive(&out) == Some("/") {
        return out;
    }
    out.trim_end_matches('/').to_owned()
}

/// Component-wise subpath check after lexical normalization (prevents `/tmp/foo` vs `/tmp/foobar`
/// and dangling `/repo/../outside`).
#[must_use]
pub fn is_subpath_components(candidate: &Path, root: &Path, flavor: OsPathFlavor) -> bool {
    let (Ok(cand_s), Ok(root_s)) = (
        path_to_strict_utf8(candidate, flavor).and_then(|s| normalize_for_glob(&s, flavor)),
        path_to_strict_utf8(root, flavor).and_then(|s| normalize_for_glob(&s, flavor)),
    ) else {
        return false;
    };
    is_subpath_normalized(&cand_s, &root_s)
}

/// Fast component-wise subpath check on already-normalized strings.
#[must_use]
pub fn is_subpath_normalized(cand_norm: &str, root_norm: &str) -> bool {
    if root_norm.is_empty() {
        return false;
    }
    if root_norm == "/" {
        return cand_norm.starts_with('/');
    }
    if root_norm.len() == 3
        && root_norm.ends_with(":/")
        && root_norm
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
    {
        return cand_norm.starts_with(root_norm);
    }
    if cand_norm == root_norm {
        return true;
    }
    cand_norm
        .strip_prefix(root_norm)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Validates a Windows system-root environment value (`%ProgramData%`, `%SystemRoot%`) against a
/// strict single-component shape (`<lecteur>:\<expected>`, case-insensitive).
///
/// Fail-closed: absent, UNC/verbatim/device, drive-relative, ADS-bearing, over-long, multi-component
/// or unexpected values fall back to `C:\<expected>`. A user-controlled environment variable can
/// therefore never redirect Level 3 (or trusted system binaries) outside the canonical system
/// directory shape; downstream owner/reparse checks on Windows remain mandatory (defense in depth).
fn validated_windows_root_dir(raw: Option<&str>, expected: &str) -> String {
    let fallback = format!(r"C:\{expected}");
    let Some(raw) = raw else {
        return fallback;
    };
    let slash_norm = raw.replace('\\', "/");
    if slash_norm.starts_with("//") {
        return fallback;
    }
    if validate_path_str(raw, OsPathFlavor::Windows).is_err() {
        return fallback;
    }
    let normalized = lexical_normalize_str(raw, OsPathFlavor::Windows);
    let mut parts = normalized.split('/');
    let (Some(drive), Some(last), None) = (parts.next(), parts.next(), parts.next()) else {
        return fallback;
    };
    if drive.len() != 2
        || !drive.ends_with(':')
        || !drive
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        || !last.eq_ignore_ascii_case(expected)
    {
        return fallback;
    }
    format!("{drive}\\{expected}")
}

/// Resolves the Level 3 Windows root (`%ProgramData%`) with strict validation/fallback.
///
/// Only `<lecteur>:\ProgramData` is accepted; any other value (missing, relative, UNC, verbatim,
/// `..\` traversal, ADS, extra components) falls back to `C:\ProgramData`.
#[must_use]
pub fn windows_program_data_root(program_data: Option<&str>) -> PathBuf {
    PathBuf::from(validated_windows_root_dir(program_data, "ProgramData"))
}

/// Resolves the Windows system root (`%SystemRoot%`) with strict validation/fallback.
///
/// Only `<lecteur>:\Windows` is accepted; any other value falls back to `C:\Windows`.
#[must_use]
pub fn windows_system_root(system_root: Option<&str>) -> PathBuf {
    PathBuf::from(validated_windows_root_dir(system_root, "Windows"))
}

/// `%ProgramData%\Malo` Level 3 base directory, resolved safely (see [`windows_program_data_root`]).
#[must_use]
pub fn windows_level3_base_dir(program_data: Option<&str>) -> PathBuf {
    PathBuf::from(format!(
        "{}\\Malo",
        validated_windows_root_dir(program_data, "ProgramData")
    ))
}

/// `%ProgramData%\Malo\disable` Level 3 kill-switch path, resolved safely.
#[must_use]
pub fn windows_level3_killswitch_path(program_data: Option<&str>) -> PathBuf {
    PathBuf::from(format!(
        "{}\\Malo\\disable",
        validated_windows_root_dir(program_data, "ProgramData")
    ))
}

/// `%SystemRoot%\System32` directory, resolved safely (see [`windows_system_root`]).
#[must_use]
pub fn windows_system32_dir(system_root: Option<&str>) -> PathBuf {
    PathBuf::from(format!(
        "{}\\System32",
        validated_windows_root_dir(system_root, "Windows")
    ))
}

/// `%SystemRoot%\System32\OpenSSH` directory (client OpenSSH livré avec Windows 10/11).
#[must_use]
pub fn windows_openssh_dir(system_root: Option<&str>) -> PathBuf {
    PathBuf::from(format!(
        "{}\\System32\\OpenSSH",
        validated_windows_root_dir(system_root, "Windows")
    ))
}

/// `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` path (toasts Windows/WSL2).
#[must_use]
pub fn windows_powershell_path(system_root: Option<&str>) -> PathBuf {
    PathBuf::from(format!(
        "{}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        validated_windows_root_dir(system_root, "Windows")
    ))
}

fn is_valid_bare_bin_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['.', '-'])
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Trusted system directories scanned for external binaries (`ssh`, `scp`, `ssh-copy-id`, `sudo`,
/// `notify-send`, …), in priority order. Never derived from user-controlled `PATH`/`$HOME`.
///
/// - Linux: `/usr/bin`, `/bin`, `/usr/local/bin`
/// - macOS: `/usr/bin`, `/bin`, `/usr/local/bin`, `/opt/homebrew/bin`
/// - Windows: `%SystemRoot%\System32\OpenSSH`, then `%SystemRoot%\System32` (system root validated)
#[must_use]
pub fn trusted_system_bin_dirs(flavor: OsPathFlavor, system_root: Option<&str>) -> Vec<PathBuf> {
    match flavor {
        OsPathFlavor::Linux => ["/usr/bin", "/bin", "/usr/local/bin"]
            .iter()
            .map(PathBuf::from)
            .collect(),
        OsPathFlavor::MacOs => ["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"]
            .iter()
            .map(PathBuf::from)
            .collect(),
        OsPathFlavor::Windows => vec![
            windows_openssh_dir(system_root),
            windows_system32_dir(system_root),
        ],
    }
}

/// Candidate absolute paths for a bare binary `file_name` under [`trusted_system_bin_dirs`].
/// Returns an empty list for names containing separators or other unsafe characters.
/// On Windows the `.exe` suffix is appended when missing.
#[must_use]
pub fn trusted_system_bin_candidates(
    flavor: OsPathFlavor,
    file_name: &str,
    system_root: Option<&str>,
) -> Vec<PathBuf> {
    if !is_valid_bare_bin_name(file_name)
        || (flavor == OsPathFlavor::Windows && is_windows_reserved_device(file_name))
    {
        return Vec::new();
    }
    let dirs = trusted_system_bin_dirs(flavor, system_root);
    match flavor {
        OsPathFlavor::Windows => {
            let exe = if file_name.to_ascii_lowercase().ends_with(".exe") {
                file_name.to_owned()
            } else {
                format!("{file_name}.exe")
            };
            dirs.iter()
                .map(|dir| PathBuf::from(format!("{}\\{exe}", dir.display())))
                .collect()
        }
        OsPathFlavor::Linux | OsPathFlavor::MacOs => {
            dirs.iter().map(|dir| dir.join(file_name)).collect()
        }
    }
}

/// Resolves the first trusted-system candidate for `file_name` accepted by `exists`.
/// Pure (host-independent) so Windows/macOS resolution is unit-testable on any OS via [`OsPathFlavor`].
#[must_use]
pub fn resolve_trusted_system_bin(
    flavor: OsPathFlavor,
    file_name: &str,
    system_root: Option<&str>,
    exists: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    trusted_system_bin_candidates(flavor, file_name, system_root)
        .into_iter()
        .find(|candidate| exists(candidate))
}

/// Windows GUI-session heuristic: a non-`Services` interactive `SESSIONNAME`
/// (`Console`, `RDP-Tcp#…`) outside any SSH session.
#[must_use]
pub fn windows_has_gui_session(session_name: Option<&str>, ssh_present: bool) -> bool {
    if ssh_present {
        return false;
    }
    match session_name {
        Some(value) => {
            let trimmed = value.trim();
            !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("Services")
        }
        None => false,
    }
}

/// macOS GUI-session heuristic: Aqua sessions expose a non-empty `__CF_USER_TEXT_ENCODING`,
/// unlike LaunchDaemons/cron/SSH sessions.
#[must_use]
pub fn macos_has_gui_session(user_text_encoding: Option<&str>, ssh_present: bool) -> bool {
    !ssh_present && user_text_encoding.is_some_and(|value| !value.trim().is_empty())
}

/// Linux GUI-session heuristic: a non-empty `WAYLAND_DISPLAY` or `DISPLAY`.
#[must_use]
pub fn linux_has_gui_session(wayland_display: Option<&str>, display: Option<&str>) -> bool {
    [wayland_display, display]
        .into_iter()
        .flatten()
        .any(|value| !value.trim().is_empty())
}

/// Validates an XDG environment directory path (must be absolute and outside temp dirs after normalization).
///
/// # Errors
/// Returns `MaloError::InvalidPath` if relative, invalid, or resolving under `/tmp`, `/var/tmp`, or `/dev/shm`.
pub fn validate_xdg_abs_path(raw: &str, flavor: OsPathFlavor) -> Result<PathBuf> {
    validate_path_str(raw, flavor)?;
    if !is_absolute_for_flavor(raw, flavor) {
        return Err(MaloError::InvalidPath {
            path: safe_display(raw),
            reason: "variable XDG relative refusée".to_owned(),
        });
    }
    let (canonical_out, normalized) = if flavor == OsPathFlavor::current() {
        let canon = canonicalize_best_effort(Path::new(raw), flavor)?;
        let canon_s = path_to_strict_utf8(&canon, flavor)?;
        let norm = normalize_for_glob(&canon_s, flavor)?;
        (canon, norm)
    } else {
        (PathBuf::from(raw), normalize_for_glob(raw, flavor)?)
    };
    for forbidden in [
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/private/tmp",
        "/private/var/tmp",
    ] {
        if normalized == forbidden
            || normalized
                .strip_prefix(forbidden)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(MaloError::InvalidPath {
                path: safe_display(raw),
                reason: format!("repli vers {forbidden} refusé"),
            });
        }
    }
    Ok(canonical_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subpath_prevents_prefix_and_dotdot_confusion() {
        assert!(is_subpath_components(
            Path::new("/tmp/foo/secret.txt"),
            Path::new("/tmp/foo"),
            OsPathFlavor::Linux
        ));
        assert!(!is_subpath_components(
            Path::new("/tmp/foobar/secret.txt"),
            Path::new("/tmp/foo"),
            OsPathFlavor::Linux
        ));
        assert!(!is_subpath_components(
            Path::new("/tmp/repo/../outside"),
            Path::new("/tmp/repo"),
            OsPathFlavor::Linux
        ));
    }

    #[test]
    fn windows_rejects_ads_unc_globalroot_drive_rel_and_reserved() {
        let bad = [
            r"C:\app\.env::$DATA",
            r"\\?\UNC\server\share\a",
            r"\\?\unc\server\share\a",
            r"//?/UNC/server/share/a",
            r"\\.\pipe\malo",
            r"\\?\GLOBALROOT\Device\Harddisk0",
            r"\\?\Volume{1234}\a",
            r"\\server\share\file",
            r"C:secret.env",
            r"C:\app\CON.txt",
            r"C:\app\NUL",
            r"C:\app\.env.",
            r"C:\app\.env ",
        ];
        for p in bad {
            assert!(
                validate_path_str(p, OsPathFlavor::Windows).is_err(),
                "aurait dû rejeter : {p}"
            );
        }
        assert_eq!(
            normalize_for_glob(r"\\?\C:\", OsPathFlavor::Windows).ok(),
            Some("c:/".to_owned())
        );
        assert_eq!(
            normalize_for_glob(r"\\?\C:\App\.ENV", OsPathFlavor::Windows).ok(),
            Some("c:/app/.env".to_owned())
        );
        assert!(is_absolute_for_flavor(r"C:\app", OsPathFlavor::Windows));
        assert!(!is_absolute_for_flavor(r"app\file", OsPathFlavor::Windows));
    }

    #[test]
    fn linux_preserves_literal_backslash() {
        assert_eq!(
            normalize_for_glob(r"/usr/lib\secret.env", OsPathFlavor::Linux).ok(),
            Some(r"/usr/lib\secret.env".to_owned())
        );
        assert!(!is_subpath_components(
            Path::new(r"/usr/lib\secret.env"),
            Path::new("/usr/lib"),
            OsPathFlavor::Linux
        ));
    }

    #[test]
    fn rejects_nul_empty_and_escaped_tmp_xdg() {
        assert!(validate_path_str("", OsPathFlavor::Linux).is_err());
        assert!(validate_path_str("/tmp/a\0b", OsPathFlavor::Linux).is_err());
        assert!(validate_xdg_abs_path("relative/path", OsPathFlavor::Linux).is_err());
        assert!(validate_xdg_abs_path("/tmp/malo", OsPathFlavor::Linux).is_err());
        assert!(validate_xdg_abs_path("/home/alice/../../tmp/malo", OsPathFlavor::Linux).is_err());
        assert!(validate_xdg_abs_path("/var/tmp/malo", OsPathFlavor::Linux).is_err());
        assert!(validate_xdg_abs_path("/dev/shm/malo", OsPathFlavor::Linux).is_err());
        assert!(validate_xdg_abs_path("/home/alice/.config", OsPathFlavor::Linux).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn resolves_symlink_dotdot_and_dangling_symlink()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let vault_sub = tmp.path().join("vault").join("sub");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&vault_sub)?;
        std::fs::create_dir_all(&work)?;

        let real_secret = tmp.path().join("vault").join("secret.env");
        std::fs::write(&real_secret, "dummy")?;

        let link_dir = work.join("link");
        std::os::unix::fs::symlink(&vault_sub, &link_dir)?;

        // `<symlink>/../secret.env` MUST resolve to `<tmp>/vault/secret.env`, NOT `<tmp>/work/secret.env`!
        let flavor = OsPathFlavor::current();
        let expected_secret = std::fs::canonicalize(&real_secret)?;
        let resolved = canonicalize_best_effort(&link_dir.join("../secret.env"), flavor)?;
        assert_eq!(resolved, expected_secret);

        // Dangling symlink pointing to non-existent file inside vault!
        let missing_secret = tmp.path().join("vault").join("new_secret.env");
        let expected_missing =
            std::fs::canonicalize(tmp.path().join("vault"))?.join("new_secret.env");
        let dangling = work.join("innocent");
        std::os::unix::fs::symlink(&missing_secret, &dangling)?;
        let resolved_dangling = canonicalize_best_effort(&dangling, flavor)?;
        assert_eq!(resolved_dangling, expected_missing);

        // Symlink loop must fail closed!
        let a = work.join("loop_a");
        let b = work.join("loop_b");
        std::os::unix::fs::symlink(&b, &a)?;
        std::os::unix::fs::symlink(&a, &b)?;
        assert!(canonicalize_best_effort(&a, flavor).is_err());
        Ok(())
    }

    #[test]
    fn detects_case_insensitive_mounts_from_mountinfo() {
        let sample = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
45 22 0:42 / /mnt/c rw,noatime - 9p C:\\\\ rw,aname=drvfs
46 22 0:43 / /media/usb\\040drive rw - vfat /dev/sdb1 rw
";
        assert!(!is_case_insensitive_in_mountinfo(
            "/home/alice/.env",
            sample
        ));
        assert!(is_case_insensitive_in_mountinfo("/mnt/c/proj/.ENV", sample));
        assert!(is_case_insensitive_in_mountinfo(
            "/media/usb drive/.ENV",
            sample
        ));
    }

    #[test]
    fn windows_program_data_root_strict_validation_and_fallback() {
        // Valid canonical shapes (any drive letter, either separator/casing) are accepted.
        assert_eq!(
            windows_program_data_root(Some(r"C:\ProgramData")),
            PathBuf::from(r"C:\ProgramData")
        );
        assert_eq!(
            windows_program_data_root(Some("d:/programdata/")),
            PathBuf::from(r"d:\ProgramData")
        );
        assert_eq!(
            windows_level3_killswitch_path(Some(r"D:\ProgramData")),
            PathBuf::from(r"D:\ProgramData\Malo\disable")
        );
        // Anything else falls back fail-closed to C:\ProgramData (no user-env redirection).
        for bad in [
            None,
            Some(""),
            Some("relative"),
            Some(r"ProgramData"),
            Some(r"C:ProgramData"),
            Some(r"C:\ProgramData\Malo"),
            Some(r"C:\ProgramData\..\evil"),
            Some(r"C:\Users\alice\AppData\Local"),
            Some(r"\\server\share\ProgramData"),
            Some(r"\\?\C:\ProgramData"),
            Some(r"C:\ProgramData::$DATA"),
            Some(r"1:\ProgramData"),
            Some("/ProgramData"),
        ] {
            assert_eq!(
                windows_program_data_root(bad),
                PathBuf::from(r"C:\ProgramData"),
                "repli attendu pour {bad:?}"
            );
        }
        assert_eq!(
            windows_level3_base_dir(Some(r"E:\evil")),
            PathBuf::from(r"C:\ProgramData\Malo")
        );
    }

    #[test]
    fn windows_system_root_and_openssh_dirs_strict_validation() {
        assert_eq!(
            windows_openssh_dir(Some(r"C:\Windows")),
            PathBuf::from(r"C:\Windows\System32\OpenSSH")
        );
        assert_eq!(
            windows_openssh_dir(Some("f:/WINDOWS")),
            PathBuf::from(r"f:\Windows\System32\OpenSSH")
        );
        for bad in [
            None,
            Some(r"C:\Windows\System32"),
            Some(r"C:\Win"),
            Some(r"\\?\C:\Windows"),
            Some(r"C:\Windows::$DATA"),
        ] {
            assert_eq!(
                windows_openssh_dir(bad),
                PathBuf::from(r"C:\Windows\System32\OpenSSH"),
                "repli attendu pour {bad:?}"
            );
        }
        assert_eq!(
            windows_powershell_path(None),
            PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        );
    }

    #[test]
    fn trusted_bin_candidates_per_os_flavor() {
        // Linux: /usr/bin first, then /bin, then /usr/local/bin.
        assert_eq!(
            trusted_system_bin_candidates(OsPathFlavor::Linux, "ssh", None),
            vec![
                PathBuf::from("/usr/bin/ssh"),
                PathBuf::from("/bin/ssh"),
                PathBuf::from("/usr/local/bin/ssh"),
            ]
        );
        // macOS: additionally Homebrew prefix (Apple Silicon + Intel /usr/local).
        let mac = trusted_system_bin_candidates(OsPathFlavor::MacOs, "ssh-copy-id", None);
        assert_eq!(mac.first(), Some(&PathBuf::from("/usr/bin/ssh-copy-id")));
        assert!(mac.contains(&PathBuf::from("/opt/homebrew/bin/ssh-copy-id")));
        assert!(mac.contains(&PathBuf::from("/usr/local/bin/ssh-copy-id")));
        // Windows: OpenSSH under the validated %SystemRoot% first, .exe appended.
        assert_eq!(
            trusted_system_bin_candidates(OsPathFlavor::Windows, "scp", Some(r"D:\Windows")),
            vec![
                PathBuf::from(r"D:\Windows\System32\OpenSSH\scp.exe"),
                PathBuf::from(r"D:\Windows\System32\scp.exe"),
            ]
        );
        assert_eq!(
            trusted_system_bin_candidates(OsPathFlavor::Windows, "ssh.exe", None).first(),
            Some(&PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe"))
        );
        // Unsafe bare names never produce candidates (no separators / traversal / option injection).
        for bad in [
            "", "../ssh", "a/b", r"a\b", "-rf", ".ssh", "ssh;id", "ssh exe",
        ] {
            assert_eq!(
                trusted_system_bin_candidates(OsPathFlavor::Linux, bad, None),
                Vec::<PathBuf>::new(),
                "nom refuse attendu : {bad:?}"
            );
            assert_eq!(
                trusted_system_bin_candidates(OsPathFlavor::Windows, bad, None),
                Vec::<PathBuf>::new(),
                "nom refuse attendu (Windows) : {bad:?}"
            );
        }
    }

    #[test]
    fn resolve_trusted_system_bin_uses_priority_and_predicate() {
        let only_homebrew = |p: &Path| p == Path::new("/opt/homebrew/bin/ssh");
        assert_eq!(
            resolve_trusted_system_bin(OsPathFlavor::MacOs, "ssh", None, &only_homebrew),
            Some(PathBuf::from("/opt/homebrew/bin/ssh"))
        );
        let openssh_only = |p: &Path| p == Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe");
        assert_eq!(
            resolve_trusted_system_bin(
                OsPathFlavor::Windows,
                "ssh",
                Some(r"C:\attacker\evil"),
                &openssh_only
            ),
            Some(PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe"))
        );
        let never = |_: &Path| false;
        assert_eq!(
            resolve_trusted_system_bin(OsPathFlavor::Linux, "ssh", None, &never),
            None
        );
        assert_eq!(
            resolve_trusted_system_bin(OsPathFlavor::Linux, "../ssh", None, &never),
            None
        );
    }

    #[test]
    fn gui_session_classifiers_per_os() {
        assert!(windows_has_gui_session(Some("Console"), false));
        assert!(windows_has_gui_session(Some("RDP-Tcp#0"), false));
        assert!(!windows_has_gui_session(Some("Services"), false));
        assert!(!windows_has_gui_session(Some(" services "), false));
        assert!(!windows_has_gui_session(Some(""), false));
        assert!(!windows_has_gui_session(None, false));
        assert!(!windows_has_gui_session(Some("Console"), true));

        assert!(macos_has_gui_session(Some("0x1F6:0:0"), false));
        assert!(!macos_has_gui_session(Some(""), false));
        assert!(!macos_has_gui_session(None, false));
        assert!(!macos_has_gui_session(Some("0x1F6:0:0"), true));

        assert!(linux_has_gui_session(Some("wayland-0"), None));
        assert!(linux_has_gui_session(None, Some(":0")));
        assert!(linux_has_gui_session(Some(""), Some(":1")));
        assert!(!linux_has_gui_session(None, None));
        assert!(!linux_has_gui_session(Some(""), Some("  ")));
    }
}
