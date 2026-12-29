//! Générateurs de scripts d'installation manuelle Niveau 3 (jamais exécutés automatiquement).
//! Zéro téléchargement pipé vers un shell, zéro décodage encodé vers un interpréteur, zéro `eval`, zéro commande PowerShell encodée.

use malo_core::error::{MaloError, Result};
use malo_core::sanitize::is_strict_printable_ascii;

fn validate_bin_path(raw: &str, windows_style: bool) -> Result<()> {
    if !is_strict_printable_ascii(raw) {
        return Err(MaloError::InvalidPath {
            path: "<chemin binaire invalide>".to_owned(),
            reason: "caractères ASCII imprimables stricts requis".to_owned(),
        });
    }
    if windows_style {
        malo_core::paths::validate_path_str(raw, malo_core::paths::OsPathFlavor::Windows)?;
        if !malo_core::paths::is_absolute_for_flavor(raw, malo_core::paths::OsPathFlavor::Windows)
            || raw.starts_with(r"\\")
            || raw.starts_with("//")
            || raw.contains([
                '"', '%', '!', '&', '|', '$', '`', ';', '\'', '\u{2018}', '\u{2019}', '\u{201A}',
                '\u{201B}',
            ])
        {
            return Err(MaloError::InvalidPath {
                path: "<chemin Windows invalide>".to_owned(),
                reason: "chemin absolu Windows local (sans UNC ni caractère shell) requis"
                    .to_owned(),
            });
        }
    } else {
        malo_core::paths::validate_path_str(raw, malo_core::paths::OsPathFlavor::Linux)?;
        if !raw.starts_with('/')
            || raw.contains([' ', '\t', '"', '\'', '\\', '%', '$', '`', ';'])
            || raw.starts_with(['+', '!', '-', '@'])
        {
            return Err(MaloError::InvalidPath {
                path: "<chemin Unix invalide>".to_owned(),
                reason: "chemin absolu Unix sans espace ni métacaractère systemd requis".to_owned(),
            });
        }
    }
    Ok(())
}

/// Generates a confined Linux systemd unit for manual review and human installation.
///
/// # Errors
/// Returns an error if `malo_bin_path` is not a safe absolute Unix path.
pub fn linux_systemd_unit(malo_bin_path: &str) -> Result<String> {
    validate_bin_path(malo_bin_path, false)?;
    Ok(format!(
        r#"# Unité systemd Malo Niveau 3 (Linux / WSL2 — fanotify FAN_OPEN_PERM)
# Installation manuelle après relecture :
#   sudo install -m 0644 malo-guard.service /etc/systemd/system/malo-guard.service
#   sudo systemctl daemon-reload && sudo systemctl enable --now malo-guard.service
# Voir docs/INSTALL_LEVEL3.md pour la préparation de /etc/malo/malo.toml et du kill-switch.

[Unit]
Description=Malo Level 3 Guard Daemon (fanotify FAN_OPEN_PERM)
After=local-fs.target

[Service]
Type=simple
ExecStart="{malo_bin_path}" guard daemon
Restart=on-failure
RestartSec=3

# Répertoires système immuables gérés par systemd (ignore HOME/XDG_*)
ConfigurationDirectory=malo
ConfigurationDirectoryMode=0755
StateDirectory=malo
StateDirectoryMode=0700
RuntimeDirectory=malo
RuntimeDirectoryMode=0700

# Confinement strict (moindre privilège)
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
LockPersonality=yes
# Note : PrivateTmp reste désactivé afin que `/tmp/.X11-unix` reste joignable pour `malo popup` X11.
UMask=0077
# Moindre privilège :
# - CAP_SYS_ADMIN : requis pour fanotify FAN_OPEN_PERM | FAN_MARK_FILESYSTEM (traverse Protect*).
# - CAP_DAC_READ_SEARCH : lecture/traversée des dossiers protégés utilisateur en 0700.
# - CAP_SYS_PTRACE : lecture de /proc/<pid>/environ (0400) pour transmettre DISPLAY/WAYLAND_DISPLAY.
# - CAP_SETUID/CAP_SETGID : abaissement de privilèges avant de lancer malo popup.
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_SETUID CAP_SETGID

[Install]
WantedBy=multi-user.target
"#
    ))
}

/// Generates a readable PowerShell script for manual Windows Level 3 registration
/// (explicitly avoids `-EncodedCommand`, checks `$LASTEXITCODE`, backs up ACLs first).
///
/// # Errors
/// Returns an error if `malo_bin_path` contains unsafe characters.
pub fn windows_scheduled_task_script(malo_bin_path: &str) -> Result<String> {
    validate_bin_path(malo_bin_path, true)?;
    Ok(format!(
        r#"# Script d'installation manuelle Malo Niveau 3 (Windows — modèle ACL NTFS sans pilote noyau tiers)
# Note : l'interception temps réel Niveau 3 est active sur Linux/WSL2 (`fanotify`). Sous Windows,
# utilisez le Niveau 2 (démon Named Pipe local) et ces commandes ACL NTFS pour durcir %ProgramData%\Malo.
# À relire et exécuter manuellement dans une session Administrateur.
$ErrorActionPreference = 'Stop'

$MaloBin = '{malo_bin_path}'
$ProgramDataMalo = Join-Path $env:ProgramData 'Malo'
New-Item -ItemType Directory -Force -Path $ProgramDataMalo | Out-Null

# Sauvegarde préalable des ACL NTFS avant durcissement
icacls $ProgramDataMalo /save (Join-Path $ProgramDataMalo 'acl-backup.txt') /t | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw 'Échec icacls /save' }}

# Restreint le dossier aux seuls comptes SYSTEM et Administrateurs
icacls $ProgramDataMalo /inheritance:r | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw 'Échec icacls /inheritance:r' }}
icacls $ProgramDataMalo /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw 'Échec icacls /grant:r' }}

$Action = New-ScheduledTaskAction -Execute $MaloBin -Argument 'guard daemon'
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
Register-ScheduledTask -TaskName 'MaloGuardLevel3' -Action $Action -Trigger $Trigger -Principal $Principal -Force
"#
    ))
}

/// Generates a manual macOS `LaunchDaemon` plist XML (`/Library/LaunchDaemons/local.malo.guard.plist`),
/// consistent with `root:wheel` config and `/private/var/log/malo-guard.err.log`.
///
/// # Errors
/// Returns an error if `malo_bin_path` is not a safe absolute Unix path.
pub fn macos_launch_daemon_plist(malo_bin_path: &str) -> Result<String> {
    validate_bin_path(malo_bin_path, false)?;
    let escaped = malo_bin_path
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Modèle LaunchDaemon macOS Niveau 3 (/Library/LaunchDaemons/local.malo.guard.plist).
     Note : l'interception temps réel Niveau 3 est active sur Linux/WSL2 (fanotify).
     Sous macOS, utilisez le Niveau 2 (démon Unix local) ; voir docs/INSTALL_LEVEL3.md. -->
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>local.malo.guard</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped}</string>
        <string>guard</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>StandardErrorPath</key>
    <string>/private/var/log/malo-guard.err.log</string>
</dict>
</plist>
"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn generated_scripts_never_contain_obfuscated_or_dangerous_pipes() -> TestResult {
        let linux = linux_systemd_unit("/usr/local/bin/malo")?;
        let win = windows_scheduled_task_script(r"C:\Program Files\Malo\malo.exe")?;
        let mac = macos_launch_daemon_plist("/usr/local/bin/malo")?;

        for text in [&linux, &win, &mac] {
            let lower = text.to_ascii_lowercase();
            assert!(!lower.contains("curl "));
            assert!(!lower.contains("base64"));
            assert!(!lower.contains("encodedcommand"));
            assert!(!lower.contains("eval "));
        }
        assert!(linux.contains("RestrictAddressFamilies=AF_UNIX"));
        assert!(linux.contains("IPAddressDeny=any"));
        assert!(linux.contains("CAP_DAC_READ_SEARCH"));
        assert!(linux.contains("CAP_SYS_PTRACE"));
        assert!(linux.contains("CAP_SETUID"));
        assert!(win.contains("$LASTEXITCODE"));
        assert!(win.contains("/save"));
        assert!(mac.contains("local.malo.guard"));

        // Reject unsafe binary paths (systemd specifiers, spaces, smart quotes)
        assert!(linux_systemd_unit("/tmp/%p/malo").is_err());
        assert!(linux_systemd_unit("/usr/local/bin/malo;id").is_err());
        assert!(windows_scheduled_task_script("C:\\bad\u{2019}path\\malo.exe").is_err());
        Ok(())
    }
}
