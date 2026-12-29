#Requires -Version 5.1
<#
.SYNOPSIS
    Désinstallateur propre de `malo` pour Windows 10/11 (espace utilisateur).
.DESCRIPTION
    Équivalent Windows de `scripts/uninstall.sh` : supprime `malo.exe`, le raccourci du menu
    Démarrer, l'icône de notification, l'identité HKCU `Malo.Security` et l'entrée PATH
    utilisateur ajoutée par `install.ps1`. Par défaut, la configuration, le coffre à secrets
    et le journal d'audit sont conservés ; `-Purge` les supprime également.
    Zéro `-EncodedCommand`, zéro élévation UAC, aucun téléchargement.
.PARAMETER InstallRoot
    Dossier d'installation (défaut : `%LOCALAPPDATA%\Malo`, comme `install.ps1`).
.PARAMETER Purge
    Supprime également la configuration (`%APPDATA%\Malo`), l'état/coffre utilisateur
    (`%LOCALAPPDATA%\Malo`) et les journaux d'audit.
.EXAMPLE
    .\scripts\uninstall.ps1
.EXAMPLE
    .\scripts\uninstall.ps1 -Purge
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA "Malo"),
    [switch]$Purge,
    [switch]$KeepPath
)

$ErrorActionPreference = "Stop"

function Resolve-SafeInstallRoot {
    param([string]$PathToCheck)
    if ([string]::IsNullOrWhiteSpace($PathToCheck)) {
        throw "Chemin d'installation vide refusé."
    }
    $full = [System.IO.Path]::GetFullPath($PathToCheck)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.TrimEnd('\') -eq $root.TrimEnd('\')) {
        throw "Refus de désinstaller dans la racine du lecteur : $full"
    }
    foreach ($protected in @($env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA)) {
        if (-not [string]::IsNullOrWhiteSpace($protected) -and
            $full.TrimEnd('\') -eq [System.IO.Path]::GetFullPath($protected).TrimEnd('\')) {
            throw "Refus de désinstaller directement dans $protected : choisissez un sous-dossier (ex. %LOCALAPPDATA%\Malo)."
        }
    }
    return $full
}

try {
    $installRootFull = Resolve-SafeInstallRoot -PathToCheck $InstallRoot
    $binDir = Join-Path $installRootFull "bin"
    $targetBin = Join-Path $binDir "malo.exe"

    if (Test-Path -LiteralPath $targetBin) {
        Remove-Item -LiteralPath $targetBin -Force
        Write-Host "[malo] Binaire supprimé : $targetBin"
    } else {
        Write-Host "[malo] Binaire absent (déjà désinstallé ?) : $targetBin"
    }

    $iconDest = Join-Path $installRootFull "malo-icon.png"
    if (Test-Path -LiteralPath $iconDest) {
        Remove-Item -LiteralPath $iconDest -Force
        Write-Host "[malo] Icône de notification supprimée : $iconDest"
    }

    $startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    $shortcut = Join-Path $startMenu "Malo.lnk"
    if (Test-Path -LiteralPath $shortcut) {
        Remove-Item -LiteralPath $shortcut -Force
        Write-Host "[malo] Raccourci Menu Démarrer supprimé."
    }

    $regPath = "HKCU:\Software\Classes\AppUserModelId\Malo.Security"
    if (Test-Path -LiteralPath $regPath) {
        Remove-Item -LiteralPath $regPath -Recurse -Force
        Write-Host "[malo] Identité de notification HKCU supprimée."
    }

    if (-not $KeepPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if (-not [string]::IsNullOrWhiteSpace($userPath)) {
            $binNorm = $binDir.TrimEnd('\')
            $entries = $userPath.Split(";") | Where-Object {
                -not [string]::IsNullOrWhiteSpace($_) -and $_.TrimEnd('\') -ine $binNorm
            }
            $newUserPath = ($entries -join ";")
            if ($newUserPath -ne $userPath) {
                [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
                Write-Host "[malo] Entrée PATH utilisateur retirée : $binDir (rouvrez votre terminal pour l'appliquer)."
            }
        }
    }

    Write-Host "[malo] Binaire et lanceurs Windows supprimés."

    if ($Purge) {
        $configDir = Join-Path $env:APPDATA "Malo"
        $purgeTargets = @(
            @{ Path = $configDir; Label = "Configuration utilisateur purgée" },
            @{ Path = $installRootFull; Label = "État et coffre utilisateur purgés" }
        )
        foreach ($target in $purgeTargets) {
            $targetPath = $target.Path
            if (Test-Path -LiteralPath $targetPath) {
                $rootItem = Get-Item -LiteralPath $targetPath -Force
                if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Refus de supprimer récursivement un point d'analyse (jonction ou lien symbolique) : $targetPath"
                }
                if ($rootItem.PSIsContainer) {
                    $pending = New-Object 'System.Collections.Generic.Stack[string]'
                    $pending.Push($rootItem.FullName)
                    while ($pending.Count -gt 0) {
                        $current = $pending.Pop()
                        foreach ($child in (Get-ChildItem -LiteralPath $current -Force)) {
                            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                                throw "Refus de supprimer récursivement un point d'analyse (jonction ou lien symbolique) : $($child.FullName)"
                            }
                            if ($child.PSIsContainer) {
                                $pending.Push($child.FullName)
                            }
                        }
                    }
                }
            }
        }
        foreach ($target in $purgeTargets) {
            $targetPath = $target.Path
            if (Test-Path -LiteralPath $targetPath) {
                Remove-Item -LiteralPath $targetPath -Recurse -Force
                Write-Host "[malo] $($target.Label) : $targetPath"
            }
        }
        Write-Host "[malo] Configuration, coffre et journaux utilisateur purgés."
    } else {
        Write-Host "[malo] Configuration, coffre et journaux conservés (ajoutez -Purge pour tout effacer)."
    }
} catch {
    Write-Host "[malo] Échec de la désinstallation : $($_.Exception.Message)"
    exit 1
}
