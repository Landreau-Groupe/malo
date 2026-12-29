#Requires -Version 5.1
<#
.SYNOPSIS
    Installateur automatisé et déterministe de `malo` pour Windows 10/11 (espace utilisateur).
.DESCRIPTION
    Installe `malo.exe` et l'icône officielle dans `%LOCALAPPDATA%\Malo\bin`, ajoute le dossier
    au PATH utilisateur sans privilège administrateur, enregistre l'identité de notification
    Windows 11 (`HKCU:\Software\Classes\AppUserModelId\Malo.Security`), crée un raccourci dans
    le menu Démarrer et exécute `malo doctor`. Zéro `-EncodedCommand`, zéro élévation UAC.
#>
[CmdletBinding()]
param(
    [string]$FromBinary = "",
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA "Malo"),
    [switch]$SkipShortcut,
    [switch]$SkipDoctor,
    [string]$InitRepo = ""
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$binDir = Join-Path $InstallRoot "bin"
$targetBin = Join-Path $binDir "malo.exe"

if (-not [string]::IsNullOrWhiteSpace($FromBinary)) {
    $srcBin = $FromBinary
} elseif (Test-Path -LiteralPath (Join-Path $scriptDir "malo.exe")) {
    # Exécution directement depuis une archive GitHub Release décompressée
    $srcBin = Join-Path $scriptDir "malo.exe"
} elseif (Test-Path -LiteralPath (Join-Path $repoRoot "target\release\malo.exe")) {
    $srcBin = Join-Path $repoRoot "target\release\malo.exe"
} else {
    Write-Host "[malo] Compilation release (--locked)..."
    Push-Location $repoRoot
    try {
        cargo build --release --locked
        if ($LASTEXITCODE -ne 0) { throw "Échec compilation cargo build --release --locked" }
    } finally {
        Pop-Location
    }
    $srcBin = Join-Path $repoRoot "target\release\malo.exe"
}

if (-not (Test-Path -LiteralPath $srcBin)) {
    throw "Binaire malo.exe introuvable : $srcBin"
}

New-Item -ItemType Directory -Path $binDir -Force | Out-Null
$tmpBin = Join-Path $binDir ".malo.install.$PID.tmp"
try {
    Copy-Item -LiteralPath $srcBin -Destination $tmpBin -Force
    Move-Item -LiteralPath $tmpBin -Destination $targetBin -Force
} finally {
    if (Test-Path -LiteralPath $tmpBin -PathType Leaf -ErrorAction SilentlyContinue) {
        Remove-Item -LiteralPath $tmpBin -Force -ErrorAction SilentlyContinue
    }
}
Write-Host "[malo] Binaire installé : $targetBin"

# Icône officielle pour les notifications Windows 11 (en-tête uniquement, zéro image dans le corps)
$iconSrc = Join-Path $scriptDir "malo-icon.png"
if (-not (Test-Path -LiteralPath $iconSrc)) {
    $iconSrc = Join-Path $repoRoot "crates\malo-os\assets\malo-icon-128.png"
}
if (-not (Test-Path -LiteralPath $iconSrc)) {
    $iconSrc = Join-Path $repoRoot "docs\media\malo-icon.png"
}
$iconDest = Join-Path $InstallRoot "malo-icon.png"
if (Test-Path -LiteralPath $iconSrc) {
    Copy-Item -LiteralPath $iconSrc -Destination $iconDest -Force
}

# Enregistrement HKCU (espace utilisateur) de l'identité de notification `Malo`
$regPath = "HKCU:\Software\Classes\AppUserModelId\Malo.Security"
New-Item -Path $regPath -Force | Out-Null
New-ItemProperty -Path $regPath -Name "DisplayName" -Value "Malo" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $regPath -Name "ShowInSettings" -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $regPath -Name "IconBackgroundColor" -Value "FF1D4ED8" -PropertyType String -Force | Out-Null
if (Test-Path -LiteralPath $iconDest) {
    New-ItemProperty -Path $regPath -Name "IconUri" -Value $iconDest -PropertyType String -Force | Out-Null
}

# Ajout idempotent de %LOCALAPPDATA%\Malo\bin au PATH utilisateur (préserve REG_EXPAND_SZ et les %VAR%)
$binNorm = $binDir.TrimEnd('\')
$envKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Environment")
if ($null -eq $envKey) {
    throw "Impossible d'ouvrir la clé de registre HKCU:\Environment."
}
$pathUpdated = $false
try {
    $rawUserPath = $envKey.GetValue("Path", $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $valueKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
    $userPath = ""
    if ($null -ne $rawUserPath) {
        $valueKind = $envKey.GetValueKind("Path")
        if (($valueKind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) -and ($valueKind -ne [Microsoft.Win32.RegistryValueKind]::String)) {
            throw "Type inattendu pour HKCU:\Environment\Path : $valueKind"
        }
        $userPath = [string]$rawUserPath
    }
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($userPath)) {
        $entries = @($userPath.Split(";") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ([Environment]::ExpandEnvironmentVariables($entry).TrimEnd('\') -ieq $binNorm) {
            $alreadyPresent = $true
            break
        }
    }
    if (-not $alreadyPresent) {
        $newUserPath = (($entries + $binDir) -join ";")
        $envKey.SetValue("Path", $newUserPath, $valueKind)
        $pathUpdated = $true
        Write-Host "[malo] Ajouté au PATH utilisateur : $binDir (rouvrez votre terminal pour l'appliquer)."
    } else {
        Write-Host "[malo] PATH utilisateur OK ($binDir déjà présent)."
    }
} finally {
    $envKey.Dispose()
}
if ($pathUpdated) {
    try {
        if (-not ("Malo.Install.NativeMethods" -as [type])) {
            Add-Type -Namespace "Malo.Install" -Name "NativeMethods" -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern System.IntPtr SendMessageTimeout(
    System.IntPtr hWnd,
    uint Msg,
    System.UIntPtr wParam,
    string lParam,
    uint fuFlags,
    uint uTimeout,
    out System.UIntPtr lpdwResult);
"@
        }
        $broadcastResult = [UIntPtr]::Zero
        $sent = [Malo.Install.NativeMethods]::SendMessageTimeout(
            [IntPtr]0xffff,
            [uint32]0x001A,
            [UIntPtr]::Zero,
            "Environment",
            [uint32]0x0002,
            [uint32]5000,
            [ref]$broadcastResult
        )
        if ($sent -eq [IntPtr]::Zero) {
            Write-Warning "[malo] Notification WM_SETTINGCHANGE incomplète ou expirée."
        }
    } catch {
        Write-Warning "[malo] Notification WM_SETTINGCHANGE non envoyée : $($_.Exception.Message)"
    }
}

# Raccourci Menu Démarrer (optionnel)
if (-not $SkipShortcut) {
    $startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    if (Test-Path -LiteralPath $startMenu) {
        $wsh = New-Object -ComObject WScript.Shell
        $lnk = $wsh.CreateShortcut((Join-Path $startMenu "Malo.lnk"))
        $lnk.TargetPath = $targetBin
        $lnk.Arguments = "gui"
        $lnk.WorkingDirectory = $InstallRoot
        $lnk.Description = "Malo — Suite locale de sécurité déterministe"
        $lnk.Save()
        Write-Host "[malo] Raccourci Menu Démarrer créé."
    }
}

& $targetBin --version
if ($LASTEXITCODE -ne 0) { throw "Échec exécution malo --version (code $LASTEXITCODE)" }
if (-not [string]::IsNullOrWhiteSpace($InitRepo)) {
    & $targetBin init --install-hook '--' $InitRepo
    if ($LASTEXITCODE -ne 0) { throw "Échec exécution malo init (code $LASTEXITCODE)" }
}
if (-not $SkipDoctor) {
    & $targetBin doctor
    if ($LASTEXITCODE -ne 0) { throw "Échec exécution malo doctor (code $LASTEXITCODE)" }
}
Write-Host "[malo] Installation Windows terminée avec succès."
