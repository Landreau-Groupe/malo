#!/usr/bin/env bash
# Installateur automatisé et déterministe de `malo` (Linux, WSL2 et macOS).
# Zéro téléchargement pipe-shell, zéro privilège administrateur requis (espace utilisateur par défaut).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

PREFIX="${HOME}/.local"
FROM_BINARY=""
INSTALL_DESKTOP=1
RUN_DOCTOR=1
INIT_REPO=""
IMPORT_SSH=0
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage : ./scripts/install.sh [OPTIONS]

Installe proprement le binaire unique `malo`, son icône officielle et son lanceur bureau
dans l'espace utilisateur (sans sudo, installation atomique).

Options :
  --prefix <DIR>          Préfixe d'installation (défaut : ~/.local -> ~/.local/bin/malo)
  --from-binary <PATH>    Installe un binaire `malo` déjà compilé au lieu de lancer `cargo build`
  --no-build              Réutilise `./target/release/malo` s'il existe déjà
  --no-desktop            N'installe pas le lanceur bureau (.desktop Linux / Malo.app macOS)
  --init-repo <DIR>       Exécute `malo init <DIR> --install-hook` après l'installation
  --import-ssh            Importe les hôtes de `~/.ssh/config` via `malo ssh host import`
  --no-doctor             Ne lance pas `malo doctor` en fin d'installation
  -h, --help              Affiche cette aide
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --prefix)
            [ "$#" -ge 2 ] || { echo "Erreur : --prefix exige un dossier." >&2; exit 2; }
            PREFIX="$2"
            shift 2
            ;;
        --from-binary)
            [ "$#" -ge 2 ] || { echo "Erreur : --from-binary exige un chemin." >&2; exit 2; }
            FROM_BINARY="$2"
            shift 2
            ;;
        --no-build)
            SKIP_BUILD=1
            shift
            ;;
        --no-desktop)
            INSTALL_DESKTOP=0
            shift
            ;;
        --init-repo)
            [ "$#" -ge 2 ] || { echo "Erreur : --init-repo exige un dossier." >&2; exit 2; }
            INIT_REPO="$2"
            shift 2
            ;;
        --import-ssh)
            IMPORT_SSH=1
            shift
            ;;
        --no-doctor)
            RUN_DOCTOR=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Erreur : option inconnue '$1'. Utilisez --help." >&2
            exit 2
            ;;
    esac
done

BIN_DIR="${PREFIX}/bin"
TARGET_BIN="${BIN_DIR}/malo"
OS_NAME="$(uname -s)"

# Empêche l'injection de clés dans malo.desktop via un retour à la ligne dans --prefix.
if [ "$INSTALL_DESKTOP" -eq 1 ] && [ "$OS_NAME" = "Linux" ]; then
    case "$TARGET_BIN" in
        *$'\n'*|*$'\r'*)
            echo "Erreur : --prefix ne doit pas contenir de retour à la ligne." >&2
            exit 2
            ;;
    esac
fi

# 1. Localisation ou compilation release du binaire unique `malo`
if [ -n "$FROM_BINARY" ]; then
    SRC_BIN="$FROM_BINARY"
elif [ -x "${SCRIPT_DIR}/malo" ]; then
    # Exécution directement depuis une archive GitHub Release décompressée
    SRC_BIN="${SCRIPT_DIR}/malo"
elif [ "$SKIP_BUILD" -eq 1 ] && [ -x "${REPO_ROOT}/target/release/malo" ]; then
    SRC_BIN="${REPO_ROOT}/target/release/malo"
else
    if ! command -v cargo >/dev/null 2>&1; then
        if [ -x "${HOME}/.cargo/bin/cargo" ]; then
            export PATH="${HOME}/.cargo/bin:${PATH}"
        else
            echo "Erreur : cargo introuvable dans PATH. Installez Rust ou utilisez --from-binary." >&2
            exit 2
        fi
    fi
    echo "[malo] Compilation release (--locked)..."
    (cd "$REPO_ROOT" && cargo build --release --locked)
    SRC_BIN="${REPO_ROOT}/target/release/malo"
fi

if [ ! -f "$SRC_BIN" ] || [ ! -x "$SRC_BIN" ]; then
    echo "Erreur : binaire exécutable introuvable : $SRC_BIN" >&2
    exit 2
fi

# 2. Installation atomique dans <PREFIX>/bin/malo (aucun remplacement partiel en place)
mkdir -p "$BIN_DIR"
TMP_BIN="${BIN_DIR}/.malo.install.$$.tmp"
trap 'rm -f "$TMP_BIN"' EXIT
install -m 0755 "$SRC_BIN" "$TMP_BIN"
mv -f "$TMP_BIN" "$TARGET_BIN"
trap - EXIT
echo "[malo] Binaire installé : $TARGET_BIN"

# 3. Intégration bureau propre (icône + .desktop Linux/WSL2 ou Malo.app macOS)
if [ -f "${SCRIPT_DIR}/malo-icon.png" ]; then
    ICON_PNG="${SCRIPT_DIR}/malo-icon.png"
elif [ -f "${REPO_ROOT}/docs/media/malo-icon.png" ]; then
    ICON_PNG="${REPO_ROOT}/docs/media/malo-icon.png"
else
    ICON_PNG=""
fi
if [ "$INSTALL_DESKTOP" -eq 1 ]; then
    if [ "$OS_NAME" = "Linux" ]; then
        ICON_DIR="${HOME}/.local/share/icons/hicolor/128x128/apps"
        APP_DIR="${HOME}/.local/share/applications"
        mkdir -p "$ICON_DIR" "$APP_DIR"
        if [ -f "${SCRIPT_DIR}/malo-icon.png" ]; then
            install -m 0644 "${SCRIPT_DIR}/malo-icon.png" "${ICON_DIR}/malo.png"
        elif [ -f "${REPO_ROOT}/crates/malo-os/assets/malo-icon-128.png" ]; then
            install -m 0644 "${REPO_ROOT}/crates/malo-os/assets/malo-icon-128.png" "${ICON_DIR}/malo.png"
        elif [ -n "$ICON_PNG" ] && [ -f "$ICON_PNG" ]; then
            install -m 0644 "$ICON_PNG" "${ICON_DIR}/malo.png"
        fi
        # Quote et échappe Exec= selon la spécification freedesktop Desktop Entry
        # (échappement Exec entre guillemets doubles, doublage des %, puis couche string).
        EXEC_BIN="$TARGET_BIN"
        EXEC_BIN="${EXEC_BIN//\\/\\\\}"
        EXEC_BIN="${EXEC_BIN//\"/\\\"}"
        EXEC_BIN="${EXEC_BIN//\`/\\\`}"
        EXEC_BIN="${EXEC_BIN//\$/\\\$}"
        EXEC_BIN="${EXEC_BIN//%/%%}"
        EXEC_BIN="${EXEC_BIN//\\/\\\\}"
        cat > "${APP_DIR}/malo.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Malo
Comment=Suite locale de sécurité déterministe pour agents IA
Exec="${EXEC_BIN}" gui
Icon=malo
Terminal=false
Categories=System;Security;Utility;
StartupWMClass=malo
EOF
        chmod 0644 "${APP_DIR}/malo.desktop"
        echo "[malo] Lanceur bureau installé : ${APP_DIR}/malo.desktop"
    elif [ "$OS_NAME" = "Darwin" ]; then
        APP_BUNDLE="${HOME}/Applications/Malo.app"
        mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"
        install -m 0755 "$TARGET_BIN" "${APP_BUNDLE}/Contents/MacOS/malo"
        if [ -f "$ICON_PNG" ] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
            TMP_ICONSET_DIR="$(mktemp -d)"
            trap 'rm -rf -- "$TMP_ICONSET_DIR"' EXIT
            TMP_ICONSET="${TMP_ICONSET_DIR}/Malo.iconset"
            mkdir -p "$TMP_ICONSET"
            for sz in 16 32 128 256 512; do
                sips -z "$sz" "$sz" "$ICON_PNG" --out "${TMP_ICONSET}/icon_${sz}x${sz}.png" >/dev/null
                sz2=$((sz * 2))
                if [ "$sz2" -le 512 ]; then
                    sips -z "$sz2" "$sz2" "$ICON_PNG" --out "${TMP_ICONSET}/icon_${sz}x${sz}@2x.png" >/dev/null
                fi
            done
            iconutil -c icns "$TMP_ICONSET" -o "${APP_BUNDLE}/Contents/Resources/Malo.icns"
            rm -rf -- "$TMP_ICONSET_DIR"
            trap - EXIT
        fi
        # Version lue dynamiquement depuis le manifeste workspace (jamais codée en dur) ;
        # en mode archive GitHub Release (sans Cargo.toml), repli sur `malo --version`.
        MALO_VERSION=""
        if [ -f "${REPO_ROOT}/Cargo.toml" ]; then
            MALO_VERSION="$(sed -n 's/^version = "\([^"]*\)".*/\1/p' "${REPO_ROOT}/Cargo.toml" | head -n 1)"
        fi
        if [ -z "$MALO_VERSION" ]; then
            MALO_VERSION="$("$TARGET_BIN" --version 2>/dev/null | awk '{print $NF}')"
        fi
        [ -n "$MALO_VERSION" ] || MALO_VERSION="0.0.0"
        # Échappe les caractères spéciaux XML avant interpolation dans Info.plist.
        MALO_VERSION_XML="$(printf '%s' "$MALO_VERSION" | LC_ALL=C sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' -e "s/'/\&apos;/g")"
        cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>fr</string>
  <key>CFBundleExecutable</key>
  <string>malo</string>
  <key>CFBundleIconFile</key>
  <string>Malo</string>
  <key>CFBundleIdentifier</key>
  <string>com.landreau.malo</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Malo</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${MALO_VERSION_XML}</string>
  <key>CFBundleVersion</key>
  <string>${MALO_VERSION_XML}</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF
        echo "[malo] Bundle macOS installé : ${APP_BUNDLE}"
    fi
fi

# 4. Vérification PATH
case ":${PATH}:" in
    *":${BIN_DIR}:"*)
        echo "[malo] PATH OK (${BIN_DIR} présent)."
        ;;
    *)
        echo "[malo] NOTE : ajoutez '${BIN_DIR}' à votre PATH :"
        echo "  export PATH=\"${BIN_DIR}:\$PATH\""
        ;;
esac

# 5. Vérification version, import SSH optionnel, gouvernance dépôt optionnelle et doctor
"$TARGET_BIN" --version

if [ "$IMPORT_SSH" -eq 1 ]; then
    echo "[malo] Import des hôtes SSH depuis ~/.ssh/config..."
    "$TARGET_BIN" ssh host import
fi

if [ -n "$INIT_REPO" ]; then
    echo "[malo] Initialisation de la gouvernance sur ${INIT_REPO}..."
    "$TARGET_BIN" init --install-hook -- "$INIT_REPO"
fi

if [ "$RUN_DOCTOR" -eq 1 ]; then
    echo "[malo] Diagnostic environnement :"
    "$TARGET_BIN" doctor
fi

echo "[malo] Installation terminée avec succès."
