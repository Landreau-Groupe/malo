#!/usr/bin/env bash
# Désinstallateur propre de `malo` (conserve la configuration, le coffre et l'audit par défaut).
set -euo pipefail

PREFIX="${HOME}/.local"
PURGE_STATE=0

usage() {
    cat <<'EOF'
Usage : ./scripts/uninstall.sh [OPTIONS]

Supprime le binaire `malo` et ses lanceurs bureau. Par défaut, votre configuration,
votre coffre à secrets et votre journal d'audit sont conservés.

Options :
  --prefix <DIR>   Préfixe d'installation (défaut : ~/.local)
  --purge          Supprime également les dossiers de configuration et d'état utilisateur
  -h, --help       Affiche cette aide
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --prefix)
            [ "$#" -ge 2 ] || { echo "Erreur : --prefix exige un dossier." >&2; exit 2; }
            PREFIX="$2"
            shift 2
            ;;
        --purge)
            PURGE_STATE=1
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

OS_NAME="$(uname -s)"
CONFIG_BASE=""
STATE_BASE=""
if [ "$PURGE_STATE" -eq 1 ] && [ "$OS_NAME" != "Darwin" ]; then
    CONFIG_BASE="${XDG_CONFIG_HOME:-${HOME}/.config}"
    STATE_BASE="${XDG_STATE_HOME:-${HOME}/.local/state}"
    case "$CONFIG_BASE" in
        /*) ;;
        *)
            echo "Erreur : XDG_CONFIG_HOME doit être un chemin absolu." >&2
            exit 2
            ;;
    esac
    case "$STATE_BASE" in
        /*) ;;
        *)
            echo "Erreur : XDG_STATE_HOME doit être un chemin absolu." >&2
            exit 2
            ;;
    esac
fi

rm -f "${PREFIX}/bin/malo"
rm -f "${HOME}/.local/share/applications/malo.desktop"
rm -f "${HOME}/.local/share/icons/hicolor/128x128/apps/malo.png"
if [ "$OS_NAME" = "Darwin" ]; then
    rm -rf "${HOME}/Applications/Malo.app"
fi

echo "[malo] Binaire et lanceurs bureau supprimés."

if [ "$PURGE_STATE" -eq 1 ]; then
    if [ "$OS_NAME" = "Darwin" ]; then
        rm -rf "${HOME}/Library/Application Support/Malo"
    else
        rm -rf -- "${CONFIG_BASE}/malo"
        rm -rf -- "${STATE_BASE}/malo"
    fi
    echo "[malo] Configuration, coffre et journaux utilisateur purgés."
else
    echo "[malo] Configuration, coffre et journaux conservés (ajoutez --purge pour tout effacer)."
fi
