<div align="center">

<img src="docs/media/malo-hero.gif" alt="Malo — Suite SI locale déterministe (Mascotte 3D animée)" width="720" />

# Malo

**Le garde-fou local, 100 % déterministe, qui protège vos fichiers, vos serveurs SSH, vos secrets et vos dépôts face aux agents IA.**

[![Rust 2024](https://img.shields.io/badge/Rust-Edition_2024-orange?logo=rust)](Cargo.toml)
[![Binaire unique](https://img.shields.io/badge/Binaire-Unique_malo-16a34a)](crates/malo-cli/Cargo.toml)
[![Zéro IA · Zéro Réseau](https://img.shields.io/badge/Zéro_IA-Zéro_Réseau_Sortant-0284c7)](deny.toml)
[![UI Native Slint](https://img.shields.io/badge/GUI-Slint_100%25_Rust-6366f1)](crates/malo-ui/Cargo.toml)
[![Licences](https://img.shields.io/badge/Licence-MIT_OR_Apache--2.0_%2B_Slint-64748b)](LICENSE)

[Pourquoi Malo ?](#-pourquoi-malo-) · [Aperçu visuel](#-interface-native--pop-ups-fail-closed) · [Installation](#-installation-rapide) · [Coffre Secrets](#-coffre-à-secrets-chiffré--injection-aveugle) · [Niveaux 1 / 2 / 3](#-les-3-niveaux-de-sécurité-progressifs) · [Commandes CLI](#-référence-complète-des-commandes)

</div>

---

## 🎯 Pourquoi Malo ?

Les agents IA de développement (Antigravity, Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot) exécutent des commandes, lisent des fichiers et manipulent vos dépôts à grande vitesse. **Malo** pose une frontière de sécurité **locale, transparente et strictement déterministe** entre eux et vos actifs critiques :

- **Zéro IA embarquée, zéro appel réseau sortant, zéro télémétrie** (vérifié à la compilation via [`deny.toml`](deny.toml)).
- **Un seul exécutable : `malo`** — les commandes CLI répondent en quelques millisecondes (`4–15 ms`) sans charger l'interface graphique ; `malo gui` et `malo popup` initialisent Slint paresseusement (rendu logiciel pur Rust, zéro WebView/Electron/GPU).
- **Mode portable par défaut (Niveau 1)** — zéro droit administrateur, zéro modification du système d'exploitation.
- **Échec sécurisé (*fail-closed*)** — tout délai dépassé, anomalie de chemin, commande obfusquée ou absence d'affichage bascule automatiquement en **Refus**.
- **Conforme aux 7 principes ANSSI v1.0 et au modèle STRIDE ENISA v0.4** (voir [`docs/SPEC.md`](docs/SPEC.md)).

<div align="center">
  <img src="docs/media/malo-3d-showcase.gif" alt="Les 6 piliers de sécurité de Malo en 3D animée" width="760" />
</div>

---

## 🖥️ Interface native & Pop-ups *Fail-Closed*

`malo gui` embarque **11 spritesheets 3D animés pré-rendus** (total **225 Kio** compressés, 0 % CPU au repos grâce à un `Timer` Slint borné), un mode Clair et un mode Sombre synchronisés jusque dans les pop-ups, et 7 vues complètes câblées en direct sur `malo-core`.

### Tableau de bord temps réel (`malo gui` — Mode Clair)

<div align="center">
  <img src="docs/media/malo-gui-live.gif" alt="Tableau de bord Malo en direct (animation 3D et journal SHA-256)" width="860" />
</div>

### Coffre à Secrets chiffré (`malo gui` — Mode Sombre)

<div align="center">
  <img src="docs/media/malo-gui-vault-dark.png" alt="Coffre à secrets Malo en mode sombre" width="860" />
</div>

### Fenêtres d'approbation & Saisie masquée à la demande (`malo popup`)

- Focus clavier initial toujours placé sur **Refuser (défaut)** + délai anti-validation réflexe de **500 ms** avant déverrouillage des boutons d'autorisation.
- Compte à rebours fluide (`30 s` par défaut → **refus automatique**).
- Motif déclaré par l'agent isolé dans un encart séparé **« Déclaration de l'appelant — non vérifiée »**.

<div align="center">
  <img src="docs/media/malo-popups.png" alt="Pop-up d'approbation SSH et pop-up de saisie masquée d'un secret" width="900" />
</div>

---

## 🔐 Coffre à Secrets chiffré & Injection aveugle

L'agent IA peut utiliser vos mots de passe, clés API et tokens **sans jamais pouvoir les lire**, ni dans la mémoire du coffre, ni dans les sorties `stdout`/`stderr` :

```mermaid
sequenceDiagram
    actor Humain
    participant Agent as Agent IA
    participant Malo as malo vault exec
    participant Vault as Coffre (ChaCha20-Poly1305)
    participant Cmd as Outil cible (ex. curl)

    Agent->>Malo: malo vault exec --secret stripe-api-dev -- curl https://api.stripe.com/v1/balance
    Note over Malo: Filtre anti-exfiltration (zéro shell, zéro env/printenv/bash)
    alt Secret absent du coffre
        Malo->>Humain: Ouvre SecretPromptWindow (champ masqué Ctrl/Cmd+V)
        Humain-->>Malo: Colle le secret (Utiliser une fois ou Enregistrer & utiliser)
    else Secret déjà chiffré dans le coffre
        Malo->>Humain: Ouvre ApprovalPopupWindow (commande canonique exacte)
        Humain-->>Malo: Autorise une fois (sinon Refus -> exit 3)
    end
    Malo->>Vault: Déchiffre en mémoire Zeroizing (uniquement après accord humain)
    Malo->>Cmd: env_clear() + PATH fixe + $STRIPE_API_DEV (argv direct, setpgid)
    Cmd-->>Malo: stdout / stderr (borné 16 Mio fail-closed)
    Note over Malo: Scrubber 1-passe (brut, Base64, URL, JSON, Hex, inversé)
    Malo-->>Agent: Sortie nettoyée (toute fuite -> [MALO-SECRET-MASQUÉ:stripe-api-dev])
```

- **Chiffrement au repos** : `ChaCha20-Poly1305` (AEAD) avec clé CSPRNG 256 bits (`vault.key` en `0600` sous verrou `.vault.key.lock`), AAD lié au nom/type/variable, unicité stricte des nonces et empreinte salée `keyed:<12 hex>`.
- **Saisie à la volée** : `malo vault request --name <nom>` ou `malo vault exec --secret <nom>` ouvre automatiquement la fenêtre masquée si un identifiant manque — il suffit de coller (`Ctrl/Cmd+V`).
- **Zéro fuite en sortie** : un scrubber en une passe non-chevauchante masque automatiquement le secret sous forme brute, Base64 (standard/URL-safe), URL-encodée, JSON (`/` et `\/`), hexadécimale et inversée.

---

## 🛡️ Les 3 niveaux de sécurité progressifs

Aucun changement système n'est appliqué sans votre choix explicite :

| Niveau | Nom | Privilèges | Ce qui est actif | Statut par OS |
|---|---|---|---|---|
| **1** *(défaut)* | **Portable** | Utilisateur | `init`, `check`, `ssh`, `vault`, `guard test-rule/dry-run`, `audit`, `doctor`, `gui` — zéro modif OS | Linux, WSL2, macOS, Windows |
| **2** | **Renforcé** | Utilisateur *(opt-in)* | Niveau 1 + démon IPC local authentifié (`0` port TCP, `SO_PEERCRED`/`getpeereid`), journal d'audit obligatoire, `chmod 700` dossiers protégés, hook Git `pre-commit` assisté | Linux, WSL2, macOS *(Named Pipe Windows planifié)* |
| **3** | **Bouclier Système** | Élévation **manuelle** documentée | Niveau 2 + interception réelle `read`/`write` sur dossiers centralisés et fichiers dispersés (`fanotify` `FAN_OPEN_PERM`), règles lecture seule `root`, kill-switch figé `/run/malo/disable` | **Linux / WSL2 actif** · macOS (`LaunchDaemon` modèle, `LevelUnavailable`) · Windows (script ACL généré, broker Win32 planifié) |

> [!IMPORTANT]
> `malo` n'exécute **jamais** `sudo`, UAC, `curl | sh`, `eval` ou `powershell -EncodedCommand`. Les scripts Niveau 3 sont générés pour **relecture humaine** via `malo level script --os linux|macos|windows` (détails dans [`docs/INSTALL_LEVEL3.md`](docs/INSTALL_LEVEL3.md)).

---

## 🚀 Installation rapide

### Prérequis de compilation

- **Rust** (toolchain stable, édition 2024 — `rustc >= 1.95`)
- **Linux / WSL2** (bibliothèques système pour le renderer logiciel Slint) :

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libxkbcommon-dev libxkbcommon-x11-0 libwayland-dev libfontconfig1-dev
```

### Compiler le binaire unique `malo`

```bash
git clone <url-du-depot> malo
cd malo
cargo build --release --locked
```

Un **unique exécutable** est produit : `./target/release/malo` (~15,8 Mio, zéro second binaire `malo-gui`).

### Mode portable en 1 seconde

Placez un fichier vide `.malo-portable` (ou un `malo.toml`) à côté de `malo`, ou passez `--portable` : 100 % des configurations, règles, coffre et journaux restent confinés dans ce dossier (zéro écriture dans `~/.config` ou `%APPDATA%`).

---

## ⚡ Démarrage express (5 minutes)

```bash
# 1. Ouvrir l'interface graphique native complète
./target/release/malo gui

# 2. Gouverner un dépôt pour TOUS les agents IA (AGENTS.md, CLAUDE.md, GEMINI.md, Cursor, Copilot)
./target/release/malo init ./mon-projet --install-hook

# 3. Vérifier l'intégrité SHA-256, les secrets, l'obfuscation et les symlinks (sortie texte, JSON ou SARIF)
./target/release/malo check ./mon-projet
./target/release/malo check ./mon-projet --staged --format sarif

# 4. Déclarer un hôte SSH et tester le filtre anti-obfuscation
./target/release/malo ssh host add --alias dev-api --env dev --target dev@10.0.10.21
./target/release/malo ssh exec --host dev-api --reason "Santé serveur" --dry-run -- "uptime" -- "df -h"
./target/release/malo ssh exec --host dev-api --reason "Test blocage" -- "echo id | base64 -d | bash"

# 5. Enregistrer un secret chiffré et l'injecter aveuglément sans que l'IA ne le lise
./target/release/malo vault set stripe-api-dev --kind api-key --description "Clé paiement dev"
./target/release/malo vault list
./target/release/malo vault exec --secret stripe-api-dev --reason "Solde API" -- curl -sS https://api.stripe.com/v1/balance

# 6. Tester une règle de protection fichiers & vérifier l'intégrité cryptographique de l'audit
./target/release/malo guard test-rule /chemin/vers/.env read
./target/release/malo audit verify
./target/release/malo doctor
```

---

## 📖 Référence complète des commandes

Options globales applicables à toutes les sous-commandes : `--portable`, `--config <FICHIER>` *(interdit au Niveau 3)*, `--version`, `--help`.

| Commande | Rôle | Options clés |
|---|---|---|
| `malo init [dossier]` | Détecte la stack (`Cargo.toml`, `package.json`, `pyproject.toml`, Frappe `hooks.py`, `go.mod`, Docker, CI), crée `.malo/rules.md`, synchronise les 5 adaptateurs IA sans écraser vos sections métier (`<!-- malo:begin/end -->`) et scelle `.malo/manifest.sha256` | `--targets all\|agents,claude,gemini,cursor,copilot`, `--install-hook`, `--dry-run`, `--profile standard\|strict` |
| `malo check [dossier]` | Vérifie `.malo/manifest.sha256`, détecte secrets/clés privées/haute entropie, commandes obfusquées et symlinks sortants (zéro valeur brute de secret affichée) | `--staged`, `--format text\|json\|sarif` |
| `malo ssh host <add\|list\|remove>` | Gère les hôtes SSH typés (`dev`, `staging`, `prod` bloqué par défaut) | `--alias`, `--env dev\|staging\|prod`, `--target` |
| `malo ssh exec` | Filtre lexical POSIX anti-obfuscation (max 5 commandes / 1 000 car.) puis approbation humaine | `--host`, `--reason`, `--dry-run`, `--mock-decision allow\|deny`, `-- <cmd1> [-- <cmd2>...]` |
| `malo vault <set\|list\|remove\|request\|exec>` | Coffre chiffré `ChaCha20-Poly1305`, demande interactive de secret manquant, injection aveugle et scrubber multi-encodages | `--kind api-key\|token\|password\|generic`, `--env-var`, `--from-stdin`, `--secret <nom[=VAR]>`, `--no-prompt`, `--dry-run`, `--mock-decision` |
| `malo guard <status\|check-config\|test-rule\|add-dir\|add-file\|dry-run\|daemon>` | Protection dossiers centralisés + 17 globs de fichiers sensibles par défaut (`**/.env`, `**/.ssh/id_*`, `**/vault.key`, etc.) + démon IPC N2 / `fanotify` N3 | `--label`, `--allow-ttl`, `--max-requests` |
| `malo audit <tail\|verify\|export>` | Journal JSONL append-only chaîné SHA-256 + détection d'altération/troncature + export sécurisé anti-injection CSV | `-n <lignes>`, `--format json\|csv`, `--output <fichier>` |
| `malo status` | Affiche un résumé immédiat (niveau actif, mode, règles, audit, démon IPC) | — |
| `malo level <show\|preview\|set\|script>` | Consulte, prévisualise ou change le niveau `1`/`2` ; génère le script Niveau 3 à relire par un humain | `--os linux\|macos\|windows`, `--bin <chemin>` |
| `malo doctor` | Diagnostic environnement (permissions, `fanotify`/WSL2, audit, coffre `vault.key`, session graphique, kill-switch) | — |
| `malo gui` | Lance l'interface graphique native Slint (7 vues, clair/sombre, 3D animée) | — |
| `malo popup` | Fenêtre compacte fail-closed (aperçu ou pont stdio anonyme) | `--stdio-approval`, `--stdio-secret-prompt`, `--demo-secret` |

### Codes retour déterministes

| Code | Signification |
|---|---|
| `0` | Succès / aucune alerte / décision autorisée |
| `1` | Alerte de sécurité (`check`, `audit verify`, `doctor`), règle protégée (`guard test-rule`) ou blocage pré-pop-up (`ssh`, `vault exec`) |
| `2` | Erreur de configuration, d'arguments, de schéma, de permission ou d'environnement |
| `3` | Refus explicite de l'opérateur humain (ou délai dépassé) dans `malo ssh exec`, `malo vault exec` ou `malo vault request` |

---

## 🏗️ Architecture du workspace

```mermaid
flowchart LR
    CLI["malo-cli\n(binaire unique malo)\n#![forbid(unsafe_code)]"]
    UI["malo-ui\n(Slint logiciel + 11 sprites 3D)\n#![deny(unsafe_code)] / #[forbid] manuscrit"]
    IPC["malo-ipc\n(socket Unix / Named Pipe)\n#![forbid(unsafe_code)]"]
    OS["malo-os\n(fanotify, fs_safe, vault_fs)\nunsafe minimal // SAFETY:"]
    CORE["malo-core\n(policy, ssh, vault, audit, init, check)\n#![forbid(unsafe_code)]"]

    CLI --> UI
    CLI --> IPC
    CLI --> OS
    CLI --> CORE
    UI --> CORE
    UI --> IPC
    UI --> OS
    IPC --> CORE
    IPC --> OS
    OS --> CORE
```

| Crate | Rôle | `unsafe` |
|---|---|---|
| [`crates/malo-core`](crates/malo-core) | Domaine pur (0 dépendance OS/GUI) : policy engine, canonisation chemins, `init`/`check`, filtre SSH, chiffrement Vault + scrubber 1-passe, chaîne SHA-256, protocole IPC | Interdit (`#![forbid(unsafe_code)]`) |
| [`crates/malo-os`](crates/malo-os) | Intégrations OS : `fanotify` `FAN_OPEN_PERM`, `O_NOFOLLOW`, `flock`, `termios`, `vault.key` `0600`, `setpgid`, `SO_PEERCRED`, scripts Niveau 3 | Minimal, documenté `// SAFETY:` |
| [`crates/malo-ipc`](crates/malo-ipc) | Canal IPC local authentifié (`0` port TCP), trames JSON bornées (`64 Kio`), réponses d'approbation strictement par canal anonyme + nonce CSPRNG | Interdit (`#![forbid(unsafe_code)]`) |
| [`crates/malo-ui`](crates/malo-ui) | Interface Slint (`renderer-software`), 11 spritesheets 3D animés (`225 Kio`), 7 vues, 2 fenêtres pop-up fail-closed | Interdit sur tout code manuscrit *(isolé au code généré `slint-build`)* |
| [`crates/malo-cli`](crates/malo-cli) | Point d'entrée unique `[[bin]] name = "malo"` avec chargement paresseux de Slint | Interdit (`#![forbid(unsafe_code)]`) |

---

## 🧪 Qualité, Audits & Documentation détaillée

Le dépôt suit une discipline de vérification continue (CI multi-OS Linux/macOS/Windows, `cargo fmt`, `cargo clippy -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::pedantic`, `cargo audit`, `cargo deny check`, SBOM CycloneDX) et a passé **6 cycles de double-revue + un audit multi-agents complet (41 agents)** :

- 📐 **Architecture, menace STRIDE & protocole** : [`docs/SPEC.md`](docs/SPEC.md)
- 🔒 **Installation manuelle & retour arrière Niveau 3** : [`docs/INSTALL_LEVEL3.md`](docs/INSTALL_LEVEL3.md)
- 📋 **Journal complet des revues de sécurité & corrections** : [`docs/REVIEW_LOG.md`](docs/REVIEW_LOG.md)
- ⚖️ **Licences & attributions** : [`LICENSE`](LICENSE) (`MIT OR Apache-2.0`) · [`NOTICE`](NOTICE) (`LicenseRef-Slint-Royalty-free-2.0`)
