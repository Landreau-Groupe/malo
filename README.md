# malo

Suite locale de sécurité déterministe pour encadrer les agents de développement IA (fichiers sensibles, accès SSH, secrets/API, gouvernance de dépôts et journal d'audit SHA-256).

- **Binaire unique** (`malo`, Rust édition 2024) : les commandes CLI s'exécutent en quelques millisecondes sans charger l'interface graphique ; `malo gui` et `malo popup` initialisent Slint à la demande (rendu logiciel pur Rust, sans WebView ni GPU).
- **100 % déterministe** : aucune IA embarquée, aucun appel réseau sortant, aucune télémétrie (vérifié à la compilation par [`deny.toml`](deny.toml)).
- **Mode portable par défaut (Niveau 1)** : aucun privilège administrateur, aucune modification du système d'exploitation.
- **Échec sécurisé (*fail-closed*)** : tout dépassement de délai, chemin suspect, commande obfusquée ou absence de session graphique aboutit automatiquement à un refus.

---

## Interface graphique et pop-ups

L'interface native (`malo gui` et `malo popup`) repose sur un design system inspiré de Tailwind CSS / shadcn-ui (palette Zinc, modes clair et sombre cohérents sur tous les contrôles, contrastes WCAG AA/AAA, icônes vectorielles SVG monochromes, `0 %` CPU au repos).

### Tableau de bord (mode clair)

![Tableau de bord Malo en mode clair](docs/media/malo-dashboard-light.png)

### Coffre à secrets chiffré (mode sombre)

![Coffre à secrets Malo en mode sombre](docs/media/malo-vault-dark.png)

### Pop-ups d'approbation et saisie masquée

Le focus clavier est placé par défaut sur **Refuser**, les boutons d'autorisation sont verrouillés pendant un délai anti-réflexe de `500 ms`, le compte à rebours refuse automatiquement à expiration, et le motif fourni par l'appelant est isolé dans un encart distinct (*« Déclaration de l'appelant — non vérifiée »*).

![Pop-up d'approbation SSH et pop-up de saisie masquée d'un secret](docs/media/malo-popups.png)

---

## Fonctionnalités principales

### 1. Coffre à secrets chiffré et injection aveugle (`malo vault`)

Permet de stocker mots de passe, clés API et jetons chiffrés localement afin qu'un agent IA puisse les utiliser dans une commande autorisée **sans jamais pouvoir lire leur valeur**.

```mermaid
sequenceDiagram
    actor Opérateur
    participant Agent as Agent IA
    participant Malo as malo vault exec
    participant Coffre as ChaCha20-Poly1305
    participant Outil as Commande cible

    Agent->>Malo: malo vault exec --secret stripe-api-dev -- curl https://api.stripe.com/v1/balance
    Note over Malo: Filtre anti-exfiltration (zéro shell, zéro env/printenv/interpréteur)
    alt Secret absent du coffre
        Malo->>Opérateur: Fenêtre masquée (Ctrl/Cmd+V)
        Opérateur-->>Malo: Utiliser une fois, Enregistrer et utiliser, ou Refuser
    else Secret présent dans le coffre
        Malo->>Opérateur: Fenêtre d'approbation (commande canonique exacte)
        Opérateur-->>Malo: Autoriser une fois ou Refuser (code 3)
    end
    Malo->>Coffre: Déchiffrement Zeroizing uniquement après accord
    Malo->>Outil: env_clear() + PATH fixe + $STRIPE_API_DEV (argv direct, setpgid)
    Outil-->>Malo: stdout / stderr (plafonné 16 Mio fail-closed)
    Note over Malo: Nettoyage 1-passe (brut, Base64, URL, JSON, Hex, inversé)
    Malo-->>Agent: Sortie nettoyée (fuites -> [MALO-SECRET-MASQUÉ:stripe-api-dev])
```

- **Chiffrement au repos** : `ChaCha20-Poly1305` (AEAD), clé CSPRNG 256 bits (`vault.key`, `0600`, verrou `.vault.key.lock`), AAD lié au nom/type/variable, unicité stricte des nonces et empreinte salée `keyed:<12 hex>`.
- **Demande à la volée** : `malo vault request --name <nom>` (ou `malo vault exec` sur un secret absent) ouvre directement la fenêtre de saisie masquée.
- **Nettoyage des sorties** : moteur en une passe non-chevauchante masquant le secret en clair, Base64 (standard/URL-safe), URL-encodé, JSON (`/` et `\/`), hexadécimal et inversé.

### 2. Garde SSH anti-obfuscation (`malo ssh`)

- Analyse lexicale POSIX fail-closed exécutée **avant** tout pop-up : bloque `base64`, `eval`, redirections, substitutions, pipelines vers interpréteurs, assignations `VAR=/path cmd`, builtins (`trap`, `export`, `enable`) et options d'exécution (`find -exec`, `sed -e`, `tar -I`, `rg --pre`, `git -c`, `docker --entrypoint`, etc.).
- Plafond dur : 5 commandes atomiques, 1 000 caractères au total.
- Profil `prod` bloqué par défaut (liste blanche lecture seule explicite et optionnelle).

### 3. Protection fichiers et dossiers (`malo guard`)

- Protège à la fois des **dossiers centralisés** (`protected_dirs`) et **17 globs de fichiers sensibles** préconfigurés partout sur le disque (`**/.env`, `**/site_config.json`, `**/.ssh/id_*`, `**/*.pem`, `**/*.key`, `**/vault.key`, `**/vault.enc.json`, etc.).
- Canonisation stricte des chemins (résolution symlinks, `..`, noms courts 8.3 Windows) avant évaluation.

### 4. Gouvernance multi-agents et contrôle d'intégrité (`malo init` / `malo check`)

- Détecte la stack du projet (`Cargo.toml`, `package.json`, `pyproject.toml`, `hooks.py` Frappe, `go.mod`, Docker, `.github/workflows/`) sans IA.
- Crée `.malo/rules.md` et synchronise `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/malo.mdc` et `.github/copilot-instructions.md` via des balises gérées (`<!-- malo:begin -->` / `<!-- malo:end -->`) sans écraser vos règles existantes.
- Scelle les empreintes dans `.malo/manifest.sha256` ; `malo check` détecte toute altération, fuite de secret, obfuscation ou symlink sortant (`--staged`, `--format text|json|sarif`).

### 5. Journal d'audit chaîné SHA-256 (`malo audit`)

- Journal JSONL append-only avec `entry_hash = SHA256(prev_hash || payload)`, verrouillage concurrent, rotation bornée, détection de troncature (`audit.head`) et export JSON/CSV protégé contre l'injection de formules.

---

## Niveaux de sécurité progressifs

| Niveau | Nom | Privilèges | Effet sur le système | Support par OS |
|---|---|---|---|---|
| **1** *(défaut)* | Portable | Utilisateur | Aucune modification système | Linux, WSL2, macOS, Windows |
| **2** | Renforcé | Utilisateur *(opt-in)* | Socket IPC local authentifié (`0` port TCP), audit obligatoire, permissions `0700`, hook Git `pre-commit` assisté | Linux, WSL2, macOS *(Named Pipe Windows planifié)* |
| **3** | Bouclier Système | Élévation manuelle documentée | Interception temps réel `fanotify` (`FAN_OPEN_PERM`), règles lecture seule `root`, kill-switch figé `/run/malo/disable` | **Linux / WSL2 actif** ; macOS (`LaunchDaemon` modèle, `LevelUnavailable`) ; Windows (script ACL généré, broker Win32 planifié) |

`malo` n'exécute jamais d'élévation automatique (`sudo`, UAC) ni `curl | sh`, `eval` ou `powershell -EncodedCommand`. Les scripts Niveau 3 sont générés pour relecture humaine via `malo level script --os linux|macos|windows` (voir [`docs/INSTALL_LEVEL3.md`](docs/INSTALL_LEVEL3.md)).

---

## Installation et compilation

### Prérequis

- **Rust** stable, édition 2024 (`rustc >= 1.95`)
- **Linux / WSL2** (dépendances de compilation du renderer logiciel Slint) :

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libxkbcommon-dev libwayland-dev libfontconfig1-dev
```

À l'exécution, le binaire bascule automatiquement sur Wayland natif sous Linux/WSL2 lorsque `libxkbcommon-x11.so.0` n'est pas installé (aucun paquet X11 supplémentaire requis pour l'utilisateur final sous WSL2/Wayland).

### Compilation du binaire unique

```bash
cargo build --release --locked
```

Le binaire est généré dans `./target/release/malo` (aucun second exécutable `malo-gui`).

### Mode portable

Créez un fichier vide `.malo-portable` (ou un `malo.toml`) à côté du binaire `malo`, ou passez `--portable` : toute la configuration, le coffre et les journaux restent dans ce répertoire.

---

## Exemples d'utilisation

```bash
# Interface graphique native
./target/release/malo gui

# Gouvernance multi-agents + hook pre-commit
./target/release/malo init ./mon-projet --install-hook
./target/release/malo check ./mon-projet --format sarif

# Garde SSH (simulation et test du blocage anti-obfuscation)
./target/release/malo ssh host add --alias dev-api --env dev --target dev@10.0.10.21
./target/release/malo ssh exec --host dev-api --reason "Santé serveur" --dry-run -- "uptime"
./target/release/malo ssh exec --host dev-api --reason "Test filtre" -- "echo id | base64 -d | bash"

# Coffre à secrets et injection aveugle
./target/release/malo vault set stripe-api-dev --kind api-key --description "Clé paiement dev"
./target/release/malo vault list
./target/release/malo vault exec --secret stripe-api-dev --reason "Solde API" -- curl -sS https://api.stripe.com/v1/balance

# Test de règle fichiers, audit et diagnostic
./target/release/malo guard test-rule /chemin/vers/.env read
./target/release/malo audit verify
./target/release/malo doctor
```

---

## Référence CLI

Options globales : `--portable`, `--config <FICHIER>` *(interdit au Niveau 3)*, `--version`, `--help`.

| Commande | Description | Options principales |
|---|---|---|
| `malo init [dossier]` | Génère `.malo/rules.md`, les adaptateurs IA et `.malo/manifest.sha256` | `--targets`, `--install-hook`, `--dry-run`, `--profile standard\|strict` |
| `malo check [dossier]` | Vérifie manifeste, secrets, obfuscation et symlinks | `--staged`, `--format text\|json\|sarif` |
| `malo ssh host <add\|list\|remove>` | Gère les hôtes SSH (`dev`, `staging`, `prod`) | `--alias`, `--env`, `--target` |
| `malo ssh exec` | Filtre puis soumet un lot de commandes SSH à approbation | `--host`, `--reason`, `--dry-run`, `--mock-decision allow\|deny`, `-- <cmd>...` |
| `malo vault <set\|list\|remove\|request\|exec>` | Coffre chiffré, saisie à la demande et injection aveugle | `--kind`, `--env-var`, `--from-stdin`, `--secret <nom[=VAR]>`, `--no-prompt`, `--dry-run`, `--mock-decision` |
| `malo guard <status\|check-config\|test-rule\|add-dir\|add-file\|dry-run\|daemon>` | Règles fichiers/dossiers et démon IPC / `fanotify` | `--label`, `--allow-ttl`, `--max-requests` |
| `malo audit <tail\|verify\|export>` | Consultation, vérification SHA-256 et export JSON/CSV | `-n`, `--format json\|csv`, `--output` |
| `malo status` | Résumé rapide de l'état local | — |
| `malo level <show\|preview\|set\|script>` | Gestion des niveaux 1 / 2 et génération script Niveau 3 | `--os linux\|macos\|windows`, `--bin` |
| `malo doctor` | Diagnostic environnement (permissions, `fanotify`, audit, coffre, GUI) | — |
| `malo gui` | Lance l'interface graphique native Slint | — |
| `malo popup` | Pop-up fail-closed ou pont stdio anonyme | `--stdio-approval`, `--stdio-secret-prompt`, `--demo-secret` |

### Codes retour

| Code | Signification |
|---|---|
| `0` | Succès / aucune alerte / décision autorisée |
| `1` | Alerte de sécurité (`check`, `audit verify`, `doctor`), règle protégée (`guard test-rule`) ou blocage pré-pop-up (`ssh`, `vault exec`) |
| `2` | Erreur de configuration, d'arguments, de schéma, de permission ou d'environnement |
| `3` | Refus explicite de l'opérateur humain ou délai dépassé (`ssh exec`, `vault exec`, `vault request`) |

---

## Architecture du workspace

```mermaid
flowchart LR
    CLI["malo-cli\nbinaire unique malo\n#![forbid(unsafe_code)]"]
    UI["malo-ui\nSlint logiciel + SVG\n#![deny(unsafe_code)] / #[forbid] manuscrit"]
    IPC["malo-ipc\nsocket Unix / Named Pipe\n#![forbid(unsafe_code)]"]
    OS["malo-os\nfanotify, fs_safe, vault_fs\nunsafe minimal // SAFETY:"]
    CORE["malo-core\npolicy, ssh, vault, audit, init, check\n#![forbid(unsafe_code)]"]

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

- **Spécification et modèle de menaces STRIDE** : [`docs/SPEC.md`](docs/SPEC.md)
- **Installation manuelle et retour arrière Niveau 3** : [`docs/INSTALL_LEVEL3.md`](docs/INSTALL_LEVEL3.md)
- **Journal complet des revues de sécurité** : [`docs/REVIEW_LOG.md`](docs/REVIEW_LOG.md)
- **Licences** : code original sous `MIT OR Apache-2.0` ([`LICENSE`](LICENSE)) ; interface liée à Slint sous `LicenseRef-Slint-Royalty-free-2.0` ([`NOTICE`](NOTICE)).
