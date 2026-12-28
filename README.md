<p align="center">
  <img src="docs/media/malo-icon.png" alt="Icône Malo" width="68" />
</p>

# malo

Suite locale de sécurité déterministe pour encadrer les agents de développement IA (fichiers sensibles, gestionnaire & garde SSH remplaçant `sshm`, coffre à secrets/API, gouvernance de dépôts et journal d'audit SHA-256).

- **Binaire unique** (`malo`, Rust édition 2024) : les commandes CLI s'exécutent en quelques millisecondes sans charger l'interface graphique ; `malo gui` et `malo popup` initialisent le moteur 3D natif (`wgpu` + `winit` + `ab_glyph`, zéro WebView, zéro réseau) à la demande, avec accélération GPU matérielle (Vulkan, Metal, DirectX 12, ou GLES `d3d12` sous WSL2/WSLg) et repli adaptatif sur rendu logiciel (`llvmpipe`/Lavapipe).
- **100 % déterministe** : aucune IA embarquée, aucun appel réseau sortant, aucune télémétrie (vérifié à la compilation par [`deny.toml`](deny.toml)).
- **Mode portable par défaut (Niveau 1)** : aucun privilège administrateur, aucune modification du système d'exploitation.
- **Échec sécurisé (*fail-closed*)** : tout dépassement de délai, chemin suspect, commande obfusquée ou absence de session graphique aboutit automatiquement à un refus.
- **Autonome pour les agents IA** : `malo --help` résume en un seul appel le workflow lecture seule, les commandes encadrées (`-m` / `--reason`, `-n` / `--dry-run`), les codes retour (`0`/`1`/`2`/`3`) et la règle anti-boucle `[DIRECTIVE AGENT IA]`.

---

## Interface graphique et pop-ups

Le bureau spatial natif **Malo 3D** (« Chambre Holographique ») se pilote à la fois en cliquant directement sur les objets 3D (ou leurs libellés) et depuis le dock inférieur. Le moteur `wgpu` natif (zéro WebView, zéro réseau) rend les matériaux PBR/verre optique avec éclairage studio précalculé, ombres portées, verre dépoli temps réel et typographie nette suréchantillonnée. Sous Linux/WSL2, `malo` active automatiquement le GPU matériel (`d3d12` via `/dev/dxg`) lorsqu'il est disponible et bascule proprement en profil adaptatif léger si seul un rendu logiciel CPU existe.

- **Clic sur un objet 3D** (`Fichiers`, `Coffre`, `SSH`, `Bouclier`, nœuds SSH, pastilles d'audit) pour ouvrir ou éditer directement la vue associée ; **glisser** hors panneau pour orbiter, **E** pour éclater les couches, **R** pour recentrer.
- **Pop-ups flottantes transparentes** : les fenêtres d'autorisation, de saisie de secret et d'enregistrement d'hôte SSH s'affichent sans bordure sur fond transparent au-dessus du bureau (déplaçables en tirant sur le verre, avec repli opaque automatique si le bureau ne gère pas la transparence).
- **Tester une capsule** simule une requête critique MariaDB sur une cible fictive : rien n’est exécuté ni mémorisé. Les vrais accords (session jusqu’au redémarrage et accords `dev` permanents) se gèrent dans **Garde SSH → Accords**.
- **Molette / Page suivante / Page précédente** fait défiler les détails des demandes longues. **Échap** refuse. Une manipulation de la scène ne constitue jamais un consentement.

Captures du rendu natif `wgpu` avec données fictives :

![Bureau et dock Malo 3D](docs/media/malo-3d-bureau.png)
![Capsule critique flottante MariaDB dev](docs/media/malo-3d-mariadb.png)

### Notifications système natives multi-OS et pop-ups d'approbation

Une tentative d’ouverture protégée n’affiche **aucune fenêtre**. Seule une demande de lecture explicite peut ouvrir une validation après un clic sur la notification. Pour les autres validations manuelles, par défaut (`guard.notify_before_popup = true`, réglable dans *Paramètres*), une demande d’un agent déclenche d’abord une **notification système native de l'OS** signée **Malo** (avec l'icône d'application Malo dans l'en-tête, **zéro image dans le corps**, **zéro bouton interne** et **zéro seconde fenêtre**) ; un clic sur cette notification ouvre la fenêtre Malo complète :

| Système | Mécanisme de notification système | Identité & icône | Comportement au clic |
|---|---|---|---|
| **Windows 10 / 11** | WinRT `ToastNotification` + délégué pur CLR (`MaloToastSink`, zéro `-EncodedCommand`) | **Malo** + icône bouclier (`HKCU` hors `--portable`, zéro registre en `--portable`) | Clic ouvre la fenêtre Malo ; fermeture/expiration -> refus fail-closed |
| **WSL2 (Linux sous Windows)** | Interop directe vers le Centre de notifications Windows 10/11 | **Malo** + icône bouclier (sans aucune dépendance tierce) | Clic ouvre la fenêtre Wayland sombre native Malo |
| **Linux bureau** | D-Bus `org.freedesktop.Notifications` via `notify-send --app-name=Malo --action=default` | **Malo** + icône bouclier (`libnotify` + repli propre < 0.8) | Clic sur le corps de la notification ouvre la fenêtre Malo |
| **macOS** | `terminal-notifier` (`com.landreau.malo` + icône) ou Centre de notifications `osascript` | **Malo** + icône `Malo.icns` dans `Malo.app` | Notification Centre de notifications puis fenêtre Malo |

Dans chaque fenêtre Malo, le focus clavier est placé par défaut sur **Refuser** (ou directement dans le champ masqué pour la saisie de secret, avec `Échap` refusant instantanément), les boutons d'autorisation sont verrouillés pendant `500 ms` (anti-réflexe), les comptes à rebours étendus (`120 s` par défaut pour les approbations, `180 s` pour les saisies de secrets/hôtes, réglables jusqu'à `300 s`) refusent automatiquement à expiration en émettant `[DIRECTIVE AGENT IA]` sur `stderr`, et le motif fourni par l'appelant est mis en évidence dans un encart distinct (*« Motif de l’appelant · non vérifié »*).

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

### 2. Gestionnaire & Garde SSH anti-obfuscation (`malo ssh`, remplacement complet de `sshm`)

- **Couverture complète de gestionnaire SSH orienté agents IA** : inventaire d'hôtes enrichi (`tags`, `description`, rebond `ProxyJump` `-J` résolu récursivement avec détection de boucles, `IdentityFile` `-i`), gestion CRUD complète (`host add/list|ls/show/edit/remove|rm/import/export/request`), résolution par alias exact ou préfixe unique, exécution multi-hôtes par tags ou liste (`--host "#web,db-"`), session interactive (`connect`), ping parallèle (`ping`), transfert de fichiers (`cp` / `scp`), tunnel local loopback strict `127.0.0.1` (`tunnel`), installation de clé publique (`copy-id`) et consultation directe du journal SSH (`ssh log`).
- **Motif obligatoire pour les agents IA** : en exécution non interactive (sans TTY, hors `--dry-run` / `--mock-decision`), `--reason` / `-m "<pourquoi>"` est exigé avant tout pop-up.
- **Analyse lexicale POSIX fail-closed exécutée avant tout pop-up** : bloque `base64`, `eval`, redirections, substitutions, pipelines vers interpréteurs, assignations `VAR=/path cmd`, builtins (`trap`, `export`, `enable`), transferts non encadrés (`sftp`, `ftp`, `telnet`), montages conteneurs sensibles (`docker -v /etc`), et options d'exécution (`find -exec`, `sed -e`, `tar -I`, `rg --pre`, `git -c`/`git config`, `docker --entrypoint`, etc.).
- **Enregistrement interactif d'un hôte manquant** : si un alias SSH n'existe pas encore dans `malo.toml`, `malo ssh host request --alias <nom>` (ou automatiquement `malo ssh exec` sans `--no-prompt`, **après** validation des commandes) ouvre la fenêtre native `SshHostPromptWindow` permettant à l'opérateur de choisir l'environnement (`dev`/`staging`/`prod`) et de saisir/vérifier la cible avant enregistrement.
- Plafond dur : 5 commandes atomiques et 1 000 caractères au total en `staging`/`prod` (jusqu'à 10 commandes / 1 500 caractères en `dev` pour éviter le découpage en rafales de pop-ups) ; profil `prod` bloqué par défaut (liste blanche lecture seule `allow_prod_readonly`, ou opt-in explicite `allow_prod_approved = true` ouvrant `ssh exec`, `ssh connect` et `ssh ping` via fenêtre critique rouge à minuteur doublé `120..=600 s`, case obligatoire et zéro TTL). Pour les commandes bloquées par le filtre lexical strict (`sudo docker`, clients SQL `mariadb -e`, `;`, `*`, `>`), l'opt-in séparé `allow_raw_approved = true` les redirige vers la même fenêtre critique rouge (tout en conservant le blocage strict sur les caractères non ASCII/ANSI/bidi et l'obfuscation encodée).

#### Autoriser jusqu’au redémarrage du PC (session noyau)

Chaque fenêtre d’approbation (`malo ssh exec` sur `dev`/`staging`/`prod`, `malo ssh cp`/`connect`/`ping`/`tunnel`/`copy-id`, `malo vault exec`, `malo sudo exec` et `malo guard request`) propose une bascule **Jusqu’au redémarrage du PC** (ou **Jusqu’au reboot** côte à côte avec **Dev (60 s)** lorsqu’un accord `dev` permanent s’applique aussi).

- **Expiration automatique au redémarrage** : chaque accord de session est lié cryptographiquement à l’identifiant de démarrage noyau courant (`/proc/sys/kernel/random/boot_id` sous Linux/WSL2, `kern.boottime` sous macOS, invariant horloge+uptime `GetTickCount64` sous Windows) dans un magasin privé `boot-grants/` (`0700`/`0600`, verrouillage exclusif, écriture atomique, intégrité SHA-256). Au redémarrage du PC, tous les accords de session disparaissent automatiquement.
- **Granularité exacte et lots multi-commandes** : en `ssh exec`, chaque commande du lot est mémorisée individuellement pour cet hôte (y compris en `prod`) ; un lot suivant dont toutes les commandes ont déjà été approuvées dans la session passe sans pop-up (les filtres lexicaux, l’anti-obfuscation et la journalisation SHA-256 restent toujours exécutés). En `ssh cp`, l’accord est borné à l’hôte et au répertoire distant. Les refus implicites `fanotify` Niveau 3 ne réutilisent jamais aucun accord.
- **Révocation en 1 clic** : consultez ou révoquez un accord (ou toute la session via **Effacer session**) dans **Garde SSH → Accords** (`malo gui`) ou en CLI (`malo ssh grants list`, `malo ssh grants revoke <id-complet>`, `malo ssh grants clear-session`).

#### Mémoriser une lecture SSH dev (permanent)

1. Viser **un alias dev exact**, une cible et une seule commande. Pour les diagnostics MariaDB, l’opérateur doit au préalable avoir activé **SSH avancé** (`ssh.allow_raw_approved`). La validation critique du premier appel reste obligatoire. Ne pas activer ce mode pour éviter un refus.
2. Dans la fenêtre, contrôler la cible et les arguments, puis cocher **Mémoriser** et cliquer sur **Autoriser et mémoriser**. Sinon l’autorisation ne vaut qu’une fois. Une cible déjà connue par OpenSSH et une authentification non interactive sont nécessaires (client sans configuration externe, clé d’hôte strictement vérifiée, entrée standard fermée).
3. Les appels identiques repassent les filtres. **Délai minimum configurable `15 s` / `30 s` / `60 s`** (défaut `60 s`, réglable dans `malo gui → Réglages` ou `ssh.dev_grant_cooldown_seconds` dans `malo.toml`, borné `15..=300 s`) entre deux réservations, premier accord compris. Pendant ce délai : refus sans fenêtre (code 1), pas de mise en attente ni de tâche périodique. Au-delà : notification système informative sans clic et audit obligatoire avant l’exécution. Si l’envoi échoue, pas d’exécution ; la réservation reste consommée. La notification signale l’autorisation, pas le succès de la commande distante.
4. **Garde SSH → Accords dev** permet de relire et révoquer les règles. Le simulateur indique l’ID de la commande sans utiliser l’accord. En CLI : `malo ssh grants list` puis `malo ssh grants revoke <id-complet>`.

```bash
# Forme de la demande, cible fictive ; les guillemets SQL font partie de la commande.
malo ssh exec --host dev -m "Santé de la base" -- "mariadb -e 'SELECT 1'"
```

Seules des lectures strictement délimitées sont proposées : système (`uptime`, `df -h`, `free -h`, `pwd`, `ss -tlnp`…), Docker/Compose lecture seule (`docker ps`, `docker compose ps`, `docker logs --tail N <conteneur>`, sans `inspect` ni `compose config`), systemd/journald (`systemctl status <unit>`, `journalctl -u <unit> -n <N>`), Git lecture seule (`git status`, `git branch`, `git rev-parse HEAD`, `git log -n <N>`) et diagnostics MariaDB lecture seule (`SHOW TABLES`, `SELECT COUNT(*) FROM …`). Pas de client SQL interactif, de préfixe, de joker d’autorisation, de lot, de prod/staging, de sudo, de coffre ou de requête SQL libre. Les règles persistent jusqu’à révocation dans `ssh-grants/` à côté de la configuration, séparées par fichier et mode portable, sur les plateformes Unix. Elles ne stockent ni SQL brut ni mot de passe. Comme la configuration utilisateur, elles ne protègent pas d’un processus malveillant du même UID. Windows natif conserve l’approbation manuelle.

### 3. Élévation locale encadrée (`malo sudo exec`, opt-in désactivé par défaut)

- Désactivée par défaut (`[sudo] allow_sudo_approved = false`). Une fois explicitement activée avec un nom de secret coffre (`[sudo] password_secret = "sudo-local"`, via `malo.toml` ou `malo gui > Paramètres`), chaque appel `malo sudo exec -m "<motif>" -- <cmd>` passe par un pré-filtre fail-closed (shells, interpréteurs, éditeurs, élévations chaînées, `sudoers`/`shadow`/`.env`/clés/coffre et cibles destructrices bloqués), une notification et une **fenêtre critique rouge** (minuteur doublé `120..=600 s`, case de confirmation obligatoire, autorisation unique sans TTL), puis exécute `/usr/bin/sudo -A -k --` avec `SUDO_ASKPASS` aveugle (zéro secret dans les arguments, l'environnement ou les sorties).

### 4. Protection fichiers et dossiers (`malo guard`)

- Protège à la fois des **dossiers centralisés** (`protected_dirs`) et **19 globs de fichiers sensibles** préconfigurés partout sur le disque (`**/.env`, `**/site_config.json`, `**/.ssh/id_*`, `**/*.pem`, `**/*.key`, `**/vault.key`, `**/vault.enc.json`, `**/.git-credentials`, `**/.config/gh/hosts.yml`, etc.).
- Canonisation stricte des chemins (résolution symlinks, `..`, noms courts 8.3 Windows) avant évaluation.

#### Refus direct et demande officielle

Sous Linux/WSL2 avec le bouclier système démarré, toute ouverture protégée interceptée est refusée sans fenêtre ni notification interactive, y compris pour les anciennes règles TTL. Le noyau retourne seulement une erreur de permission. Le journal de la garde et `test-rule` indiquent le parcours officiel :

```bash
malo guard test-rule /chemin/absolu/rapport.txt read
malo guard request /chemin/absolu/rapport.txt -m "Vérifier les chiffres du rapport"
```

La lecture demande un **clic sur la notification puis un accord unique** et un audit réussi. Sans clic, pas de fenêtre. Seul le contenu du fichier validé est renvoyé sur stdout, jamais un droit d’accès, un répertoire ou un descripteur. Le destinataire peut conserver les octets reçus. Fichier régulier ≤ 1 Mio, sans liens, lisible par l’appelant, hors identifiants protégés (utiliser `malo vault`). Lecture stricte disponible sous Linux/WSL2 sur systèmes de fichiers pris en charge ; N1/N2 restent coopératifs, sans interception système. Mettre à jour **le client et le démon** pour N3 : [guide d’installation](docs/INSTALL_LEVEL3.md).

### 5. Gouvernance multi-agents et contrôle d'intégrité (`malo init` / `malo check`)

- Détecte la stack du projet (`Cargo.toml`, `package.json`, `pyproject.toml`, `hooks.py` Frappe, `go.mod`, Docker, `.github/workflows/`) sans IA.
- Crée `.malo/rules.md` et synchronise `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/malo.mdc` et `.github/copilot-instructions.md` via des balises gérées (`<!-- malo:begin -->` / `<!-- malo:end -->`) sans écraser vos règles existantes.
- Scelle les empreintes dans `.malo/manifest.sha256` ; `malo check` détecte toute altération, fuite de secret, obfuscation ou symlink sortant (`--staged`, `--format text|json|sarif`).

### 6. Journal d'audit chaîné SHA-256 (`malo audit`)

- Journal JSONL append-only avec `entry_hash = SHA256(prev_hash || payload)`, verrouillage concurrent, rotation bornée, détection de troncature (`audit.head`) et export JSON/CSV protégé contre l'injection de formules.

---

## Niveaux de sécurité progressifs

| Niveau | Nom | Privilèges | Effet sur le système | Support par OS |
|---|---|---|---|---|
| **1** *(défaut)* | Portable | Utilisateur | Aucune modification système | Linux, WSL2, macOS, Windows |
| **2** | Renforcé | Utilisateur *(opt-in)* | IPC local authentifié (`0` port TCP : socket Unix `SO_PEERCRED`/`getpeereid` ou Named Pipe Windows SDDL DACL), audit obligatoire, durcissement `0700`, hook Git `pre-commit` assisté | Linux, WSL2, macOS, Windows |
| **3** | Bouclier Système *(surcouche OS au-dessus de 1/2)* | Élévation manuelle documentée | Interception temps réel `fanotify` (`FAN_OPEN_PERM` \| `FAN_MARK_FILESYSTEM`), règles lecture seule `root` dans `/etc/malo/malo.toml`, kill-switch figé `/run/malo/disable`. L'espace utilisateur (`ssh`, `vault`, `status`, `doctor`, `audit`) reste sur `~/.config/malo/malo.toml` (Niveaux 1/2). | **Linux / WSL2 actif** ; macOS (`LaunchDaemon` modèle, `proc_pidinfo` natif, interception N3 planifiée) ; Windows (script ACL généré, primitives Win32 actives, broker N3 planifié) |

`malo` n'exécute jamais d'élévation automatique (`sudo`, UAC) ni téléchargement pipe-shell, `eval` ou commande PowerShell encodée. Les scripts Niveau 3 sont générés pour relecture humaine via `malo level script --os linux|macos|windows` (voir [`docs/INSTALL_LEVEL3.md`](docs/INSTALL_LEVEL3.md)).

---

## Installation et compilation

### Prérequis

- **Rust** stable, édition 2024 (`rustc >= 1.95`)
- **Linux / WSL2** (dépendances système de compilation de l'interface graphique `winit`/`wgpu`) :

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libxkbcommon-dev libwayland-dev libfontconfig1-dev
```

### Distribution multi-OS (Linux, macOS `.dmg`, Windows `.exe`)

Le workflow CI (`.github/workflows/ci.yml`) compile et vérifie `malo` sur `ubuntu-latest`, `macos-latest` et `windows-latest` et produit des artefacts autonomes avec empreintes `.sha256` :
- **Linux (`x86_64`)** : `malo-linux-x86_64.tar.gz` (bascule automatique sur Wayland natif + presse-papiers `wl_data_device` lorsque `libxkbcommon-x11.so.0` est absent, par exemple sous WSL2).
- **macOS (`arm64`)** : image disque `malo-macos-arm64.dmg` contenant le bundle natif `Malo.app` (double-clic ouvre directement `malo gui`, utilisable également en CLI) et archive `malo-macos-arm64.tar.gz`.
- **Windows (`x86_64`)** : exécutable autonome `malo-windows-x86_64.exe` et archive portable `malo-windows-x86_64.zip`.

### Téléchargement direct (GitHub Releases — zéro compilation requise)

Chaque tag de version (`v*`, ex. `v0.1.0`) déclenche automatiquement la publication dans **GitHub Releases** de tous les binaires précompilés, vérifiables par `.sha256` et accompagnés du SBOM CycloneDX (`malo-sbom.json`) :
- **macOS (`arm64`)** : téléchargez `malo-macos-arm64.dmg`, ouvrez-le et glissez `Malo.app` dans `Applications` (ou archive `malo-macos-arm64.tar.gz` contenant `./install.sh`).
- **Windows (`x86_64`)** : téléchargez directement `malo-windows-x86_64.exe` (autonome) ou `malo-windows-x86_64.zip` (contenant `.\install.ps1` pour PATH + raccourci Menu Démarrer + notifications natives Windows 11).
- **Linux / WSL2 (`x86_64`)** : téléchargez `malo-linux-x86_64.tar.gz`, décompressez et lancez `./install.sh` (ou exécutez `./malo` directement en mode portable ; bascule automatique Wayland natif sans `libxkbcommon-x11`).

### Installation automatisée depuis les sources ou une archive (sans privilège admin)

Les scripts `install.sh` / `install.ps1` détectent automatiquement le binaire `malo` adjacent (dans une archive téléchargée) ou le compilent en `--release --locked` depuis le dépôt (zéro téléchargement pipe-shell, installation atomique, icône et lanceur bureau inclus) :

```bash
# Linux / WSL2 / macOS : compile en release, installe ~/.local/bin/malo + icône + lanceur bureau et lance malo doctor
./scripts/install.sh

# Options utiles : réutiliser un binaire existant, importer ~/.ssh/config et initialiser un dépôt
./scripts/install.sh --no-build --import-ssh --init-repo .

# Désinstallation propre (conserve config, coffre et audit par défaut ; --purge pour tout retirer)
./scripts/uninstall.sh
```

```powershell
# Windows 10/11 (PowerShell, espace utilisateur : %LOCALAPPDATA%\Malo\bin\malo.exe, PATH, identité notif Malo, raccourci)
.\scripts\install.ps1
```

### Compilation manuelle du binaire unique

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
./target/release/malo ssh exec --host dev-api --reason "Test filtre" -- "echo id | eval ls"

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
| `malo ssh host <add\|list\|show\|edit\|remove\|request\|import\|export>` | Inventaire complet d'hôtes SSH (tags, `-J`, `-i`, import/export `~/.ssh/config`) et enregistrement à la demande | `--alias`, `--env`, `--target`, `-t`, `-d`, `-J`, `-i`, `--rename`, `--file`, `--reason` |
| `malo ssh grants <list\|revoke\|clear-session>` | Liste et révocation des accords de session (jusqu’au redémarrage) et des accords SSH `dev` permanents | ID complet pour révoquer, `clear-session` pour purger toute la session |
| `malo ssh <exec\|connect\|ping\|cp\|tunnel\|copy-id\|log>` | Exécution multi-hôtes filtrée (`#tag,alias`), session, ping parallèle, `scp`, tunnel `127.0.0.1`, `ssh-copy-id` et journal SSH | `--host`, `-m`/`--reason`, `-t`, `--no-prompt`, `--dry-run`, `--mock-decision allow\|deny` |
| `malo vault <set\|list\|remove\|request\|exec>` | Coffre chiffré, saisie à la demande et injection aveugle | `--kind`, `--env-var`, `--from-stdin`, `--secret <nom[=VAR]>`, `--no-prompt`, `--dry-run`, `--mock-decision` |
| `malo sudo exec` | Exécution `sudo -A -k` locale encadrée (opt-in désactivé par défaut, fenêtre critique rouge, timer doublé, 0 TTL, `SUDO_ASKPASS` coffre) | `-m`/`--reason`, `-n`/`--dry-run`, `--mock-decision allow\|deny` |
| `malo guard <status\|list\|check-config\|test-rule\|request\|add-dir\|remove-dir\|add-file\|remove-file\|dry-run\|daemon>` | Règles fichiers/dossiers et démon IPC / `fanotify` | `--label`, `--allow-ttl`, `--max-requests` |
| `malo audit <tail\|verify\|export>` | Consultation, vérification SHA-256 et export JSON/CSV | `-n`, `--format json\|csv`, `--output` |
| `malo status` | Résumé rapide de l'état local (niveau utilisateur 1/2 + surcouche système Niveau 3) | — |
| `malo level <show\|preview\|set\|script>` | Gestion des niveaux 1 / 2 et génération script Niveau 3 | `--os linux\|macos\|windows`, `--bin` |
| `malo doctor` | Diagnostic environnement (permissions, `fanotify`, audit, coffre, GUI) | — |
| `malo gui` | Lance l'interface graphique spatiale 3D native (`wgpu` + `winit`) | — |
| `malo popup` | Pop-up fail-closed ou pont stdio anonyme | `--stdio-approval`, `--stdio-approval-notify`, `--stdio-secret-prompt`, `--stdio-ssh-host-prompt`, `--demo-secret`, `--demo-ssh-host` |

### Codes retour

| Code | Signification |
|---|---|
| `0` | Succès / aucune alerte / décision autorisée |
| `1` | Alerte de sécurité (`check`, `audit verify`, `doctor`), règle protégée (`guard test-rule`) ou blocage pré-pop-up (`ssh`, `vault exec`, `sudo exec`) |
| `2` | Erreur de configuration, d'arguments, de schéma, de permission ou d'environnement |
| `3` | Refus explicite de l'opérateur humain ou délai dépassé (`ssh exec`, `ssh host request`, `vault exec`, `vault request`, `sudo exec`) |

---

## Architecture du workspace

```mermaid
flowchart LR
    CLI["malo-cli\nbinaire unique malo\n#![forbid(unsafe_code)]"]
    UI["malo-ui\nMoteur 3D natif wgpu + winit + ab_glyph\n#[forbid(unsafe_code)] hors engine/mod.rs"]
    IPC["malo-ipc\nsocket Unix / Named Pipe\n#![forbid(unsafe_code)]"]
    OS["malo-os\nfanotify, fs_safe, vault_fs\nunsafe minimal // SAFETY:"]
    CORE["malo-core\npolicy, ssh, sudo, vault, audit, init, check\n#![forbid(unsafe_code)]"]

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
- **Signalement de vulnérabilité** : [`SECURITY.md`](SECURITY.md)
- **Licences** : code original et binaire final 100 % sous `MIT OR Apache-2.0` ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)).
