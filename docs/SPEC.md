# Spécification d'architecture — Suite SI `malo`

> **Statut** : v0.1.0 — Implémentation complète & auditée · **Cible** : Binaire unique `malo` (Rust 2024 + `wgpu` / `winit`)  
> **Posture** : 100 % déterministe, zéro IA/LLM, zéro appel réseau sortant, zéro télémétrie, zéro pilote noyau tiers.  
> **Licence** : Code original et binaire final sous `MIT OR Apache-2.0` (voir `LICENSE` et `NOTICE`).

---

## 1. Principes directeurs et conformité

`malo` applique les 7 principes de sécurité ANSSI v1.0 et répond aux catégories STRIDE du cadre ENISA v0.4 :

1. **Défense en profondeur** : filtre lexical déterministe avant pop-up, canonisation `realpath` + contrôle `fstat`/`O_NOFOLLOW`, journal d'audit chaîné SHA-256, `manifest.sha256` sur les instructions IA et `malo.toml`.
2. **Moindre privilège** : Niveau 1 portable sans élévation ; permissions `0700`/`0600` sur répertoires, sockets et journaux ; au Niveau 3, confinement systemd (`NoNewPrivileges`, `ProtectSystem`) et abandon de toutes les capabilities hors `CAP_SYS_ADMIN` requis par `fanotify`.
3. **Échec sécurisé (fail-closed)** : timeout pop-up → refus, erreur de règle ou chemin non-UTF-8 → refus, absence de `DISPLAY`/`WAYLAND_DISPLAY` (Linux) ou session non interactive sans serveur graphique (macOS/Windows) pour `malo popup` → refus, `security_level = 3` sans backend actif → refus de démarrage (zéro rétrogradation silencieuse), profil SSH `prod` bloqué par défaut, focus clavier initial sur **Refuser**.
4. **Séparation des privilèges** : seul `crates/malo-os` autorise des blocs `unsafe` minimaux documentés par `// SAFETY:`. Les crates `malo-core`, `malo-ipc` et `malo-cli` imposent `#![forbid(unsafe_code)]` ; `malo-ui` impose `#![deny(unsafe_code)]` à la racine avec `#[forbid(unsafe_code)]` sur chaque module applicatif (seul `engine/mod.rs` isolé contient un `RawWaker` noop standard et l'initialisation WSL2 `GALLIUM_DRIVER=d3d12` avant démarrage de la boucle d'événements). Tous interdisent `print_stdout`/`print_stderr` hors `malo-cli`.
5. **Traçabilité inaltérable** : journal JSONL append-only chaîné par SHA-256 avec verrouillage concurrent (`flock` / `LockFileEx`), `O_APPEND | O_NOFOLLOW`, `0600`, `fsync` et rotation bornée.
6. **Sobriété & transparence** : binaire unique `malo`, zéro dépendance réseau/WebView/IA (bloqué par `deny.toml`), zéro port TCP ouvert, moteur 3D natif `wgpu` + `winit` + `ab_glyph` (GPU matériel avec repli logiciel adaptatif), initialisation paresseuse de la couche graphique uniquement pour `gui` et `popup`.
7. **Vérification déterministe** : aucune heuristique probabiliste ; toutes les décisions de filtrage, de gouvernance et de politique sont reproductibles et testables.

### Matrice STRIDE (ENISA v0.4) et limites résiduelles assumées

| Catégorie | Menace ciblée | Parade implémentée | Limite résiduelle documentée |
|---|---|---|---|
| **S — Spoofing** | Usurpation IPC ou faux appelant dans le pop-up | Socket Unix `SO_PEERCRED` (Linux) / `getpeereid` (macOS) / Named Pipe `malo-<SID>` + `PIPE_REJECT_REMOTE_CLIENTS` + `FILE_FLAG_FIRST_PIPE_INSTANCE` + `GetNamedPipeClientProcessId` (Windows). **Les réponses `ApprovalResponse` ne transitent jamais par un socket filesystem** : uniquement via `socketpair` anonyme hérité par `malo popup` avec nonce CSPRNG. | Aux Niveaux 1/2 (même UID), un agent malveillant partageant l'UID utilisateur peut injecter des événements X11 ou modifier des fichiers utilisateur ; seul le Niveau 3 sépare les privilèges. `caller_cmd` (`argv[0]`/`PR_SET_NAME`) est affiché comme **non fiable**. |
| **T — Tampering** | Altération de `AGENTS.md`/`CLAUDE.md`/`malo.toml`, d'`audit.jsonl`, ou contournement par symlink/`..`/hard link | `.malo/manifest.sha256` vérifié par `malo check` (LF/`/` normalisés, `O_NOFOLLOW`, rejet de symlinks parents) ; chaîne SHA-256 vérifiée par `malo audit verify` ; canonisation stricte + `O_NOFOLLOW` + écriture atomique. | Sans ancre externe (`audit_head` root-owned Niveau 3), une réécriture intégrale d'`audit.jsonl` ou du manifeste par un attaquant de même UID ne peut être détectée aux Niveaux 1/2. |
| **R — Repudiation** | Contestation d'une lecture, écriture ou commande SSH | Journalisation UTC RFC 3339 chaînée SHA-256 (`seq`, acteur, cible, risque, décision, motif humain), verrouillée et synchronisée (`fsync`). | Si le disque est plein au Niveau 3, l'événement critique reste signalé sur `stderr` et en mémoire (`degraded_audit = true`). |
| **I — Information Disclosure** | Fuite de secrets vers dépôt, logs ou sorties CI | Scanner `malo check` (aucune valeur brute de secret dans `text`/`json`/`sarif` : localisation, règle et empreinte SHA-256 tronquée uniquement) ; `malo guard` `read`/`write` ; assainissement des logs et erreurs. | Les fichiers lisibles via `/proc/<pid>/root`, `/proc/<pid>/fd/<n>`, `/proc/<pid>/environ`, `io_uring`, bind mounts ou hard links déjà créés hors chemin surveillé restent une limite connue documentée de `fanotify`. |
| **D — Denial of Service** | Deadlock `fanotify`, saturation mémoire/FD/disque, avalanche SSH | Exclusions immuables OS + `(dev, ino)` binaire `malo` + PID du démon seul ; RAII `OwnedFd` sur `event.fd` ; kill-switch figé non configurable Niveau 3 ; plafond IPC 64 Kio + cap de connexions ; plafond SSH (5 commandes / 1 000 caractères) ; rotation d'audit. | `FAN_Q_OVERFLOW` arrive avec `fd == FAN_NOFD (-1)` (aucune réponse `FAN_DENY` possible) : déclenche alerte critique + mode dégradé documenté. |
| **E — Elevation of Privilege** | Commandes obfusquées (décodage encodé pipé vers un interpréteur, évaluation dynamique, drapeaux PowerShell encodés), écriture sur `prod` ou `sudo` abusif | Tokenizer lexical SSH POSIX fail-closed (ASCII strict, liste blanche de tokens sûrs, rejet de toute redirection/séparateur/substitution/pipe interpréteur), profil `prod` et `malo sudo exec` bloqués par défaut (opt-in explicite avec fenêtre critique rouge, minuteur doublé, case obligatoire et zéro TTL), règles Niveau 3 `root`/Admin lecture seule. | **Crash noyau `fanotify`** : en cas de mort brutale du démon (`SIGKILL`, OOM ou `panic = "abort"`), le noyau Linux libère les événements en attente en **fail-open** (limitation structurelle de `fanotify`). |

---

## 2. Architecture du workspace (binaire unique)

```text
malo (workspace Cargo — édition 2024)
├── crates/malo-core   [#![forbid(unsafe_code)]]  Domaine pur, zéro dépendance OS/GUI
├── crates/malo-os     [unsafe minimal // SAFETY:] Intégrations Linux (fanotify, SO_PEERCRED), macOS, Windows
├── crates/malo-ipc    [#![forbid(unsafe_code)]]  IPC local authentifié, 0 port TCP
├── crates/malo-ui     [#![deny(unsafe_code)] / #[forbid] applicatif]  Moteur 3D spatial natif wgpu + winit + ab_glyph (init paresseuse)
└── crates/malo-cli    [#![forbid(unsafe_code)]]  Point d'entrée unique : [[bin]] name = "malo"
```

### Graphe de dépendances interne (strictement acyclique)

- `malo-core` → *(aucune dépendance workspace)*
- `malo-os` → `malo-core` *(types d'erreurs et modèle de chemins uniquement)*
- `malo-ipc` → `malo-core`, `malo-os` *(authentification pair OS, sécurité filesystem)*
- `malo-ui` → `malo-core`, `malo-ipc`, `malo-os`, `wgpu`, `winit`, `ab_glyph`
- `malo-cli` → `malo-core`, `malo-ipc`, `malo-os`, `malo-ui`, `clap`

### Choix du renderer graphique & chargement CLI

- `malo-ui` utilise `wgpu` + `winit` + `ab_glyph` (100 % local, zéro WebView, zéro réseau) avec sélection automatique du GPU matériel (Vulkan, Metal, DX12, ou Mesa EGL/GLES `d3d12` sous WSL2/WSLg lorsque `/dev/dxg` est présent sans `/dev/dri`) et profil adaptatif léger (MSAA 1×, ombres `512×512`, cadence 30 FPS) en cas de repli sur un rasteriseur logiciel CPU (`llvmpipe`/Lavapipe/WARP).
- La couche graphique n'est instanciée que par `malo gui` et `malo popup` ; les sous-commandes CLI n'ouvrent aucune connexion display ni GPU.
- La boucle d'événements cadence proprement les animations (`ControlFlow::WaitUntil`) et revient à `ControlFlow::Wait` (`0 %` CPU) au repos ou hors focus.

### Mode portable vs répertoires standards OS (anti-détournement)

1. **Niveau 3** : l'auto-détection du mode portable est **interdite** (refus fail-closed si un `.malo-portable` ou `malo.toml` adjacent tente de prendre le pas).
2. **Niveaux 1/2** : le mode portable est activé par `--portable` explicite, ou si `.malo-portable` ou `malo.toml` existe à côté de l'exécutable `malo`, **uniquement après validation** :
   - chemin du dossier exécutable absolu, non symlink, détenu par `geteuid()` ou `root`, non group/world-writable (`mode & 0o022 == 0` sur Unix) ;
   - idem pour `.malo-portable` et `malo.toml` ;
   - dossier inscriptible (erreur actionnable explicite sinon).
3. **Répertoires standards OS** (si non portable) :
   - Linux : `$XDG_CONFIG_HOME/malo` (`~/.config/malo`), `$XDG_STATE_HOME/malo` (`~/.local/state/malo`), runtime `$XDG_RUNTIME_DIR/malo` avec repli sûr `$XDG_STATE_HOME/malo/runtime` (`0700`) si absent. Toute variable XDG doit être un chemin absolu, sans symlink, détenu par `geteuid()`/`root`, mode non group/world-writable — **zéro repli vers `/tmp`**.
   - macOS : `~/Library/Application Support/Malo` (runtime : `.../Malo/runtime`, `0700`).
   - Windows : `%APPDATA%\Malo` (runtime : `%LOCALAPPDATA%\Malo\runtime`).

### Profil release optimisé taille & durcissement

`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`, `overflow-checks = true`.  
Note : `panic = "abort"` supprime l'unwinding (et les `Drop` sur panic) ; couplé à l'absence de `unwrap`/`expect`/`panic!` en production, il réduit la taille binaire et l'exposition à un état partiellement corrompu.

---

## 3. Les 3 niveaux de sécurité progressifs

| Niveau | Nom | Privilèges | Effet OS | Capacités actives |
|---|---|---|---|---|
| **1** *(défaut)* | Portable | Utilisateur | Aucune modification système | `init`, `check`, `ssh`, `guard test-rule/dry-run`, `audit`, `gui`, `doctor` |
| **2** | Renforcé | Utilisateur (opt-in) | Socket IPC `0600` dans dossier `0700`, hook `pre-commit` assisté, `chmod 700` sur dossiers protégés utilisateur | Niveau 1 + démon IPC local, pop-ups instantanés, audit chaîné continu |
| **3** | Bouclier Système *(surcouche OS au-dessus des Niveaux 1 et 2)* | Élévation explicite documentée | Scripts manuels générés (`docs/INSTALL_LEVEL3.md` / `malo level script`, **jamais exécutés par `malo`**, zéro téléchargement pipé vers un shell, zéro évaluation dynamique, zéro PowerShell encodé) | Interception réelle `read`/`write` (`fanotify` `FAN_OPEN_PERM` \| `FAN_MARK_FILESYSTEM` Linux/WSL2, broker ACL NTFS Windows planifié, broker + Touch ID macOS planifié), règles lecture seule `root`/Admin dans `/etc/malo/malo.toml`, kill-switch OS figé. L'espace utilisateur (`ssh`, `vault`, `status`, `doctor`, `audit`) reste sur `~/.config/malo/malo.toml` (Niveaux 1/2) et affiche l'état de la surcouche Niveau 3 en lecture seule. |

Si `security_level = 3` est demandé sans backend OS actif, `malo` refuse de démarrer (fail-closed, aucune rétrogradation silencieuse vers Niveau 1/2).

---

## 4. Configuration (`malo.toml`, schéma strict `deny_unknown_fields`)

```toml
schema_version = 1   # Doit valoir exactement 1 (sinon rejet fail-closed)
security_level = 1   # Borné à 1 | 2 | 3

[guard]
enabled = true
notify_before_popup = true # Déclenche d'abord une notification système native OS (zéro bouton, zéro fenêtre secondaire)
timeout_seconds = 120    # Borné à 5..=300 (180 s par défaut sur les fenêtres de saisie secret/hôte)
allow_ttl_seconds = 300  # Borné à 0..=900 (strictement en mémoire)
exclusions = []          # Interdit : "/", "~", "**", chevauchement avec protected_dirs

[[guard.protected_dirs]]
path = "./protege" # Chemin relatif ancré au dossier de malo.toml (jamais CWD)
actions = ["read", "write"]
strict = true            # Défaut true si omis ; désactive allow_ttl_seconds
label = "Dossier sensible"

# Par défaut, 19 règles `[[guard.protected_files]]` sont pré-chargées (et préservées
# automatiquement par défaut même si `[guard]` est personnalisé) : `.env`, `.env.*`,
# `site_config.json`, `**/.ssh/id_*`, `**/*.pem`, `**/*.key`, `**/vault.key`,
# `**/vault.enc.json`, `**/.aws/credentials`, `**/.kube/config`, `**/.git-credentials`,
# `**/.config/gh/hosts.yml`, etc.
[[guard.protected_files]]
glob = "**/.env"
actions = ["read", "write"]
strict = true
label = "Fichiers d'environnement"

[[guard.protected_files]]
glob = "**/site_config.json"
actions = ["read", "write"]
strict = true
label = "Configuration site"

[ssh]
max_commands = 5         # Plafond dur : 1..=5
max_total_chars = 1000   # Plafond dur : 1..=1000
allow_prod_readonly = false
allow_prod_approved = false # Opt-in : autorise SSH PROD (`exec`, `connect`, `ping`) sur fenêtre critique rouge (timer doublé, case obligatoire, 0 TTL)
allow_raw_approved = false  # Opt-in : route les commandes hors filtre strict (`sudo docker`, SQL, `;`, `*`, `>`) vers la fenêtre critique rouge (ASCII strict + zéro obfuscation encodée)
prod_readonly_allowlist = ["uptime", "df -h", "uname -a"]

[sudo]
allow_sudo_approved = false # Opt-in : autorise `malo sudo exec` via fenêtre critique rouge (timer doublé, 0 TTL)
# password_secret = "sudo-local" # Nom d'entrée coffre injecté aveuglément via SUDO_ASKPASS

[[ssh.hosts]]
alias = "dev-local"
environment = "dev"      # Enum fermé : "dev" | "staging" | "prod" (inconnu -> rejet)
target = "dev.example.invalid" # Sans "-" initial, sans espace, sans contrôle ni métacaractère shell
```

Le champ `killswitch_path` n'est **jamais** configurable par `malo.toml` afin d'interdire tout contournement fail-open par modification de configuration. Le mode portable est déterminé uniquement par `--portable` / sentinelle validée (aucun champ redondant `portable`).

### Règles de résolution `malo guard`

1. Rejet immédiat (fail-closed) si chemin vide, contient `\0`, dépasse `4 096` octets ou est non-UTF-8.
2. Normalisation OS : sur Windows, retrait du préfixe verbatim `\\?\` standard renvoyé par `canonicalize` (rejet de `\\?\UNC\` et `\\.\`), résolution des noms courts 8.3 via `GetFinalPathNameByHandleW`, conversion `\` → `/`, rejet des flux ADS (`:` hors lettre de lecteur) et des points/espaces finaux ; matching `globset` **insensible à la casse** sur Windows et macOS, sensible à la casse sur Linux.
3. Ancrage des chemins relatifs de `protected_dirs` sur le répertoire parent de `malo.toml`.
4. Canonisation stricte (`realpath` + repli lexical sûr résolvant l'ancêtre existant le plus profond pour bloquer symlink parent + `..`). Sous `fanotify`, résolution depuis `event.fd` (`/proc/self/fd/<fd>`) + `fstat` ; comme `event.fd` reflète les `event_f_flags` passés à `fanotify_init()` et non les drapeaux `open()` de l'appelant, tout événement `FAN_OPEN_PERM` est classé en fail-closed comme `AccessKind::Write`.
5. **Exclusions immuables** (toujours fusionnées en interne, non surchargeables) :
   - Linux : `(dev, ino)` du binaire `malo`, PID du démon uniquement (pas les enfants `malo popup`), `/usr/lib`, `/usr/lib64`, `/lib`, `/lib64`, `/usr/libexec`, `/usr/share`, `/etc/ld.so.cache`, `/etc/nsswitch.conf`, `/sys`, `/dev`, `/run/dbus`, socket Wayland/X11 du démon, et les chemins propres au démon (`audit.jsonl`, `malo.toml`, socket IPC). **Ne jamais poser `FAN_MARK_FILESYSTEM` sur `procfs`** (la lecture de `/proc/self/fd/<fd>` par le démon reste couverte par l'exclusion de son propre PID). Sous WSL2 uniquement, `/mnt/wslg/runtime-dir` est accepté après validation non-symlink et propriétaire `uid`/`root` (`CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` dans l'unité systemd).
   - macOS : `/System`, `/Library/Frameworks`, `/usr/lib`, `/dev`, binaire `malo`, PID démon/`popup`, runtime propre.
   - Windows : `C:\Windows`, `C:\Windows\System32`, binaire `malo`, PID démon/`popup`, runtime propre.
6. **Kill-switch d'urgence (Niveau 3 uniquement, borné à `fanotify`)** — ne désactive **jamais** `malo ssh` ni `malo check` :
   - Linux : `/run/malo/disable` (constante immuable). Ouverture `O_NOFOLLOW | O_RDONLY`, `fstat` (`S_ISREG`, `st_uid == 0`, `st_nlink == 1`, `mode & 0o022 == 0`), contrôle de chaque répertoire parent (aucun symlink, `st_uid == 0`, non group/world-writable).
   - macOS : `/private/var/run/malo/disable` (`root:wheel`, `0644`/`0600`, parents `root`-owned `0755`).
   - Windows : `%ProgramData%\Malo\disable` (DACL Administrateurs/SYSTEM uniquement, zéro droit d'écriture utilisateur).
   - Journalisation `KILLSWITCH_ACTIVE` anti-flood (1 événement critique par transition/période).
7. Évaluation `protected_dirs` (correspondance par composantes de chemin, jamais par préfixe texte brut : `/tmp/foo` ≠ `/tmp/foobar`) puis `protected_files` (`globset`). La règle la plus stricte l'emporte (`strict = true` prévaut).
8. Les ouvertures implicites protégées sont refusées sans dialogue, y compris pour les anciennes règles non strictes. Ni le TTL historique ni l’identité supposée de l’application ne peuvent les autoriser. Une demande officielle `malo guard request` distincte livre au plus 1 Mio une seule fois après notification cliquée, consentement et audit. Voir [le courtier de lecture](INSTALL_LEVEL3.md).

---

## 5. Protocole IPC local & inspection du processus appelant (`malo-ipc` / `malo-os`)

- **Direction client/serveur** :
  - **Niveaux 1/2** : le démon utilisateur est serveur sur socket Unix `0600` (dans dossier `0700` sans symlink, créé sous `umask(0o177)`) ou Named Pipe Windows `\\.\pipe\malo-<SID>`.
  - **Niveau 3** : le démon privilégié (`root`/Admin) possède le handle `fanotify`/broker et écoute sur un socket/pipe dédié aux seules requêtes de statut/rechargement. Pour toute approbation humaine, **le démon pose `O_CLOEXEC` sur tous ses descripteurs privilégiés, abaisse les privilèges (UID/GID utilisateur cible) et spawn `malo popup` avec uniquement l'extrémité d'un `socketpair` anonyme `AF_UNIX` (ou pipe anonyme Windows) et un nonce CSPRNG unique**. `malo popup` ne s'exécute jamais en `root`, et aucun `ApprovalResponse` n'est jamais accepté sur un socket exposé dans le système de fichiers.
  - **Lecture N3 Linux** : canal distinct `malo.guard.read.v1` (espace de noms abstrait Unix), sans message d’approbation. Une opération (sonde ou demande), un chemin UTF-8 absolu, un NUL séparateur et un motif borné, puis fermeture en écriture ; réponse code + longueur big-endian + données bornées. Le socket ne confère jamais d’autorisation à une ouverture ultérieure. Voir [INSTALL_LEVEL3.md](INSTALL_LEVEL3.md).
- **Durcissement transport (zéro port TCP)** :
  - Linux : `getsockopt(SO_PEERCRED)` (`peer.uid == geteuid()`) + `pidfd_open` pour limiter la race de réutilisation de PID.
  - macOS : `getpeereid()` (`peer_uid == geteuid()`).
  - Windows : `\\.\pipe\malo-<SID>`, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, DACL SDDL explicite, `GetNamedPipeClientProcessId`.
- **Trame** : préfixe `u32` big-endian + JSON UTF-8 compact (`#[serde(deny_unknown_fields)]`), `1 <= len <= 65_536`, profondeur JSON bornée (≤ 8), plafond de connexions concurrentes (8), rate limiting et timeouts stricts (`5` s contrôle, `timeout_seconds + 5` approbation).
- **Inspection processus appelant** :
  - Linux : `/proc/<pid>/cmdline` et `/proc/<pid>/status` (`PPid`, `Uid`, `Name`) + `pidfd_open` si disponible.
  - macOS : `proc_pidinfo` / `sysctl` (abstraction dédiée dans `malo-os/src/macos.rs`).
  - Windows : `OpenProcess` / `QueryFullProcessImageNameW` (abstraction dédiée dans `malo-os/src/windows.rs`).
  - **Toute ligne de commande affichée est étiquetée non fiable** (modifiable par l'appelant via `argv[0]`/`PR_SET_NAME`).

---

## 6. Gestionnaire & Filtre SSH déterministe (`malo ssh`, remplacement complet de `sshm`)

`malo ssh` **ne lance jamais de shell local** et n'exécute jamais le binaire système `ssh`/`scp`/`ssh-copy-id` en mode `--dry-run` / `--mock-decision`. Il couvre l'intégralité des opérations de gestionnaire SSH orienté agents IA : inventaire enrichi (`tags`, `description`, `jump_host` `-J` résolu récursivement avec détection de boucles, `identity_file` `-i`), sous-commandes `host add/list|ls/show/edit/remove|rm/request/import/export`, sélection multi-hôtes (`#tag,alias` et résolution par préfixe unique), `exec`, `connect`, `ping` parallèle, `cp` (`scp`), `tunnel` (strictement `127.0.0.1`), `copy-id` et `log`. En mode non interactif (agent IA sans TTY, hors `--dry-run`/`--mock-decision`), `--reason` (`-m`) est obligatoire. Lors d'une exécution réelle explicite après approbation humaine, les arguments sont construits de façon déterministe avant `--` (`-o ForwardAgent=no -o ClearAllForwardings=yes -o BatchMode=no`, `-p`, `-J`, `-i`).

Avant tout affichage de pop-up (fail-closed) :
1. Validation hôte : alias présent, `enum Environment { Dev, Staging, Prod }`, `target` valide (pas de `-` initial, espaces, `@` malformé, ni métacaractères).
2. Limites dures : `1..=max_commands` (≤ 5), total cumulé `<= max_total_chars` (≤ 1 000).
3. **ASCII imprimable strict** (`0x20..=0x7E`) : rejette octets NUL, contrôles C0/C1 (`0x80..=0x9F`), séquences ANSI, bidirectionnels Unicode (Trojan Source), zero-width (`\u{200B}..=\u{200D}`, `\u{FEFF}`, `\u{00AD}`), espaces Unicode (`\u{00A0}`, `\u{2028}`), homoglyphes et sauts de ligne.
4. **Tokenizer lexical POSIX fail-closed** (et non simple liste noire texte) :
   - rejette tout métacaractère ou construction shell : `;`, `&&`, `||`, `&`, `|&`, `>`, `>>`, `<`, `<<`, `<<<`, `$` (nu ou `$(`/`$'`/`${`), `` ` ``, `\`, `*`, `?`, `(`, `)`, `{`, `}`, `~`, `#`, `<(`, `>(`, quotes non fermées ;
   - décompose chaque commande (et chaque segment séparé par `|` autorisé) en tokens bruts, **rejette toute quote (`'` ou `"`) présente dans un token de commande** avant normalisation `rsplit('/')` (interdit `"sh"`, `'s''h'`), et rejette tout basename correspondant à :
     - interpréteurs / encodage / réseau : `base64`, `base32`, `xxd`, `eval`, `exec`, `source`, `.`, `sh`, `bash`, `zsh`, `dash`, `ash`, `fish`, `ksh`, `csh`, `pwsh`, `powershell`, `python*`, `perl*`, `ruby*`, `node`, `php*`, `lua*`, `tclsh`, `awk`, `gawk`, `mawk`, `busybox`, `openssl`, `gzip`, `gunzip`, `curl`, `wget`, `nc`, `netcat`, `socat`, `xargs` ;
     - wrappers (rejet direct) : `command`, `builtin`, `nohup`, `setsid`, `timeout`, `nice`, `stdbuf`, `env`, `sudo`, `su`, `pkexec`, `doas`, `ssh`, `scp`, `sshm`, `watch` ;
     - options dangereuses contextuelles : `printf` (si séquence `\x`/`\u`/`%b`), `find` (si `-exec`/`-execdir`/`-ok`/`-okdir`/`-delete`), `sed` (si drapeau ou commande `e`), `tar` (si `--checkpoint-action`).
   - *(Note : `docker exec` ou `cat source.txt` ne sont pas bloqués à tort car seul le token de commande initial ou après pipe est vérifié contre les noms interdits.)*
5. Classification du risque : `LECTURE`, `ÉCRITURE`, `DANGEREUX` (maximum du lot). Toute commande `LECTURE` visant des secrets (`.ssh`, `.env`, `site_config.json`, `*.pem`, `*.key`, `env`, `printenv`, `/proc/*/environ`) est **promue `DANGEREUX`**.
6. Politique `prod` : refus systématique par défaut ; autorisable uniquement soit via `allow_prod_readonly = true` (commande exactement dans `prod_readonly_allowlist` et classée `LECTURE`), soit via l'opt-in explicite `allow_prod_approved = true` (`ApprovalKind::ProdSshExec` : risque promu `DANGEREUX`, fenêtre critique rouge, minuteur doublé `120..=600 s`, case de confirmation obligatoire et zéro TTL).
7. Présentation pop-up : commandes brutes numérotées en premier plan ; motif de l'agent isolé dans un encart secondaire libellé *« Déclaration de l'appelant — non vérifiée »*.
   - Exception de persistance **dev uniquement** : après filtrage, une seule lecture admissible, alias exact, consentement explicite `RememberDev` dans la fenêtre (`DevSshRead` ou `DevSqlRead` critique). L’identité comprend cible, arguments, rebond, identité SSH, nom éventuel du secret et commande exacte. Stockage privé par configuration, verrou interprocessus et remplacement atomique, délai de 60 s entre réservations. Revalidation après notification, audit avant exécution. Aucune action critique hors du sous-ensemble de diagnostics MariaDB ne peut être mémorisée. Pas de TTL de session SSH.
8. **`malo sudo exec` (opt-in désactivé par défaut)** : exige `[sudo] allow_sudo_approved = true` et `[sudo] password_secret` pointant vers un secret du coffre. Pré-filtre déterministe fail-closed (`malo-core::sudo`, rejet des shells, interpréteurs, éditeurs, élévations chaînées, `sudoers`/`shadow`/`.env`/clés/coffre et opérations destructrices `/`, `/home`, `/root`, `~`), notification + fenêtre critique rouge (`ApprovalKind::SudoExec`, minuteur doublé `120..=600 s`, case obligatoire, zéro TTL), audit SHA-256 obligatoire avant exécution, puis `/usr/bin/sudo -A -k --` avec `SUDO_ASKPASS` aveugle (`AskpassGuard`) et masquage des sorties (`scrub_secrets_from_bytes`).

---

## 7. Journal d'audit chaîné SHA-256 (`malo audit`)

- **Formule canonique exacte** :
  ```text
  entry_hash = hex_lower(SHA-256(prev_hash_hex || "\n" || compact_ordered_json_without_entry_hash))
  ```
  Ordre fixe des champs JSON (sérialisation struct compacte sans espaces) : `seq`, `timestamp`, `category`, `action`, `decision`, `target`, `actor`, `risk`, `detail`, `prev_hash`. Genèse : 64 caractères `'0'`.
- **Intégrité I/O** : ouverture `O_APPEND | O_NOFOLLOW | O_CREAT` (`0600`), verrouillage exclusif multi-processus (`flock` Unix / `LockFileEx` Windows), `fsync` après chaque écriture, rotation bornée (défaut `10 Mio`, conservation de la tête `audit_head` scellée ; ancre root-owned recommandée au Niveau 3).
- **Assainissement** : suppression des caractères de contrôle, ANSI et bidi, masquage de motifs secrets, troncature bornée (`target` ≤ 1 024, `actor` ≤ 256, `detail` ≤ 1 024 octets).
- **Export CSV** : RFC 4180 + neutralisation des formules tableur en préfixant par `'` toute valeur commençant (après espaces initiaux éventuels) par `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` ou `|`.

---

## 8. Gouvernance multi-IA (`malo init`), contrôle (`malo check`) et diagnostic (`malo doctor`)

- **Détection déterministe** : `Cargo.toml`, `package.json`, `pyproject.toml`, `hooks.py` (Frappe), `docker-compose*.yml`, `go.mod`, `.github/workflows/`.
- **Source canonique** : `.malo/rules.md`. Adaptateurs gérés par balises `<!-- malo:begin -->` … `<!-- malo:end -->` (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/malo.mdc`, `.github/copilot-instructions.md`).
- **Intégrité des balises** : balises dupliquées, inversées ou non fermées → erreur explicite sans écrasement destructeur ; présence éventuelle de directives contradictoires hors balises signalée en avertissement par `malo check`.
- **Sécurité des écritures** : rejet des symlinks (fichiers et répertoires parents), ouverture `O_NOFOLLOW`, écriture atomique (`create_new` + `fsync` + `rename`).
- **`.malo/manifest.sha256`** : chemins relatifs normalisés `/`, contenu normalisé `LF` (compatibilité Windows `core.autocrlf`), scellant `.malo/rules.md`, tous les adaptateurs générés, et `malo.toml` s'il existe dans le dépôt.
- **`malo check`** : vérifie le manifeste, les secrets (clés privées, tokens, `.env` non ignoré, haute entropie — **zéro valeur brute dans les sorties `text`/`json`/`sarif`**, uniquement fichier, ligne, règle et empreinte SHA-256 tronquée), les commandes obfusquées et les symlinks sortants.
- **`malo doctor`** : vérifie permissions des dossiers protégés, clés prod exposées en clair, support `fanotify` et `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` sur Linux/WSL2, état du niveau actif, intégrité de l'audit et disponibilité de l'affichage graphique.

### Tableau unique des codes de retour CLI

| Code | Signification |
|---|---|
| `0` | Succès / aucune alerte / décision autorisée |
| `1` | Alerte de sécurité (`check`, `audit verify`), règle protégée (`guard test-rule`) ou blocage pré-pop-up (`ssh`, `vault exec`, `sudo exec`) |
| `2` | Erreur de configuration, d'arguments, de permission, de schéma ou d'environnement |
| `3` | Refus explicite de l'opérateur humain (ou timeout) dans `malo ssh exec`, `malo vault exec`, `malo vault request`, `malo ssh host request` ou `malo sudo exec` |

---

## 9. Coffre à secrets chiffré & injection aveugle (`malo vault`)

`malo vault` permet de stocker des mots de passe, clés API et jetons chiffrés au repos et de les faire utiliser par un agent IA **sans que l'agent ne puisse jamais en lire la valeur en clair**, tout en offrant une fenêtre de saisie à la volée lorsqu'un secret manque.

- **Chiffrement au repos (`malo-core::vault` + `malo-os::vault_fs`)** :
  - Algorithme authentifié **ChaCha20-Poly1305** (AEAD, `chacha20poly1305` pur Rust, `zeroize` sur les clés, secrets, buffers IPC et flux capturés).
  - Clé locale CSPRNG 256 bits (`vault.key`, création sérialisée sous verrou dédié `.vault.key.lock` + écriture atomique `0600` `write_atomic_nofollow`, ouverture `O_NOFOLLOW` + `fstat` vérifiant `S_ISREG`/`uid`/`nlink == 1`/`mode & 0o7177 == 0` — zéro race concurrente ni TOCTOU).
  - Stockage `vault.enc.json` protégé par verrou exclusif `.vault.lock` (`flock`), `#[serde(deny_unknown_fields)]`, écriture atomique `0600`, `O_NOFOLLOW`, plafond 256 entrées / 4 Mio / 16 Kio par secret. Chaque entrée utilise un nonce aléatoire 96 bits unique (unicité vérifiée sur toutes les entrées, y compris lors d'une mise à jour du même nom), un AAD lié à `(name, kind, env_var_default)` et une empreinte à clé (`keyed:<12 hex>`) empêchant toute attaque hors-ligne par dictionnaire.
  - Aucune commande CLI n'affiche ni ne reçoit un secret en argument (`malo vault set` exige une suppression vérifiée de l'écho terminal `termios` sur Unix ou `--from-stdin` lu directement via `libc::read(STDIN_FILENO)` dans `Zeroizing<Vec<u8>>` sans `BufReader` intermédiaire ; `malo vault list` n'expose que métadonnées et empreinte à clé).
- **Injection aveugle (`malo vault exec`)** :
  - Exécution directe `argv` (zéro shell) dans un groupe de processus isolé (`setpgid(0, 0)` + timeout dur 120 s et terminaison `-pgid` si un descendant maintient `stdout`/`stderr` ouverts) avec `env_clear()`, `PATH` système fixe non inscriptible utilisateur, `HOME` résolu de manière autoritaire via `getpwuid_r(geteuid())` et passthrough minimal (`LANG`, `LC_ALL`, `LC_CTYPE`, `TERM` uniquement sur Unix). L'exécutable est résolu canoniquement (suivi de symlinks, rejet SUID/SGID/group-writable/world-writable/tiers) **avant** validation anti-exfiltration, affiché intégralement (plafond dur `1 000` octets, zéro troncature silencieuse) et **re-vérifié par `(dev, ino)` immédiatement avant `spawn()`** (fermeture TOCTOU).
  - Filtre préalable fail-closed bloquant les variables d'environnement dangereuses (`PATH`, `LD_*`, `DYLD_*`, `PYTHON*`, `NODE_*`, `GIT_SSH*`/`GIT_CONFIG_*`/`GIT_ASKPASS`/`GIT_DIR`, `HTTP_PROXY`, `SSLKEYLOGFILE`, `CURL_HOME`, `NETRC`, `DOCKER_HOST`, `KUBECONFIG`, `MALO_*`, etc.), les extensions/scripts Windows (`.bat`/`.cmd`/`.ps1`…), les wrappers (`nohup`, `timeout`, `find`, `tar`, `jq`, `openssl`, `gpg`, `osascript`, LOLBins Windows…), les binaires versionnés (`perl5*`, `ruby*`, `bash*`, `python3.13t`…) et les drapeaux inline/combinés (`-uc`, `-m`, `-pe`, `--require`, `--experimental-loader`, PHP `-c`/`--php-ini`/`--run=`, `git -C`/`-c`/`--config-env`/`--exec=`…).
  - **Double contrôle humain (zéro déchiffrement avant accord)** :
    - `--mock-decision allow|deny` ne déchiffre **jamais** aucun secret et n'exécute **jamais** aucune commande.
    - Si un secret demandé manque : déclenche automatiquement la fenêtre native masquée `SecretPromptWindow` (`malo popup --stdio-secret-prompt`, pipe anonyme + nonce CSPRNG + validation stricte `DISPLAY`/`WAYLAND_DISPLAY`/`XDG_RUNTIME_DIR`/`XAUTHORITY`) où l'humain colle le secret (`Ctrl/Cmd+V`) et choisit **Refuser (défaut)**, **Utiliser une fois** ou **Enregistrer & utiliser**.
    - Si un secret existe déjà dans le coffre : déclenche `ApprovalPopupWindow` (`ApprovalKind::VaultExec`) **avant** de charger `vault.key` et de déchiffrer le moindre secret.
  - **Nettoyage multi-encodages en une passe non-chevauchante (`stdout`/`stderr`, plafond fail-closed 16 Mio)** : moteur leftmost-longest trié par longueur décroissante (zéro amplification sur secrets courts, zéro corruption de marqueur, zéro fuite de suffixe sur super-chaînes ; abandon fail-closed sans émission si la sortie dépasse 16 Mio). Masque automatiquement toute fuite sous forme brute, Base64 (standard, sans padding, URL-safe), URL percent-encoded (majuscule et minuscule), échappée JSON (avec `/` non échappé et `\/` échappé + `\b`/`\f`/`\u00xx`), hexadécimal (minuscule/majuscule) et chaîne inversée → `[MALO-SECRET-MASQUÉ:<nom>]`, avec événement d'audit `secret_output_redacted` (`Alert`, `High`).
  - **Limite résiduelle assumée** : si un programme autorisé exfiltre un secret vers le réseau ou le chiffre avec un algorithme personnalisé hors encodages usuels, le nettoyage de sortie seul ne peut le détecter — d'où l'approbation humaine obligatoire de la commande canonique exacte avant chaque exécution.
- **Demande explicite de secret manquant (`malo vault request`)** : permet à un agent de demander la saisie et l'enregistrement chiffré d'un identifiant absent via `SecretPromptWindow` sans jamais recevoir sa valeur en retour.

---

## 10. Interface graphique `malo gui` et `malo popup`

- **Interface spatiale 3D « Chambre Holographique » (`crates/malo-ui/src/`)** : moteur natif `wgpu` + `winit` + `ab_glyph` (zéro WebView, zéro réseau), chambre architecturale 3D avec éclairage studio précalculé (`ibl.rs`), verre optique réfractif deux passes, ombres portées PCF, panneaux en verre dépoli (`Rgba8Unorm` 3 passes), typographie suréchantillonnée 2× et contrastes WCAG AA (`≥ 4,5:1`), dock inférieur à icônes vectorielles SDF 20 px, clics directs sur les objets 3D et leurs libellés (avec cadrage latéral sans chevauchement), et pop-ups d'autorisation flottantes sans bordure sur fond transparent (repli opaque automatique sans compositeur).
- **Notifications système natives multi-OS (`crates/malo-os/src/notify.rs`, `#![forbid(unsafe_code)]`)** : avant d'ouvrir une fenêtre d'approbation/saisie lorsque `guard.notify_before_popup = true`, déclenche une notification système native signée **Malo** avec icône Malo et **zéro bouton interne** (WinRT `ToastNotification` + délégué pur CLR `MaloToastSink` + `HKCU` `Malo.Security` hors mode `--portable` sous Windows/WSL2 ; D-Bus `notify-send --app-name=Malo --action=default` + repli `< 0.8` sous Linux bureau ; `terminal-notifier` / `osascript` sous macOS) dont le clic ouvre la fenêtre Malo.
- **7 vues câblées à `malo-core`** : Accueil, Protection Fichiers & Dossiers, Garde SSH, Coffre Secrets, Gouvernance Dépôts, Journal d'Audit, Paramètres & Niveaux.
- **`malo popup`** :
  - `ApprovalPopupWindow` (`--stdio-approval`, `--stdio-approval-notify`) : compact, centré, toujours au premier plan, focus clavier initial sur **Refuser**, délai de grâce anti-validation réflexe (`500 ms`) avant activation d'Autoriser, barre de compte à rebours, `reason_unverified` isolé, motif optionnel de refus, refus automatique sans session graphique. Pour les actions critiques (`ProdSshExec` et `SudoExec`), déclenche le thème d'alerte rouge (bandeau supérieur rouge, avertissement explicite, minuteur doublé `120..=600 s`, case de confirmation obligatoire et zéro TTL).
  - `SecretPromptWindow` (`--stdio-secret-prompt` / `--demo-secret`) : champ masqué (`input-type: password`, fond sombre natif en mode sombre, collage natif Wayland `wl_data_device`), focus initial dans le champ masqué avec `Échap` refusant immédiatement, délai anti-réflexe `500 ms`, validation en direct, ordre Tab vers les boutons d'action avant le motif de refus, effacement systématique du champ et des timers à la fermeture (`Drop`).
  - `SshHostPromptWindow` (`--stdio-ssh-host-prompt` / `--demo-ssh-host`) : enregistrement interactif d'un hôte SSH absent (`malo ssh host request` ou automatiquement depuis `malo ssh exec` après pré-validation anti-obfuscation des commandes), sélecteur d'environnement (`dev`/`staging`/`prod`) avec avertissement explicite en `prod`, validation en direct de la cible SSH, avertissement lorsque la cible est pré-remplie par l'appelant, focus initial sur **Refuser** et délai anti-réflexe `500 ms`.
