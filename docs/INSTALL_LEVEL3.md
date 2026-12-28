# Guide d'installation manuelle — Niveau 3 (Bouclier Système)

> **Important** : `malo` n'exécute **jamais** d'élévation de privilèges (`sudo`, UAC, `osascript`) automatiquement. Les commandes et fichiers ci-dessous sont fournis pour **relecture et exécution humaine explicite**. Aucune étape n'utilise de téléchargement pipé vers un shell, de décodage encodé envoyé vers un interpréteur, d'`eval` ou de commande PowerShell encodée.

Utilisez `malo level script --os linux|macos|windows` pour générer les manifestes exacts pointant vers votre binaire `malo`.

---

## 1. Linux / WSL2 (`fanotify` `FAN_OPEN_PERM`)

### Prérequis
- Noyau Linux compilé avec `CONFIG_FANOTIFY=y` et `CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y`.
- Vérifiable sans privilège via : `malo doctor`.

### Étapes manuelles
1. Placer le binaire `malo` en `root:root` (`0755`) dans `/usr/local/bin/malo` et la configuration en lecture seule `root` dans `/etc/malo/malo.toml` (sans `.malo-portable` adjacent — le mode portable et les variables `HOME`/`XDG_*` sont ignorés/refusés au Niveau 3). La configuration doit déclarer `security_level = 3` **et** au moins une entrée `[[guard.protected_dirs]]` valide, sinon le démon refuse de démarrer (`mounted_count == 0`, fail-closed).
2. Générer l'unité systemd confinée : `malo level script --os linux > malo-guard.service` et la relire intégralement (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, `StateDirectory=malo`, `ConfigurationDirectory=malo`, `RuntimeDirectory=malo`, `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_SETUID CAP_SETGID`).
3. Copier vers `/etc/systemd/system/malo-guard.service`, puis exécuter manuellement en tant qu'administrateur : `systemctl daemon-reload && systemctl enable --now malo-guard.service`.

### Ouverture d’un fichier protégé et lecture ponctuelle

La marque inclut `FAN_ONDIR`. Les descripteurs de montage sont préparés avant la première marque, pour ne pas bloquer le démarrage si plusieurs dossiers partagent un superbloc. Un accès implicite protégé reçoit immédiatement `FAN_DENY` ; le journal asynchrone est borné, sans création de fenêtre ni de droit TTL. Le noyau n’ajoute pas de texte personnalisé à l’erreur. Utiliser `malo guard test-rule /chemin/absolu read`, puis si nécessaire `malo guard request /chemin/absolu -m "Motif précis"`.

Le canal de lecture est distinct du socket de statut : socket Unix abstraite `malo.guard.read.v1` dans le même espace réseau Linux, identité noyau `SO_PEERCRED` vérifiée des deux côtés. Le client n’accepte qu’un serveur root ; le démon refuse UID/GID nuls et identités non résolues. Un nom déjà occupé empêche ce service, **pas** la protection. Quatre requêtes simultanées au maximum. Le démon n’autorise jamais l’ouverture initiale du client : un thread Linux dédié abandonne groupes supplémentaires, GID/UID privilégiés et capacités avant l’ouverture indépendante en lecture seule. Les restrictions Unix s’appliquent, sans s’appuyer sur des groupes supplémentaires. L’opérateur doit disposer d’une session de confiance ; le clic sur une notification n’est pas en soi un accord.

La lecture exige Linux 64 bits avec `openat2`, procfs de confiance, système de fichiers accepté (ext, XFS, Btrfs, overlayfs ou tmpfs ; les contraintes de marquage ci-dessous restent applicables), fichier régulier de 1 Mio au plus, sans lien ni nom de secret réservé. Les métadonnées et l’identité sont vérifiées avant et après la lecture, pas une promesse d’instantané atomique. La connexion de demande reçoit les octets une fois, uniquement après accord et journalisation. Aucune écriture, transmission de descripteur, ou autorisation de répertoire. En cas de refus, pas de répétition automatique.

### Kill-switch d'urgence (borné à `fanotify`)
- Chemin immuable : `/run/malo/disable` (non configurable via `malo.toml`).
- Validé strictement par `validate_unix_killswitch` : parents sans symlink détenus par `root` non group/world-writable (`mode & 0o022 == 0`), fichier régulier ouvert avec `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, `uid == 0`, `nlink == 1`, `mode & 0o022 == 0`.
- Ne désactive **jamais** `malo ssh` ni `malo check`.

### Limites structurelles connues de `fanotify`
- **Distinction lecture/écriture** : sous Linux, `event_metadata.fd` reflète les `event_f_flags` passés à `fanotify_init()`, jamais les drapeaux `open()` de l'appelant (`O_RDONLY`/`O_WRONLY`/`O_RDWR`). `malo-os` classe donc **tout événement `FAN_OPEN_PERM` en fail-closed comme `AccessKind::Write`**.
- **Crash brutal** (`SIGKILL`, OOM, `panic = "abort"`) : le noyau Linux libère les événements en attente en **fail-open**.
- **Contournements kernel connus** : accès via `/proc/<pid>/root`, `/proc/<pid>/fd/<n>`, `/proc/<pid>/environ`, `io_uring`, bind mounts, ou hard links préexistants hors chemin marqué.
- **`FAN_Q_OVERFLOW`** : survient généralement avec `fd == FAN_NOFD (-1)` (aucune réponse `FAN_DENY` possible) et journalise une alerte critique.
- **Pseudo-filesystems exclus via `fstatfs`** : `mark_mount` vérifie `O_PATH | O_NOFOLLOW` + `fstatfs` (`PROC_SUPER_MAGIC`, `SYSFS_MAGIC`, `TMPFS_MAGIC` — qui couvre aussi `devtmpfs` sous `/dev` et rejette donc les montages `tmpfs` — et `CGROUP*`), refuse les racines exactes/dossiers système immuables (dont `/etc/malo`, `/var/lib/malo`, `/run/malo`, `/etc/fonts`, `/var/cache/fontconfig`) et pose `FAN_MARK_ADD | FAN_MARK_FILESYSTEM | FAN_MARK_DONT_FOLLOW` (noyau Linux >= 4.20) dédupliqué par `st_dev`. `FAN_MARK_FILESYSTEM` couvre le superbloc partagé entre espaces de montage, ce qui permet de conserver `ProtectSystem=strict` et `ProtectHome=read-only` tout en interceptant les accès hôte.
- **Montage racine mono-partition (`/`)** : si `/home` partage `/` avec `/etc`, `FAN_MARK_FILESYSTEM` intercepte chaque `open()` sur le superbloc de `/` (y compris `/etc/ssl/certs/*.pem`, qui correspond au glob par défaut `**/*.pem` ; recommander une partition dédiée aux répertoires protégés ou des exclusions explicites adaptées avant déploiement large).
- **WSLg (`XDG_RUNTIME_DIR=/mnt/wslg/runtime-dir`)** : uniquement lorsque WSL2 est détecté, `malo-os` accepte `/mnt/wslg/runtime-dir` (après vérification non-symlink des composants `/mnt`, `/mnt/wslg`, `/mnt/wslg/runtime-dir` et contrôle propriétaire `uid` ou `root`) pour afficher `malo popup` via WSLg. Limite structurelle WSLg : ce dossier est monté en mode `0777` par Microsoft WSLg (risque local accepté uniquement sous WSL2 ; `WAYLAND_DISPLAY` reste validé séparément).
- **Permissions et séparation espace utilisateur / Niveau 3** : les commandes utilisateur (`malo status`, `malo doctor`, `malo audit`, `malo ssh`, `malo vault`, `malo gui`, `malo level`, `malo guard list/test-rule`) lisent toujours `~/.config/malo/malo.toml` et `~/.local/state/malo/` (Niveaux 1/2) sans nécessiter `root`, et affichent l'état de la surcouche Niveau 3 système en lecture seule. Seul `malo guard daemon` se verrouille sur `/etc/malo/malo.toml` et `/var/lib/malo` (`StateDirectoryMode=0700`, `root`). En `0644 root:root`, `guard list/test-rule` peut aussi afficher les règles `[système N3]` ; en `0600 root:root`, la lecture non-root de `/etc/malo/malo.toml` est refusée en fail-closed.
- **Mise à jour du binaire sous Niveau 3** : `./scripts/install.sh` met à jour `~/.local/bin/malo` uniquement. Pensez à synchroniser manuellement `/usr/local/bin/malo` (`sudo install -o root -g root -m 0755 target/release/malo /usr/local/bin/malo`) puis à redémarrer le service (`sudo systemctl restart malo-guard.service`).
- **Actions critiques (`allow_prod_approved` / `allow_sudo_approved`)** : restent strictement à `false` par défaut dans les deux fichiers de configuration.
- **Processus `root` (`uid == 0` / `gid == 0`)** : refusés en fail-closed sans pop-up sur les chemins protégés (prévoir les conséquences sur sauvegardes, `apt`, `sshd` avant de marquer un montage contenant des données système).
- **Accès `/home` sous systemd** : `ProtectHome=read-only` permet au démon de surveiller les dossiers sensibles utilisateur sans pouvoir y écrire directement.

---

## 2. macOS (`LaunchDaemon` — cible Keychain / Touch ID)

1. Générer le **`LaunchDaemon`** via `malo level script --os macos > local.malo.guard.plist` et relire son contenu (destiné à `/Library/LaunchDaemons/local.malo.guard.plist`, cohérent avec les droits `root:wheel`).
2. Placer la configuration en lecture seule `root:wheel` dans `/Library/Application Support/Malo/`.
3. Kill-switch d'urgence canonique : `/private/var/run/malo/disable` (validé par `validate_unix_killswitch` avec contrôle complet des parents, `O_NOFOLLOW`, `fstat`, `root`, `nlink == 1`, `mode & 0o022 == 0`).
4. **Statut macOS** : l'inspection native des processus (`proc_pidinfo(PROC_PIDTBSDINFO)` + `proc_pidpath`), le socket IPC authentifié `getpeereid` (Niveau 2) et le packaging natif `Malo.app` / `.dmg` sont implémentés. En revanche, le démon d'interception temps réel Niveau 3 (`fanotify` étant spécifique à Linux/WSL2) ainsi que Keychain / Touch ID ne sont **pas encore implémentés** (`malo guard daemon` Niveau 3 retourne explicitement `LevelUnavailable`). Le `LaunchDaemon` généré est fourni comme modèle pour déploiement futur uniquement.

---

## 3. Windows (Broker ACL NTFS — zéro pilote noyau tiers)

1. Générer le script PowerShell lisible (zéro commande PowerShell encodée, sauvegarde ACL préalable `icacls /save`, contrôle `$LASTEXITCODE`) via `malo level script --os windows > install-malo-level3.ps1`.
2. Relire chaque ligne (`icacls` restreint `C:\ProgramData\Malo` à `SYSTEM` et `Administrateurs`, tâche planifiée `MaloGuardLevel3`).
3. Le canal IPC local spécifie/cible `\\.\pipe\malo-<SID>`, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE` et DACL explicite (zéro port TCP).
4. **Statut Windows** : les primitives Win32 natives (`windows-sys` : `OpenProcessToken`/`TokenElevation`, `LockFileEx`, `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle`, `SetConsoleMode` anti-écho, `QueryFullProcessImageNameW`, `GetSecurityInfo` kill-switch, et serveur/client Named Pipe Niveau 2 `\\.\pipe\malo-<SID>` avec DACL SDDL, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, `GetNamedPipeClientProcessId` et `WaitNamedPipeW`) sont implémentées et testées sur `windows-latest`. Le broker d'interception temps réel Niveau 3 reste planifié (`malo guard daemon` Niveau 3 retourne explicitement `LevelUnavailable`).

---

## Retour arrière (Désactivation propre)

- Linux : exécuter en `root` `systemctl disable --now malo-guard.service`, puis éditer `/etc/malo/malo.toml` pour repasser `security_level = 1` (`malo level set` refuse volontairement toute rétrogradation depuis le Niveau 3).
- macOS : décharger via `launchctl bootout system /Library/LaunchDaemons/local.malo.guard.plist`.
- Windows : désactiver via `Disable-ScheduledTask -TaskName 'MaloGuardLevel3'` et restaurer les ACL depuis `acl-backup.txt` via `icacls /restore` si nécessaire.
