# Guide d'installation manuelle — Niveau 3 (Bouclier Système)

> **Important** : `malo` n'exécute **jamais** d'élévation de privilèges (`sudo`, UAC, `osascript`) automatiquement. Les commandes et fichiers ci-dessous sont fournis pour **relecture et exécution humaine explicite**. Aucune étape n'utilise `curl | sh`, `base64 -d | bash`, `eval` ou `powershell -EncodedCommand`.

Utilisez `malo level script --os linux|macos|windows` pour générer les manifestes exacts pointant vers votre binaire `malo`.

---

## 1. Linux / WSL2 (`fanotify` `FAN_OPEN_PERM`)

### Prérequis
- Noyau Linux compilé avec `CONFIG_FANOTIFY=y` et `CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y`.
- Vérifiable sans privilège via : `malo doctor`.

### Étapes manuelles
1. Placer le binaire `malo` en `root:root` (`0755`) dans `/usr/local/bin/malo` et la configuration en lecture seule `root` dans `/etc/malo/malo.toml` (sans `.malo-portable` adjacent — le mode portable et les variables `HOME`/`XDG_*` sont ignorés/refusés au Niveau 3).
2. Générer l'unité systemd confinée : `malo level script --os linux > malo-guard.service` et la relire intégralement (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, `StateDirectory=malo`, `ConfigurationDirectory=malo`, `RuntimeDirectory=malo`, `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SETUID CAP_SETGID`).
3. Copier vers `/etc/systemd/system/malo-guard.service`, recharger et activer le service manuellement en tant qu'administrateur.

### Kill-switch d'urgence (borné à `fanotify`)
- Chemin immuable : `/run/malo/disable` (non configurable via `malo.toml`).
- Validé strictement par `validate_unix_killswitch` : parents sans symlink détenus par `root` non group/world-writable (`mode & 0o022 == 0`), fichier régulier ouvert avec `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, `uid == 0`, `nlink == 1`, `mode & 0o022 == 0`.
- Ne désactive **jamais** `malo ssh` ni `malo check`.

### Limites structurelles connues de `fanotify`
- **Distinction lecture/écriture** : sous Linux, `event_metadata.fd` reflète les `event_f_flags` passés à `fanotify_init()`, jamais les drapeaux `open()` de l'appelant (`O_RDONLY`/`O_WRONLY`/`O_RDWR`). `malo-os` classe donc **tout événement `FAN_OPEN_PERM` en fail-closed comme `AccessKind::Write`**.
- **Crash brutal** (`SIGKILL`, OOM, `panic = "abort"`) : le noyau Linux libère les événements en attente en **fail-open**.
- **Contournements kernel connus** : accès via `/proc/<pid>/root`, `/proc/<pid>/fd/<n>`, `/proc/<pid>/environ`, `io_uring`, bind mounts, ou hard links préexistants hors chemin marqué.
- **`FAN_Q_OVERFLOW`** : survient généralement avec `fd == FAN_NOFD (-1)` (aucune réponse `FAN_DENY` possible) et journalise une alerte critique.
- **Pseudo-filesystems exclus via `fstatfs`** : `mark_path` vérifie `O_PATH | O_NOFOLLOW` + `fstatfs` (`PROC_SUPER_MAGIC`, `SYSFS_MAGIC`, `TMPFS_MAGIC` — qui couvre aussi `devtmpfs` sous `/dev` et rejette donc les montages `tmpfs` — et `CGROUP*`), refuse les dossiers système immuables et passe `FAN_MARK_DONT_FOLLOW`.
- **Accès `/home` sous systemd** : `ProtectHome=read-only` permet au démon de surveiller les dossiers sensibles utilisateur sans pouvoir y écrire directement.

---

## 2. macOS (`LaunchDaemon` + Keychain / Touch ID)

1. Générer le **`LaunchDaemon`** via `malo level script --os macos > local.malo.guard.plist` et relire son contenu (destiné à `/Library/LaunchDaemons/local.malo.guard.plist`, cohérent avec les droits `root:wheel`).
2. Placer la configuration en lecture seule `root:wheel` dans `/Library/Application Support/Malo/`.
3. Kill-switch d'urgence canonique : `/private/var/run/malo/disable` (validé par `validate_unix_killswitch` avec contrôle complet des parents, `O_NOFOLLOW`, `fstat`, `root`, `nlink == 1`, `mode & 0o022 == 0`).

---

## 3. Windows (Broker ACL NTFS — zéro pilote noyau tiers)

1. Générer le script PowerShell lisible (zéro `-EncodedCommand`, sauvegarde ACL préalable `icacls /save`, contrôle `$LASTEXITCODE`) via `malo level script --os windows > install-malo-level3.ps1`.
2. Relire chaque ligne (`icacls` restreint `C:\ProgramData\Malo` à `SYSTEM` et `Administrateurs`, tâche planifiée `MaloGuardLevel3`).
3. Le canal IPC local impose `\\.\pipe\malo-<SID>`, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE` et DACL explicite (zéro port TCP).
4. **Statut Windows** : les vérifications Win32 natives (`OpenProcessToken`/`TokenElevation`, `LockFileEx`, DACL `C:\ProgramData\Malo\disable` et `GetNamedPipeClientProcessId`) sont documentées et échouent en fail-closed tant que la compilation/intégration native Windows n'a pas été exécutée sur `windows-latest`.

---

## Retour arrière (Désactivation propre)

- Linux : désactiver et arrêter `malo-guard.service`, repasser `security_level = 1` dans `malo.toml`.
- macOS : décharger `/Library/LaunchDaemons/local.malo.guard.plist`.
- Windows : désactiver la tâche `MaloGuardLevel3` et restaurer les ACL depuis `acl-backup.txt` si nécessaire.
