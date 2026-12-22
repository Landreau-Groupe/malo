# Journal de Double Revue — Suite SI `malo`

Protocole obligatoire : chaque jalon, chaque feature et chaque fichier est audité par **2 relecteurs indépendants** :
- **Relecteur 1** : Auditeur Sécurité, Sûreté & Anti-Contournement (`security_auditor`)
- **Relecteur 2** : Architecte Sobriété, Performance, Cross-Platform & UX (`architecture_reviewer`)

Critère bloquant : verdict `DOUBLE-PASS` exigé (0 `BLOQUANT`, 0 `MAJEUR` sur les deux relecteurs).

---

## Jalon 0 — Spécification & Fondations

- **Fichiers couverts** : `docs/SPEC.md`, `deny.toml`, `Cargo.toml`, `rustfmt.toml`, `.gitignore`.
- **Passe 1** :
  - **Relecteur 1 (`REFUSÉ`)** : 3 `BLOQUANT` (kill-switch configurable/non durci, confusion de rôle IPC `SO_PEERCRED` même-UID, angles morts `fanotify` deadlock/`FAN_NOFD`/fail-open crash), 7 `MAJEUR` (TOCTOU/non-UTF-8/ADS Windows, auto-détection portable/XDG, liste noire SSH contournable, Named Pipe Windows/umask/DoS IPC, formule canonique audit/CSV, symlinks `init`/fuite secrets SARIF, `GPL-3.0-only` global dans `deny.toml`), 5 `MINEUR`.
  - **Relecteur 2 (`REFUSÉ`)** : 4 `MAJEUR` (licences Slint globales dans `deny.toml`, double renderer Slint, hypothèses Linux/kill-switch non portables, casse glob/Named Pipe SID/direction IPC Niveau 3), 9 `MINEUR`.
- **Corrections appliquées** :
  - Kill-switch figé non configurable Niveau 3 (`O_NOFOLLOW`, `st_uid == 0`, `st_nlink == 1`, `mode & 0o022 == 0`, contrôle parents) borné à `fanotify`.
  - `ApprovalResponse` interdit sur tout socket filesystem (uniquement `socketpair` anonyme + nonce CSPRNG + drop privilèges + `O_CLOEXEC`).
  - Limites résiduelles documentées dans STRIDE (même UID Niveaux 1/2, crash noyau `fanotify` fail-open, `FAN_NOFD`, `/proc/*`, hard links, `io_uring`).
  - Renderer logiciel Slint unique (`renderer-software`), exceptions `LicenseRef-Slint-Royalty-free-2.0` strictement ciblées (`crate = "..."`), `[bans].deny` réseau/WebView/async, lints workspace durcis (`print_stdout`/`print_stderr = "deny"`, `overflow-checks = true`, `indexing_slicing = "deny"`).
- **Passe 2** : Relecteur 1 (`REFUSÉ`, 1 `MAJEUR` sur `$` nu / quotes token / wrappers SSH), Relecteur 2 (`REFUSÉ`, 1 `MAJEUR` `name` → `crate` dans `deny.toml`). Corrections appliquées (`docs/SPEC.md`, `deny.toml`, `.gitignore`).
- **Passe 3** : Relecteur 1 (`APPROUVÉ`, 0 `BLOQUANT`, 0 `MAJEUR`), Relecteur 2 (`APPROUVÉ`, 0 `BLOQUANT`, 0 `MAJEUR`).
- **Verdict final** : `DOUBLE-PASS`.

## Jalon 1 — `crates/malo-core`

- **Fichiers couverts** : `crates/malo-core/Cargo.toml`, `src/{lib,error,hex,time,sanitize,levels,paths,config,policy,init,check,ssh,audit,ipc_proto}.rs` (15 fichiers).
- **Passe 1** :
  - **Relecteur 1 (`REFUSÉ`)** : 10 `BLOQUANT` (`lexical_normalize` avant `canonicalize`, symlink pendant non résolu, exclusions neutralisant `protected_files`, bypass `MALO-SYM-001` pendant relatif, suppression/vidage manifeste + symlinks parents, TOCTOU/temp prédictible `apply_init`, `[]`/quotes/pipes SSH, `sed`/`find`/`tar`, wrappers étendus, `deny_unknown_fields`/nonce IPC), 13 `MAJEUR`.
  - **Relecteur 2 (`REFUSÉ`)** : 2 `BLOQUANT` (balises HTML cassant le hook `pre-commit` en `/bin/sh`, `<symlink>/../cible`), 7 `MAJEUR` (Windows hors Windows, exclusions larges, SSH pipes/`sed`/`tar`, angles morts `check`, `redact_secrets_inline`, temp `apply_init`, 13/37 tests `else { return; }` silencieux).
- **Corrections appliquées** : résolution symlink composant par composant avant `..` + anti-boucle 40 + Windows durci + `\` Linux préservé ; exclusions larges canonisées rejetées & `strict = true` prioritaire ; `ssh.rs` durci (`[]`, `sed` plages/`!`/`--expression`, `tar -xIf`, `git --exec`, `docker container exec`/`run`/`--mount`, classification de tous les segments de pipe déquotés) ; `# malo:begin`/`# malo:end` POSIX + hook scellé ; `check.rs` (`OnceLock`, `MALO-TMP-006`, `MALO-SCAN-001/002`, `MALO-SYM-001` pendant relatif, `gitignore` avec `!`, zéro fuite brute de secret) ; `sanitize.rs` regex multi-délimiteurs + `\bsk-` + `unicode-perl`/`unicode-case` ; `audit.rs` `deny_unknown_fields` + `seq >= 1` + `verify_jsonl_from` + `VecDeque` ; `ipc_proto.rs` `deny_unknown_fields` + anti-doublon JSON/`\uXXXX` + `version`/bornes ; tests passés en `-> TestResult`. `publish = false` sur les 5 crates (`cargo deny check bans` = `bans ok`).
- **Passe 2** : Relecteur 2 (`APPROUVÉ`, 0 `BLOQUANT`, 0 `MAJEUR`, 5 mineurs). Relecteur 1 (`REFUSÉ`, 0 `BLOQUANT`, 3 `MAJEUR` ciblés : `sed` `!`/plages/`--expression`, `docker container exec`/`run`/`--mount`, `\u0069` clés JSON IPC). Corrections appliquées.
- **Passe 3** : Relecteur 1 (`APPROUVÉ`, 0 `BLOQUANT`, 0 `MAJEUR`, 0 `MINEUR`).
- **Tests & lints** : `cargo clippy -p malo-core --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::pedantic` = 0 warning/erreur ; `cargo test -p malo-core` = **40/40 OK**.
- **Verdict final** : `DOUBLE-PASS`.

## Jalon 2 — `crates/malo-os`, `crates/malo-ipc` & `docs/INSTALL_LEVEL3.md`

- **Fichiers couverts** : `crates/malo-os/{Cargo.toml,src/{lib,fs_safe,linux,macos,windows,level3}.rs}`, `crates/malo-ipc/{Cargo.toml,src/lib.rs}`, `docs/INSTALL_LEVEL3.md`, `crates/malo-core/src/paths.rs` (`validate_xdg_abs_path`).
- **Passe 1** :
  - **Relecteur 1 (`REFUSÉ`)** : 4 `BLOQUANT` (`F_GETFL` sur `event_fd` `fanotify` reflétant `event_f_flags`, `setgroups` absent/`gid == 0` dans `spawn_popup_stdio`, rupture rotation audit 10 Mio, Niveau 3 lisant encore `HOME`/`XDG_*`), 7 `MAJEUR` (`is_procfs_path` lexical, `Drop` `FAN_DENY` absent, deadlock pipe 65 540 o, TOCTOU `chmod`/FIFO, kill-switch macOS, `windows.rs` `is_elevated`/`icacls`, `level3.rs` PowerShell/systemd).
  - **Relecteur 2 (`REFUSÉ`)** : 2 `BLOQUANT` (`detect_access_kind`, rotation audit), 6 `MAJEUR` (O(N²) audit, `windows-sys` inutilisé, bugs chemins Windows, deadlock pipe + `popup_pids`, `LaunchAgent` vs `LaunchDaemon`, couverture de tests).
- **Corrections appliquées** : `FAN_OPEN_PERM` fail-closed `AccessKind::Write`, `PendingFanotifyEvent` `Drop` `FAN_DENY` avec `Arc<OwnedFd>`, `fstatfs` (5 magic numbers dont `TMPFS_MAGIC`), `FAN_MARK_DONT_FOLLOW`, `meta.vers`/`metadata_len`/`event_len`, retry `EINTR`, `drop_privileges_ordered` (`setgroups(0, null)` → `setgid` → `setuid`), pipe I/O concurrent + env display explicite, rotation `audit.state` + détection troncature `audit.head` + lecture O(1) en octets bruts UTF-8-safe (> 16 Kio accentué testé), `O_DIRECTORY | O_NOFOLLOW` + `fchmod`, `O_NONBLOCK`, `file_exists_strict`, Niveau 3 chemins immuables, `validate_unix_killswitch` partagé Linux/macOS, `windows-sys` retiré, `LaunchDaemon`, `ProtectHome=read-only`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, `$LASTEXITCODE`, `icacls /save`, deadline IPC anti-slowloris + `validate_socket_node` + rejet octets résiduels.
- **Passe 2** : Relecteur 1 (`REFUSÉ`, 3 `MAJEUR` : `Arc<OwnedFd>`, ordre `pre_exec` vs `cmd.uid()/gid()`, UTF-8 `read_last_audit_line`), Relecteur 2 (`REFUSÉ`, 1 `BLOQUANT` : UTF-8 `read_last_audit_line`). Corrections appliquées.
- **Passe 3** : Relecteur 1 (`APPROUVÉ`, 0 `BLOQUANT`, 0 `MAJEUR`, 26 blocs `unsafe` mono-opération documentés `// SAFETY:` exclusivement dans `malo-os`), Relecteur 2 (`APPROUVÉ`, 0 `BLOQUANT`, 0 `MAJEUR`).
- **Tests & lints** : `cargo clippy -p malo-core -p malo-os -p malo-ipc --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::pedantic` = 0 warning/erreur ; `cargo test -p malo-core -p malo-os -p malo-ipc` = **53/53 OK** (40 core + 10 os + 3 ipc).
- **Verdict final** : `DOUBLE-PASS`.
