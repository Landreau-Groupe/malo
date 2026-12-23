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

## Jalon 3 — `crates/malo-ui` (Slint + Mascotte SVG)

- **Fichiers couverts** : `crates/malo-ui/{Cargo.toml,build.rs,assets/malo-mascot.svg,src/{lib,controller,popup}.rs,ui/{theme,mascot,components,popup,app}.slint}`, ainsi que `crates/malo-core/src/{ipc_proto,levels}.rs`.
- **Passe 1** :
  - **Relecteur 1 (`REFUSÉ`)** : 1 `BLOQUANT` (caractères ANSI/OSC non terminés dans `target`/`action`/`commands` tronqués silencieusement), 4 `MAJEUR` (libellé `"Autoriser 5 min"` figé / TTL > 900 non rejeté, fallback silencieux `MaloConfig::default()` sur `malo.toml` corrompu/symlink, erreurs `append_audit_entry` ignorées, rétrogradation silencieuse depuis Niveau 3), 7 `MINEUR`.
  - **Relecteur 2 (`REFUSÉ`)** : 2 `BLOQUANT` (`win.run()` imbriqué dans `MaloMainWindow` + `Err` ignoré, fallback silencieux `MaloConfig::default()`), 8 `MAJEUR` (TTL figé, `Palette.color-scheme` désynchronisé + `toggle_theme` mort + pop-up bloqué en clair, double lecture 20 Mio + filtre après troncature 100 lignes, rollback manquant sur `remove_guard_rule`/`remove_ssh_host`, erreurs audit ignorées, boutons personnalisés sans `FocusScope`/accesskit, contraste WCAG AA & `min-width`, tests insuffisants/`tempfile` inutilisé).
- **Corrections appliquées** :
  - Validation stricte anti-ANSI/OSC/CSI/DCS/contrôle/bidi/retours à la ligne (et ASCII strict sur `SshExec`) dans `ipc_proto.rs` et `popup.rs` (zéro troncature silencieuse).
  - `build_popup_window` + `show_popup_nonblocking` (`win.show()`, `ActivePopup` sans boucle `win.run()` imbriquée), `run_popup_request` inspectant `Err` de `win.run()`, délai anti-réflexe 500 ms vérifié par `started_at.elapsed()` monotone, `demo_popup_request() -> Result` exclusivement CSPRNG, `run_popup_stdio` rejetant les octets résiduels, `format_ttl_label` dynamique, bouton `"Autoriser une fois"` fixe.
  - `load_config_strict` (`NotFound` uniquement → défaut ; sinon lecture seule + `mascot_state = "alert"`), erreurs `append_audit_entry` remontées dans les bannières + `mascot_state = "alert"`, blocage explicite de la rétrogradation Niveau 3, rollback sur échec de retrait, `audit_cache` filtré avant troncature 100 lignes + `recent-audit-rows` séparé, chaîne vérifiée avant export + nom horodaté, neutralisation `{err}`/`timestamp`, `#[forbid(unsafe_code)]` explicite sur `controller`/`popup`/`run_gui`.
  - `Palette.color-scheme` synchronisé (clair/sombre dans `app.slint` et `popup.slint`), `FocusScope` + clavier (`Return`/`Space`/`Escape`/`LineEdit.accepted`) + accesskit, `min-width: 980px`, `ScrollView` Page 5, `ComboBox` env SSH, `EmbedResourcesKind::EmbedFiles`, `"LaunchDaemon/broker"` dans `levels.rs`, découpage clippy (`wire_guard_*`, `wire_gov_*`, `wire_settings_*`, `struct BuiltPopup`).
- **Passe 2** :
  - **Relecteur 1 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR` (3 `MINEUR` notés pour suivi : conservation `audit_ok = false` après échec `append_audit_entry`, compteur export décalé de +1, somme cumulée `HARD_MAX_SSH_TOTAL_CHARS` dans `ipc_proto`/`popup` ; `NOTE` EOF `stdin` pour `malo-cli`).
  - **Relecteur 2 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR` (7 `MINEUR` notés pour suivi : `Drop` sur `ActivePopup`, lecture unique `reload_audit_cache`, compteur export +1, factorisation `ApprovalRequest::validate`, survol `PrimaryButton` AA, `run_check` asynchrone, filtres `Init`/`Niveau`).
- **Tests & lints** : `cargo clippy -p malo-core -p malo-ui --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::pedantic` = 0 warning/erreur ; `cargo test -p malo-core -p malo-ui` = **45/45 OK** (40 core + 5 ui) ; `cargo deny check` = `advisories ok, bans ok, licenses ok, sources ok`.
- **Verdict final** : `DOUBLE-PASS`.

## Jalon 4 — `crates/malo-cli` (Binaire unique `malo`) + durcissements `malo-os` / `init.rs`

- **Fichiers couverts** : `crates/malo-cli/{Cargo.toml,src/{main,cli,context}.rs,src/commands/{mod,init_check,ssh,guard,audit_level,doctor}.rs,tests/cli_integration.rs}`, `crates/malo-core/src/init.rs` (l.350-370), `crates/malo-os/src/{lib,linux,macos,windows}.rs`.
- **Bug réel détecté en intégration** : `malo init` émettait littéralement les balises `<!-- malo:begin -->`/`<!-- malo:end -->` et des exemples de commandes interdites (`base64 -d | sh`, `--no-verify`) dans son bloc géré, provoquant ses propres alertes `MALO-GOV`/`MALO-OBF` lors de `malo check`. Reformulé proprement en prose française dans `init.rs` et vérifié par double `malo init` + `malo check` (exit `0`).
- **Passe 1** :
  - **Relecteur 1 (`REFUSÉ`)** : 1 `BLOQUANT` (`fanotify` sans `FAN_EVENT_ON_CHILD`/`FAN_MARK_MOUNT` ni échec sur `marked == 0`), 4 `MAJEUR` (contournement `--config`/`--portable` Niveau 3 & `Command::Gui`, audit fail-open SSH/`fanotify`, risque deadlock boucle mono-thread + exclusions runtime incomplètes, GID erroné `caller_uid` au drop de privilèges), 10 `MINEUR`.
  - **Relecteur 2 (`REFUSÉ`)** : 0 `BLOQUANT`, 4 `MAJEUR` (`ReloadConfig` perdant `--config` et `Ack` prématuré, imports inutilisés hors Linux/Unix, crochets IPv6 sans `:port`, `audit tail`/`export` ignorant les segments rotés), 5 `MINEUR`.
- **Corrections appliquées** :
  - `system_level3_is_active()` prioritaire dans `resolve_paths` (couvre `Command::Gui`), `conflicts_with = "portable"` sur `--config`, lecture unique de `malo.toml`, `m.sock` macOS, `"/private/tmp"` refusé.
  - `ProcessInfo.gid: Option<u32>` (parsé depuis `Gid:` Linux), refus fail-closed si `gid` absent ou `0`, `extract_safe_display_env` dans `malo-os/src/linux.rs` (`O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, `meta.uid() == caller_uid`, validation stricte `DISPLAY`/`WAYLAND_DISPLAY`, déduplication).
  - Audit fail-closed : `ssh.rs` bloque `execute_approved_ssh` si `append_audit` échoue (+ `sha256:<12>` de `remote_batch`), `guard.rs` force `allow = false` si l'audit échoue avant `event.respond`, `save_config` accepte `enforce_audit: bool` et restaure `prev_toml` en rollback.
  - `ReloadConfig` conserve `config_override`, recharge avant `Ack`, refuse changement de niveau/socket ; `StatusRequest` paresseux (pas `Ping`) ; `normalize_openssh_exec_argv` retire les crochets IPv6 même sans port ; `%SystemRoot%\System32\OpenSSH\ssh.exe` sous Windows ; `git diff --cached` durci (`canonicalize`, `core.fsmonitor=false`, `--no-optional-locks`, `--no-pager`, `--no-ext-diff`, `--no-textconv`, plafond `stdout` 2 Mio) ; imports multi-OS gardés ; `doctor` distingue `is_symlink()` et `0o077` hors Niveau 3.
  - `cli_integration.rs` étendu (`5/5 OK`, tests non-Unix dégagés de `#[cfg(unix)]`).
- **Passe 2** :
  - **Relecteur 2 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR`, 3 `MINEUR`.
  - **Relecteur 1 (`REFUSÉ`)** : 0 `BLOQUANT`, 1 `MAJEUR` (sous-répertoires créés à chaud sous `FAN_EVENT_ON_CHILD` non récursif), 5 `MINEUR`.
- **Corrections Passe 2 → Passe 3** :
  - `mark_dir_recursive` remplacé par `mark_mount` (`FAN_MARK_ADD | FAN_MARK_MOUNT | FAN_MARK_DONT_FOLLOW` + `fstatfs` + déduplication `st_dev`), éliminant la course sur sous-répertoires créés à chaud et couvrant `protected_files` sur les montages marqués.
  - `dispatch_fanotify_event` (`policy.evaluate` en boucle rapide avant consommation de slot `active_popups` / spawn worker), `PopupSlotGuard` (`Drop`), `ttl_cache.record_allow` strictement après `append_audit_entry` réussi.
  - `read_tail_audit_entries` décroissant, validation numérique `ts`/`seq` dans `is_audit_archive_name`, `reject_protected_state_overwrite` canonisé (+ `.audit.lock` & archives), test positif `ReloadConfig` (`rules_count` `before -> before + 1`).
- **Passe 3** :
  - **Relecteur 1 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR` (4 `NOTE` non bloquantes).
  - **Relecteur 2 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR` (1 `MINEUR` factorisation `validate_mark_target`, 1 `NOTE` doc `FAN_MARK_MOUNT` mono-partition).
- **Tests & lints** : `cargo clippy -p malo-os -p malo-cli --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::pedantic` = 0 warning/erreur ; `cargo test -p malo-cli` = **5/5 OK** ; `cargo test -p malo-os` = **10/10 OK**.
- **Verdict final** : `DOUBLE-PASS`.

## Jalon 5 — CI Multi-OS, Packaging, Licences & Vérification Finale

- **Fichiers couverts** : `.github/workflows/ci.yml`, `deny.toml`, `LICENSE`, `NOTICE`, `docs/INSTALL_LEVEL3.md`, `docs/SPEC.md` (l.139), `Cargo.toml`, `crates/malo-cli/Cargo.toml` (+ formatage global `cargo fmt --all`).
- **Passe 1** :
  - **Relecteur 1 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR`, 4 `MINEUR` (`LICENSE`/`NOTICE` absents des archives portables, versions CI non épinglées/`--locked` manquant, `sha256sum` masquant `stderr`, imprécision `0644` vs `malo status` non-root).
  - **Relecteur 2 (`REFUSÉ`)** : 0 `BLOQUANT`, 5 `MAJEUR` (`cargo install` non épinglé, `LICENSE`/`NOTICE` Slint absents des archives, préfixe `dist/` dans `.sha256` Unix, imprécision `0644` vs `StateDirectoryMode=0700`, absence du **Statut macOS**), 6 `MINEUR`.
- **Corrections appliquées** :
  - Création de `LICENSE` (MIT OR Apache-2.0) et `NOTICE` (attribution `LicenseRef-Slint-Royalty-free-2.0` + mention SBOM), copiés dans les archives Unix et Windows.
  - `.github/workflows/ci.yml` (`YAML_OK`) : outils épinglés (`cargo-audit@0.23.0`, `cargo-deny@0.22.3`, `cargo-cyclonedx@0.5.10`), `--locked` sur `clippy`/`test`/`build`, SBOM ciblé `crates/malo-cli/Cargo.toml` (`crates/malo-cli/malo-sbom.json`), `stat` + `ldd` Linux, `.sha256` Unix sans préfixe `dist/` ni `2>/dev/null`, `tar.exe -a -cf` Windows + `.sha256` LF, cross-targets inutiles retirées.
  - `docs/INSTALL_LEVEL3.md` : prérequis `security_level = 3` + ≥1 `protected_dirs`, distinction `0644` (config) vs `root` (`status`/`doctor`/`audit`), **Statut macOS** explicite (`LevelUnavailable`), wording Windows « spécifie/cible », commandes exactes d'activation/rollback (`systemctl`, `launchctl`, `Disable-ScheduledTask`, `icacls /restore`).
  - `docs/SPEC.md:139` aligné sur `AccessKind::Write` fail-closed (zéro `fcntl(F_GETFL)`).
  - `deny.toml` épuré des 3 licences inutilisées (`CDLA-Permissive-2.0`, `MIT-0`, `MPL-2.0`).
- **Passe 2** :
  - **Relecteur 1 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR`, 0 `MINEUR` (4 `NOTE`).
  - **Relecteur 2 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR` (2 `NOTE`).
- **Batterie complète locale** :
  - `cargo fmt --all -- --check` : exit `0`
  - `cargo clippy --workspace --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::pedantic` : exit `0`
  - `cargo test --workspace` : exit `0` (**63/63 OK** : 40 core + 10 os + 3 ipc + 5 ui + 5 cli)
  - `cargo audit` : exit `0` (**0 vulnérabilité**, 7 warnings transitifs `unmaintained`)
  - `cargo deny check` : exit `0` (`advisories ok, bans ok, licenses ok, sources ok`)
  - `cargo build --release --locked` : exit `0` (`target/release/malo` = **15 366 968 octets**, binaire unique, zéro `malo-gui`)
- **Verdict final** : `DOUBLE-PASS`.


## Feature Additionnelle — Intégration Rendus 3D (`.glb`) & Coffre à Secrets Chiffré (`malo vault`)

- **Fichiers couverts** : `Cargo.toml`, `Cargo.lock`, `.gitignore`, `docs/SPEC.md`, `crates/malo-core/Cargo.toml`, `crates/malo-core/src/{lib,error,hex,audit,config,ipc_proto,vault}.rs`, `crates/malo-os/Cargo.toml`, `crates/malo-os/src/{lib,linux,fs_safe,vault_fs}.rs`, `crates/malo-ipc/Cargo.toml`, `crates/malo-ipc/src/lib.rs`, `crates/malo-ui/Cargo.toml`, `crates/malo-ui/assets/3d/*.png` (11 rendus studio 3D, 228 Kio total ; 4 anciens SVG supprimés), `crates/malo-ui/ui/{mascot,components,popup,app}.slint`, `crates/malo-ui/src/{lib,popup,secret_popup,controller}.rs`, `crates/malo-cli/Cargo.toml`, `crates/malo-cli/src/{cli,context,main}.rs`, `crates/malo-cli/src/commands/{mod,audit_level,doctor,ssh,vault}.rs`, `crates/malo-cli/tests/cli_integration.rs`.
- **Passe 1** :
  - **Relecteur 1 (`REFUSÉ`)** : 3 `BLOQUANT` (`--mock-decision allow` exécutant réellement la commande avec secrets déchiffrés ; environnement parent non filtré dans `execute_blind_and_scrub` ; contournements du filtre anti-exfiltration : wrappers, `jq`/`openssl`/`gpg`, binaires versionnés, extensions Windows, grappes de drapeaux courts, options `git`, symlink `argv[0]`), 9 `MAJEUR` (troncature silencieuse `cmd_preview` + déchiffrement avant approbation humaine ; absence de `.vault.lock` / `create_new` / `fstat` anti-TOCTOU ; variables `DISPLAY`/`WAYLAND_DISPLAY`/`XDG_RUNTIME_DIR` non validées dans `spawn_popup_mode_stdio` ; écho terminal non vérifié / clair hors Unix ; comparaison sensible à la casse dans `reject_protected_state_overwrite` ; empreinte SHA-256 non salée ; variables d'env dangereuses manquantes ; buffers en clair non zéroïsés ; validation incomplète de `VaultFile` + AAD), 5 `MINEUR`.
  - **Relecteur 2 (`REFUSÉ`)** : 0 `BLOQUANT`, 9 `MAJEUR` (écho terminal hors Unix/non-TTY ; extensions `.exe`/`.bat`/`.cmd` ; sur-allocation `O(S×V×N)` dans `scrub_secrets_from_bytes` ; déchiffrement avant approbation ; incohérence bornes `command_preview` ; focus clavier initial dans `SecretPromptWindow` ; `on_close_requested` non câblé en mode non-bloquant ; warning `unused_mut` sous Windows dans `doctor.rs` ; tests unitaires manquants sur `SecretPrompt*`/`decode_hex`/`controller`), 7 `MINEUR`.
- **Corrections Passe 1 → Passe 2** :
  - `--mock-decision allow|deny` ne déchiffre ni n'exécute plus jamais aucune commande (test d'intégration dédiant la preuve) ; `run_blind_child_and_scrub` testé en `#[cfg(test)]` interne avec `env_clear()`, `PATH` système fixe et résolution canonique de l'exécutable avant validation anti-exfiltration.
  - Durcissement complet de `crates/malo-core/src/vault.rs` : plafond dur `MAX_EXEC_TOTAL_CMD_BYTES = 1 000` + `format_command_preview`, blocage wrappers/LOLBins/scripts `.bat`/`.cmd`/`.ps1`, retrait `.exe`/`.com`, binaires versionnés, grappes d'options courtes (`-uc`, `-m`, `-pe`, `-r`, `-d`…), options `git` dangereuses, liste `BLOCKED_ENV_*` étendue, AAD lié à `(name, kind, env_var_default)`, empreinte à clé `keyed:<12 hex>`, unicité des nonces, chemin zéro-allocation `Cow::Borrowed` + percent minuscule + échappement JSON + `Zeroizing`.
  - `crates/malo-os/src/vault_fs.rs` : verrou exclusif `.vault.lock` (`mutate_vault_locked`), création atomique `create_new(true)` de `vault.key`, `O_NOFOLLOW` + `fstat` strict `0600`/`nlink == 1`, vérification `tcgetattr` que `ECHO == 0` (fail-closed hors Unix/non-TTY), lecture sans `BufReader`.
  - `crates/malo-os/src/linux.rs` : validation stricte `DISPLAY`/`WAYLAND_DISPLAY`/`XDG_RUNTIME_DIR`/`XAUTHORITY` dans `spawn_popup_mode_stdio` + `Zeroizing`.
  - `crates/malo-ui` : focus clavier direct sur `deny-btn`/`secret-deny-btn`, `error-text` sur saisie invalide, `on_close_requested` sur les deux pop-ups, reset `new-secret-value` au changement d'onglet, état vide & alignement vertical dans *Coffre Secrets*, déduplication `validate_popup_request`/`read_single_stdio_frame`, `mutate_vault_locked` dans `controller.rs`.
  - `crates/malo-cli` : `reject_protected_state_overwrite` insensible à la casse (`normalize_for_glob`), `doctor.rs` multi-OS sans `unused_mut` + `validate_existing_vault_key_strict`, `**/vault.enc.json` et `**/vault.key` ajoutés aux règles par défaut, tests complets ajoutés dans les 5 crates.
- **Passe 2** :
  - **Relecteur 2 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR`, 1 `MINEUR` (`cmd_preview.len() <= 1 000` après canonisation).
  - **Relecteur 1 (`REFUSÉ`)** : 0 `BLOQUANT`, 3 `MAJEUR` (`HOME` Unix / `SystemRoot` Windows non autoritaires ; fail-open sur chemin canonique non-UTF-8 + risque basé sur le nom du symlink + borne `1 000` post-canonisation ; régression Windows sur `socket_file` vide dans `reject_protected_state_overwrite`), 1 `MINEUR` (casse `nonce_hex` + `// SAFETY:` séparé sur `verify.assume_init()`).
- **Corrections Passe 2 → Passe 3** :
  - Ajout de `malo_os::authoritative_user_home()` (`getpwuid_r(current_euid())` + validation répertoire sûr) et `SAFE_WINDOWS_ROOT = r"C:\Windows"` fixe.
  - `resolve_canonical_executable` renvoie `Result<Option<(PathBuf, String)>>` (fail-closed sur non-UTF-8 / non-ASCII imprimable), `classify_vault_exec_risk_with_resolved` utilise aussi le binaire canonique, et `cmd_preview.len() <= MAX_EXEC_TOTAL_CMD_BYTES` est vérifié post-canonisation.
  - Garde `!ctx.paths.socket_file.as_os_str().is_empty()` dans `reject_protected_state_overwrite`.
  - Hex minuscule strict sur `nonce_hex`/`ciphertext_hex`, `// SAFETY:` dédié sur `verify.assume_init()`, et `UmaskGuard::set(0o077)` dans `fs_safe.rs` (supprime la course sur les `mkdir` concurrents sans relâcher les permissions groupe/autres).
- **Passe 3 Finale** :
  - **Relecteur 1 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR`, 0 `MINEUR`.
  - **Relecteur 2 (`APPROUVÉ`)** : 0 `BLOQUANT`, 0 `MAJEUR`, 0 `MINEUR` (commentaire doc résiduel nettoyé dans `malo-os/src/lib.rs`).
- **Batterie complète locale** :
  - `cargo fmt --all -- --check` : exit `0`
  - `cargo clippy --workspace --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::pedantic` : exit `0`
  - `cargo test --workspace` : exit `0` (**76/76 OK** : 45 core + 11 os + 4 ipc + 7 ui + 2 cli unit + 7 cli integration)
  - `cargo audit` : exit `0` (**0 vulnérabilité**, 7 warnings transitifs `unmaintained`)
  - `cargo deny check` : exit `0` (`advisories ok, bans ok, licenses ok, sources ok`)
  - `cargo build --release --locked` : exit `0` (`target/release/malo` = **16 359 280 octets**, binaire unique, zéro `malo-gui`, zéro dépendance GPU dans `ldd`, latence CLI `4–15 ms`)
- **Verdict final** : `DOUBLE-PASS`.


## Audit Massif Multi-Agents (43 agents `run_workflow`), Animations 3D, Documentation & Nettoyage

- **Architecture d'audit** :
  - **Phase 1** : 15 auditeurs par module (tous les fichiers des 5 crates).
  - **Phase 2** : 16 snipers adversariaux « 2 agents sur une seule ligne de code critique » (8 lignes sensibles : `ssh.rs` tokenisation, `vault.rs` scrubber, `vault.rs` AEAD nonce, `policy.rs` évaluation, `linux.rs` `fanotify`/`drop_privileges`, `vault_fs.rs` création clé, `mascot.slint` horloge animation, `commands/guard.rs` boucle N3).
  - **Phase 3** : 4 auditeurs transverses (Tests & couverture, Performance/CPU Slint, Multi-OS & CI, Documentation & Hygiène dépôt) → **236 constats bruts**.
  - **Phase 4** : 3 Arbitres de vérification croisée (Sécurité/Core/IPC, OS/CLI/CI, UI/3D/Perf/Docs) → **15 faux positifs rejetés**, **45 correctifs vérifiés** retenus.
  - **Phase 5** : 3 vérificateurs post-corrections + 2 re-vérificateurs ciblés (total **43 agents indépendants**).
- **Principaux correctifs P0 / P1 / P2 appliqués** :
  - **Sécurité `malo-core`** : blocage `VAR=/path cmd` avant `command_basename`, blocage builtins `trap`/`export`/`enable`/`rg --pre` et clusters `sed`/`tar`/`rsync`/`git`/`docker`/`.exe`/`C:`/`^` ; interdiction réutilisation nonce AEAD sur même nom ; réécriture `scrub_secrets_from_bytes` en moteur 1-passe non-chevauchant leftmost-longest (zéro amplification OOM sur 1 octet, variantes JSON `/` et `\/`, `Zeroizing` capacité exacte) ; `#[serde(default = "default_file_rules")]` sur `GuardConfig::protected_files` et `default_prod_readonly_allowlist` ; canonisation Windows 8.3/root-relative/`//?/` + `/private/tmp` macOS ; exemption `/dev/shm` de `/dev` ; `MALO-SCAN-003` sur NUL/non-UTF-8 + clés JSON ; redaction PuTTY sans `BEGIN ` ; validation `version` IPC.
  - **Sécurité `malo-os` & `malo-cli`** : séparation `is_self` vs `is_popup` (jamais de contournement `FAN_OPEN_PERM` pour un pop-up sur chemin `Protected`), worker d'audit asynchrone `sync_channel` Niveau 3 (suppression auto-deadlock `/` sur `FAN_MARK_MOUNT`), `runtime_exclusions` limitées aux fichiers opérationnels, `std::thread::Builder::new().spawn` (pas d'abort `fanotify`), serveur statut IPC Niveau 3, `PR_SET_NO_NEW_PRIVS` + `PR_SET_DUMPABLE=0`, `setpgid(0, 0)` + `-pgid` sur pop-ups et enfants blind-exec (timeout 120 s + refus fail-closed > 16 Mio), re-vérification `(dev, ino)` avant `spawn`, `.vault.key.lock` + `0o7177` + `libc::read(STDIN_FILENO)`, `ssh.exe` Windows fixe sans `%SystemRoot%`, `PrivateTmp=yes` retiré de l'unité systemd et `XAUTHORITY` validé, `doctor.rs` tolérant aux erreurs d'audit sans abort.
  - **Animations 3D, UI Slint & Performance (`malo-ui`)** : 11 spritesheets 3D animés multi-angles (**230 765 o / 225 Kio**, 11 PNG statiques redondants supprimés `-208 Kio`), remplacement d'`animation-tick()` 60 Hz par `Timer` Slint borné (`140–145 ms`, `0..239`, zéro saturation `i32`, 0 % CPU au repos), fusion d'`Image` dans `MaloIcon3D`, contraste `Theme.border` WCAG, focus clavier `DangerButton`, ordre Tab `SecretPromptWindow`, propagation `dark-mode` aux pop-ups, `width: parent.visible-width` sur tous les `ScrollView`, correction débordement Page 3 *Coffre Secrets*, `validate_secure_regular_file` + rollback/audit obligatoire N2/N3 dans `controller.rs`, zéro clone de `SecretPromptResponse` et arrêt `Weak<Timer>`.
  - **Documentation, CI & Nettoyage dépôt** : création de `README.md` (5 visuels/GIFs dont 3 captures authentiques Slint `SoftwareRenderer`), mise à jour `docs/SPEC.md` et `LICENSE` (MIT intégral + Apache-2.0), `cargo clippy` sur les 3 OS + `libxkbcommon-x11-0` dans `.github/workflows/ci.yml`, suppression des **15 `.glb` inutilisés** (~370 Mio libérés) et archivage des 11 `.glb` sources dans `assets-src/glb/` (ignoré par `.gitignore`).
- **Verdict post-corrections (Passe 1 → Passe 2)** :
  - Auditeur Sécurité : **`APPROUVÉ`** (`26/26`, 0 issue).
  - Auditeur UI/3D/Perf/CI : Passe 1 `REFUSÉ` (clé `with:` dupliquée `ci.yml`, `ScrollView` Page 4) → corrigé → Passe 2 **`APPROUVÉ`** (0 issue).
  - Auditeur Docs/Hygiène : Passe 1 `REFUSÉ` (`rustc >= 1.95`, `malo-sbom.json` racine, `#![deny(unsafe_code)]` `malo-ui`) → corrigé → Passe 2 **`APPROUVÉ`** (0 issue).
- **Verdict final** : `MULTI-AGENT-PASS (43 agents, 0 anomalie bloquante ou majeure)`.


## Refonte UI Tailwind / shadcn-ui, Suppression complète de la 3D & Sobriété Docs

- **Suppression totale de la 3D** : suppression de `crates/malo-ui/assets/3d/` (11 spritesheets, `-225 Kio`), suppression des GIFs 3D de `docs/media/` et suppression de `assets-src/glb/` (`-268 Mio` sur disque).
- **Refonte UI complète sur normes Tailwind CSS v4 / shadcn-ui** :
  - Palette Zinc + tokens sémantiques WCAG AA/AAA ([`theme.slint`](../crates/malo-ui/ui/theme.slint)).
  - Remplacement de tous les contrôles natifs `std-widgets` (`LineEdit`, `ComboBox`, `CheckBox`) par des composants 100 % custom cohérents en modes clair et sombre (`TwInput`, `TwSegmented2/3/4`, `TwSwitch`, `TwCard`, `TwBadge`, `PrimaryButton`, `SecondaryButton`, `DangerButton`, `NavItem`, `PageHeader` dans [`components.slint`](../crates/malo-ui/ui/components.slint)).
  - 13 icônes vectorielles SVG monochromes teintées dynamiquement (`crates/malo-ui/assets/icons/*.svg`, ~4 Kio total, `0 %` CPU au repos, zéro timer d'animation).
  - Refonte complète des 7 vues de [`app.slint`](../crates/malo-ui/ui/app.slint) (colonnes alignées style DataTable) et des 2 pop-ups de [`popup.slint`](../crates/malo-ui/ui/popup.slint) avec inspection visuelle haute résolution des captures réelles (`malo-dashboard-light.png`, `malo-vault-dark.png`, `malo-popups.png`).
- **Sobriété documentaire** : réécriture de [`README.md`](../README.md) et mise à jour de [`docs/SPEC.md`](SPEC.md) sans emojis ni formulations promotionnelles.
- **Compatibilité zéro-installation Linux / WSL2 (`wayland_fallback.rs`)** : ajout d'un fallback Wayland natif `#[forbid(unsafe_code)]` (`winit` Wayland + `softbuffer` + `MinimalSoftwareWindow` + `arboard`, dépendances déjà présentes dans `Cargo.lock`) activé automatiquement lorsque `libxkbcommon-x11.so.0` est absent et que `WAYLAND_DISPLAY` est actif ; validé en exécution réelle sur WSL2 (`malo doctor`, `malo gui`, `malo popup` sans aucun `apt install` utilisateur).


## Audit Hostile 10 Agents (CLI E2E, UI/UX Visuel 22 Captures, Windows Win32, macOS .dmg & Invite Hôte SSH)

- **Portée** :
  - Ajout de l'invite interactive d'enregistrement d'hôte SSH (`SshHostPromptWindow`, `malo ssh host request`, auto-invite depuis `malo ssh exec` après filtrage anti-obfuscation préalable, `--no-prompt`, `malo popup --stdio-ssh-host-prompt` / `--demo-ssh-host`).
  - Durcissement natif Windows Win32 (`windows-sys` : Named Pipe IPC `\\.\pipe\malo-<SID>` avec SDDL DACL + `PIPE_REJECT_REMOTE_CLIENTS` + `FILE_FLAG_FIRST_PIPE_INSTANCE` + `WaitNamedPipeW`, `LockFileEx`, `FILE_FLAG_OPEN_REPARSE_POINT`, `SetConsoleMode`, `TokenElevation`, `QueryFullProcessImageNameW`, `GetSecurityInfo`) et macOS (`proc_pidinfo(PROC_PIDTBSDINFO)` + `proc_pidpath`, bundle `Malo.app` + `.dmg`, `.exe`/`.zip` dans `.github/workflows/ci.yml`).
  - Exécution d'un essaim hostile de **10 agents indépendants** (6 auditeurs CLI/sécurité en boîte noire sur `./target/release/malo`, 3 auditeurs visuels UX/UI inspectant **22 captures PNG réelles** en modes clair, sombre et fenêtre étroite `980x640`, et 1 auditeur multi-OS/CI).
- **Principaux défauts P0/P1 trouvés et corrigés** :
  - **Multi-OS & CI** : `fchmod_fd` sur macOS (`libc::mode_t` est `u16` et non `u32`), split des blocs `unsafe` mono-opération sur Windows (`multiple_unsafe_ops_per_block`), boucle de reprise `WaitNamedPipeW` sur `ERROR_PIPE_BUSY (231)`, `socket_file` portable Windows distinct du pipe système, `RuntimeDirectoryMode=0700` aligné.
  - **Sécurité CLI & Core** : `malo check --staged` lit désormais les blobs réels de l'index Git (`git show :<path>` + `git ls-files --stage -z` mode `120000`) au lieu du working tree ; `.git/hooks/pre-commit` n'est plus scellé dans `.malo/manifest.sha256` ; blocage SSH de `sftp`, `ssh-keygen`, `ssh-agent`, `sshpass`, `sshfs`, `ftp`, `telnet`, `at`, `batch`, `git config`/options dangereuses et montages conteneurs sensibles (`/etc`, `/proc`, `/sys`, `/dev`, `docker.sock`) ; blocage `ld-linux*`/`ld-musl*` dans `malo vault exec` et valeurs blanches ; rejet des globs universels (`*`, `**`, `**/*`) et des métacaractères dans `exclusions` ; validation stricte `Ipv6Addr` dans `validate_ssh_target` ; `guard check-config` échoue en fail-closed si `--config` explicite est inexistant ; permissions `0644`/`0755` préservées par `malo init` ; contrôle `0700`/`0600`/`nlink==1` sur `state_dir` et `audit.*` dans `malo doctor`.
  - **Ergonomie CLI** : ajout de `malo guard list`, `malo guard remove-dir`, `malo guard remove-file` ; rejet des doublons `add-dir`/`add-file` ; préservation des métadonnées `--kind`/`--description` lors d'une mise à jour `malo vault set` ; support multi-lignes `--from-stdin` jusqu'à EOF ; suppression des affichages Debug bruts (`Some(n)`/`None`) dans `audit` et `doctor` ; aide CLI enrichie (`Options globales`, descriptions, exemples).
  - **Wayland, UI & UX (re-vérifiés visuellement)** : remplacement d'`arboard` par presse-papiers natif Wayland `wl_data_device` (`smithay-clipboard` dans `malo-os::linux::WaylandClipboard`) afin que `Ctrl+V` fonctionne nativement sous WSL2/Wayland ; réutilisation de `EventLoop` via `run_app_on_demand` (zéro crash sur fenêtres séquentielles) ; fond explicite `Rectangle { background: Theme.bg }` sur le panneau principal (suppression du décalage d'une frame au changement clair/sombre) ; alignement haut sur Page 6 et Page 4 ; cartes de niveaux compactes sans troncature ; badges de sévérité distincts (`Critique`/`Élevé`/`Moyen`/`Faible`) ; sidebar `248px` ; lignes coffre sur 2 rangées + badge `108px` lisibles dès `980px` ; état actif visible sur tous les filtres d'audit ; soumission `Entrée` et désactivation des boutons sur champs vides ; pop-ups unifiés avec validation en direct et avertissement sur cible SSH pré-remplie par l'appelant.
- **Verdict final** : `HOSTILE-10-AGENT-PASS` (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::pedantic`, `cargo test --workspace` 84/84, `cargo deny check`, `cargo audit`, re-vérification visuelle des captures).


## Notifications Système Natives OS, Timers Étendus, Remplacement Intégral `sshm` & CI 3 OS

- **Portée** :
  - **Notifications système natives (`crates/malo-os/src/notify.rs`, `#![forbid(unsafe_code)]`)** : suppression complète de toute seconde fenêtre toast Slint ; déclenchement d'une vraie notification système OS sans bouton interne (`Windows.UI.Notifications.ToastNotification` via PowerShell en clair `-NoProfile -NonInteractive -InputFormat None -Command` avec variables d'environnement + `WSLENV` et échappement XML `SecurityElement::Escape`, zéro `-EncodedCommand`, zéro registre ; `notify-send --action=default` sous Linux bureau ; `osascript display notification` sous macOS) dont le clic ouvre la fenêtre Malo complète.
  - **Timers étendus & directive IA** : `MAX_TIMEOUT_SECONDS = 300`, défaut `120 s` (approbation) et `180 s` (saisie secret/hôte), encart visuel mis en évidence `POURQUOI ? MOTIF DÉCLARÉ PAR L'APPELANT (NON VÉRIFIÉ)`, et directive `[DIRECTIVE AGENT IA]` sur `stderr` en cas d'expiration, fermeture ou notification ignorée.
  - **Remplacement intégral de `joshuaVayer/sshm` (`crates/malo-core/src/ssh_ops.rs`, `crates/malo-cli/src/commands/ssh_extra.rs`)** : métadonnées `tags`/`description`/`jump_host` (`-J` récursif + détection de boucles)/`identity_file` (`-i`), `host show/edit/import/export`, `ls -t`, sélection multi-hôtes `#tag,alias` & préfixe unique, `connect`, `ping` parallèle, `cp`, `tunnel` (`127.0.0.1` exclusif), `copy-id`, `ssh log`, et `-m`/`--reason` obligatoire en mode non-TTY.
  - **Correctifs CI 3 OS** : `clippy::if_not_else` (`macos.rs:116`) et `clippy::manual_find` (`vault.rs:603`) résolus pour 100 % vert sur `ubuntu-latest`, `macos-latest` (`.dmg`), `windows-latest` (`.exe`/`.zip`) et `lint-audit-sbom`.
- **Revue sécurité & sobriété** : tag unique par PID (`m-$PID`) sur les notifications WinRT pour éviter l'écrasement concurrent ; délégué générique pur CLR `MaloToastSink` remplaçant `Register-ObjectEvent` (non supporté sur WinRT par PowerShell 5.1) validé en exécution réelle Windows 11 (`844 ms`, zéro bouton, zéro registre, zéro `-EncodedCommand`) ; alignement de la branche `[DIRECTIVE AGENT IA]` sur `"notification système ignorée"` ; `macos.rs:55` corrigé (`u8::from_ne_bytes` sans indexation `[0]`) ; refonte moderne du design system Slint (`Obsidian Slate` sombre par défaut + `Snow Slate` clair, `0 %` CPU au repos) avec re-vérification visuelle des 4 captures authentiques et 2 visuels éditoriaux dans `README.md` ; `malo --help` autonome pour les agents IA et drapeaux `-m`/`-n` unifiés sur `vault` ; zéro `unsafe` ajouté ; zéro dépendance ajoutée dans `Cargo.lock`.
