<!-- malo:begin -->
# Règles de gouvernance déterministe — malo

Profil actif : **standard**

## Garde-fous sécurité invariables
- Ne jamais lire, afficher ou commiter de secrets (`.env`, `site_config.json`, clés privées, tokens).
- Ne jamais exécuter de commandes obfusquées (décodage encodé envoyé vers un shell, évaluation dynamique, commande PowerShell encodée, téléchargement exécuté directement dans un shell).
- Ne jamais modifier les balises gérées par malo (début/fin) ni `.malo/manifest.sha256` sans validation humaine.
- Utiliser `malo ssh` (`host list`, `exec -m "<motif>"`, `cp`, `tunnel`, `connect`, `ping`) pour toute opération distante à la place de `ssh`/`scp`/`sftp`/`sshm` ; `prod` reste bloqué par défaut.
- Utiliser `malo vault exec --secret <nom>=<ENV>` (ou `malo vault request` si manquant) pour injecter un secret sans jamais le lire ni l'afficher.

## Stacks détectées et vérifications locales
- **Rust / Cargo** (`Cargo.toml`) :
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
- **GitHub Actions** (`.github/workflows/`) :
  - `malo check`

Source canonique : `.malo/rules.md` — vérifiable via `malo check`.
<!-- malo:end -->
