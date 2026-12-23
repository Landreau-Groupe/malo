# Politique de sécurité — `malo`

## Versions prises en charge

| Version | Support sécurité |
|---|---|
| `0.1.x` (`main`) | Oui |

## Signaler une vulnérabilité

Ne publiez jamais de vulnérabilité ni de preuve de concept exploitable dans une issue publique.

- Utilisez le mécanisme privé **GitHub Security Advisories** du dépôt : `https://github.com/Landreau-Groupe/malo/security/advisories/new`.
- Incluez autant que possible : version/commit, OS (Linux, WSL2, macOS, Windows), niveau actif (`1`/`2`/`3`), commande ou règle concernée et reproduction minimale utilisant exclusivement des **données synthétiques** (aucun secret réel).

## Périmètre et limites résiduelles connues

La posture de sécurité, le modèle STRIDE et les limites structurelles assumées sont documentés en détail dans [`docs/SPEC.md`](docs/SPEC.md) et [`docs/INSTALL_LEVEL3.md`](docs/INSTALL_LEVEL3.md), notamment :

- **Niveaux 1 et 2 (même UID)** : ne protègent pas contre un processus local malveillant partageant le même utilisateur OS ; seul le **Niveau 3 (`fanotify`)** sépare les privilèges sur les fichiers protégés sous Linux/WSL2.
- **Limites noyau `fanotify`** : libération fail-open sur arrêt brutal (`SIGKILL`/OOM) du démon, accès via `/proc/<pid>/root`, `io_uring`, bind mounts ou hard links préexistants hors montage marqué.
- **macOS et Windows Niveau 3** : les Niveaux 1 et 2 sont actifs ; l'interception temps réel Niveau 3 reste planifiée (`LevelUnavailable`).
