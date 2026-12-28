use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

const ROOT_AFTER_HELP: &str = "\
Guide express pour agents IA (autonome en un seul appel) :
  1. Découvrir sans déranger l'utilisateur (lecture seule, zéro notification) :
       malo ssh host list            Lister les hôtes SSH déclarés (alias, profils, tags)
       malo vault list               Lister les secrets disponibles (noms/variables, jamais les valeurs)
       malo status                   Vérifier le niveau actif et l'état de l'audit
       malo guard test-rule <chemin-absolu> read   Vérifier la protection avant de lire

  2. Exécuter des actions encadrées (toujours indiquer -m / --reason clair) :
       malo ssh exec --host <alias|#tag> -m \"<pourquoi>\" -- <cmd>
       malo ssh cp|tunnel|ping|connect ... -m \"<pourquoi>\"
       malo vault exec --secret <nom>[=<VAR>] -m \"<pourquoi>\" -- <cmd>
       malo vault request --name <nom> -m \"<pourquoi>\"
       malo sudo exec -m \"<pourquoi>\" -- <cmd>   (opt-in désactivé par défaut ; fenêtre critique rouge, 0 TTL)
       malo guard request <fichier-absolu> -m \"<pourquoi>\"   Lecture unique après accord
       malo check --staged

  3. Ressource manquante (hôte SSH ou secret absent) :
       `malo ssh exec` / `malo vault exec` (ou `ssh host request` / `vault request`)
       ouvrent automatiquement une fenêtre sécurisée pour l'utilisateur.
       Ne jamais demander de secret dans le chat ni lire `.env`, `site_config.json` ou `~/.ssh/*`.

  4. Tester sans déranger :
       Ajouter `--dry-run` (`-n`) pour valider filtres et arguments sans notification ni fenêtre.

Codes retour :
  0  Succès ou action autorisée
  1  Bloqué par un filtre déterministe ou alerte de sécurité (`check`, `ssh`, `vault`, `sudo`, `guard`)
  2  Erreur de configuration, d'arguments ou d'environnement
  3  Refus humain explicite, notification/fenêtre ignorée ou délai expiré

Règle anti-nuisance :
  Toujours préciser un `-m` / `--reason` honnête expliquant le pourquoi de la demande.
  Sur un code retour `3`, ne JAMAIS relancer en boucle : suivre `[DIRECTIVE AGENT IA]`
  sur `stderr` (continuer une autre tâche indépendante ou attendre que l'utilisateur soit prêt).";

#[derive(Debug, Parser)]
#[command(
    name = "malo",
    version,
    about = "Suite SI locale déterministe : gouvernance IA, intégrité, garde SSH, coffre à secrets et protection fichiers (zéro IA, zéro réseau sortant).",
    after_help = ROOT_AFTER_HELP
)]
pub struct Cli {
    /// Force le mode portable (configurations et journaux stockés à côté de l'exécutable).
    #[arg(long, global = true, help_heading = "Options globales")]
    pub portable: bool,

    /// Chemin explicite vers un fichier `malo.toml` (interdit au Niveau 3).
    #[arg(
        long,
        global = true,
        conflicts_with = "portable",
        value_name = "FICHIER",
        help_heading = "Options globales"
    )]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Détecte la stack du dépôt et synchronise la gouvernance multi-IA avec manifeste SHA-256.
    Init(InitArgs),
    /// Vérifie le manifeste SHA-256, les secrets, l'obfuscation et les liens symboliques suspects.
    Check(CheckArgs),
    /// Gestion des hôtes SSH et exécution déterministe filtrée avant approbation humaine.
    Ssh(SshArgs),
    /// Coffre chiffré (mots de passe, clés API, tokens) avec injection aveugle et saisie à la demande.
    Vault(VaultArgs),
    /// Exécution `sudo -A -k` locale encadrée (opt-in, désactivée par défaut, fenêtre critique).
    Sudo(SudoArgs),
    /// Protection des dossiers centralisés et fichiers dispersés (règles, testeur, démon local).
    Guard(GuardArgs),
    /// Consultation, vérification cryptographique et export du journal d'audit chaîné SHA-256.
    Audit(AuditArgs),
    /// Affiche l'état synthétique courant de `malo`.
    Status,
    /// Consulte, prévisualise ou modifie le niveau de sécurité progressif (1 / 2 / 3).
    Level(LevelArgs),
    /// Diagnostic de l'environnement (permissions, fanotify/WSL2, audit, IPC, session graphique).
    Doctor,
    /// Ouvre l'interface graphique spatiale 3D native `wgpu` (initialisation paresseuse).
    Gui,
    /// Ouvre un pop-up compact fail-closed (`--stdio-approval`, `--stdio-approval-notify`, `--stdio-secret-prompt`, `--stdio-ssh-host-prompt`, `--demo-secret`, `--demo-ssh-host`).
    Popup(PopupArgs),
    /// Helper interne invoqué par OpenSSH via `SSH_ASKPASS` (aucun secret en argv ni en env).
    #[command(name = "__internal-ssh-askpass", hide = true)]
    InternalSshAskpass {
        /// Invite texte transmise par OpenSSH.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        prompt: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Dossier du dépôt cible (défaut : dossier courant).
    #[arg(default_value = ".")]
    pub dir: PathBuf,

    /// Cibles séparées par des virgules (`all` ou `agents,claude,gemini,cursor,copilot`).
    #[arg(long, default_value = "all")]
    pub targets: String,

    /// Installe ou met à jour le hook Git `pre-commit` de façon non destructive.
    #[arg(long)]
    pub install_hook: bool,

    /// Affiche le plan sans rien écrire sur le disque.
    #[arg(short = 'n', long)]
    pub dry_run: bool,

    /// Profil de gouvernance (`standard` ou `strict`).
    #[arg(long, value_enum, default_value_t = ProfileArg::Standard)]
    pub profile: ProfileArg,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProfileArg {
    Standard,
    Strict,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Dossier du dépôt cible (défaut : dossier courant).
    #[arg(default_value = ".")]
    pub dir: PathBuf,

    /// Analyse uniquement les fichiers stagés dans Git (`git diff --cached --name-only -z`).
    #[arg(long)]
    pub staged: bool,

    /// Format de sortie du rapport (`text`, `json`, `sarif`).
    #[arg(long, value_enum, default_value_t = CheckFormat::Text)]
    pub format: CheckFormat,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CheckFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Args)]
pub struct SshArgs {
    #[command(subcommand)]
    pub subcommand: SshSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SshSubcommand {
    /// Ajoute, liste, affiche, modifie, importe, exporte ou demande l'enregistrement d'hôtes SSH.
    Host(SshHostArgs),
    /// Lister ou révoquer les accords dev (création uniquement par consentement dans la fenêtre).
    Grants {
        #[command(subcommand)]
        action: GrantAction,
    },
    /// Filtre puis soumet à approbation humaine un lot borné de commandes SSH (alias, préfixe ou `#tag,alias`).
    Exec(SshExecArgs),
    /// Ouvre une session SSH interactive vers un hôte déclaré après approbation humaine.
    Connect(SshConnectArgs),
    /// Teste la connectivité SSH en parallèle sur un ou plusieurs hôtes (après approbation).
    Ping(SshPingArgs),
    /// Transfère un fichier via `scp` en résolvant les alias (`alias:/chemin`) après approbation.
    Cp(SshCpArgs),
    /// Ouvre un tunnel SSH local strictement lié à `127.0.0.1` après approbation humaine.
    Tunnel(SshTunnelArgs),
    /// Installe votre clé publique SSH sur un hôte non-prod via `ssh-copy-id` après approbation.
    CopyId(SshCopyIdArgs),
    /// Affiche les dernières entrées SSH du journal d'audit chaîné SHA-256.
    Log {
        /// Nombre maximal d'entrées SSH à afficher.
        #[arg(short = 'n', long, default_value_t = 30)]
        lines: usize,
    },
}

#[derive(Debug, Subcommand)]
pub enum GrantAction {
    /// Afficher les accords (dev permanents et accords de session jusqu'au redémarrage).
    #[command(alias = "ls")]
    List,
    /// Révoquer définitivement l'accord de cet identifiant complet.
    Revoke { id: String },
    /// Révoquer immédiatement tous les accords « jusqu'au redémarrage » de la session en cours.
    ClearSession,
}

#[derive(Debug, Args)]
pub struct SshHostArgs {
    #[command(subcommand)]
    pub action: SshHostAction,
}

#[derive(Debug, Subcommand)]
pub enum SshHostAction {
    /// Déclare un nouvel hôte SSH.
    Add {
        /// Alias court de l'hôte (caractères [A-Za-z0-9._-]).
        #[arg(long)]
        alias: String,
        /// Profil d'environnement (`dev`, `staging` ou `prod`, ce dernier bloqué par défaut).
        #[arg(long, value_enum)]
        env: EnvArg,
        /// Cible OpenSSH au format `[user@]hôte[:port]` ou `[user@][ipv6][:port]`.
        #[arg(long, conflicts_with_all = ["user", "host", "port"])]
        target: Option<String>,
        /// Nom d'utilisateur SSH (alternative structurée à `--target`).
        #[arg(long)]
        user: Option<String>,
        /// Adresse IP, nom d'hôte ou IPv6 SSH (alternative structurée à `--target`).
        #[arg(long)]
        host: Option<String>,
        /// Port SSH `1..=65535` (défaut `22`, alternative structurée à `--target`).
        #[arg(long)]
        port: Option<String>,
        /// Tags séparés par des virgules (ex. `web,staging`).
        #[arg(short = 't', long, default_value = "")]
        tags: String,
        /// Description humaine courte de l'hôte.
        #[arg(short = 'd', long, default_value = "")]
        description: String,
        /// Hôte de rebond `ProxyJump` (`-J`, alias Malo ou cible SSH).
        #[arg(short = 'J', long)]
        jump: Option<String>,
        /// Chemin de clé privée spécifique (`-i`).
        #[arg(short = 'i', long)]
        identity: Option<String>,
        /// Nom d'un secret existant dans `malo vault` contenant le mot de passe SSH.
        #[arg(long, conflicts_with = "password_stdin")]
        password_secret: Option<String>,
        /// Lit le mot de passe SSH depuis `stdin` (chiffré dans `malo vault`, jamais en argv).
        #[arg(long)]
        password_stdin: bool,
    },
    /// Liste les hôtes SSH configurés (filtrable par tag `-t`).
    #[command(visible_alias = "ls")]
    List {
        /// Filtre uniquement les hôtes portant ce tag.
        #[arg(short = 't', long)]
        tag: Option<String>,
    },
    /// Affiche le détail complet d'un hôte SSH et la commande OpenSSH générée.
    Show {
        /// Alias exact ou préfixe unique de l'hôte SSH.
        alias: String,
    },
    /// Modifie les paramètres d'un hôte SSH existant.
    Edit {
        /// Alias exact de l'hôte SSH à modifier.
        alias: String,
        /// Nouvel environnement (`dev`, `staging` ou `prod`).
        #[arg(long, value_enum)]
        env: Option<EnvArg>,
        /// Nouvelle cible SSH.
        #[arg(long)]
        target: Option<String>,
        /// Remplace la liste de tags (séparés par des virgules ; chaîne vide pour effacer).
        #[arg(short = 't', long)]
        tags: Option<String>,
        /// Nouvelle description humaine.
        #[arg(short = 'd', long)]
        description: Option<String>,
        /// Nouvel hôte de rebond `ProxyJump` (`-J`).
        #[arg(short = 'J', long)]
        jump: Option<String>,
        /// Supprime le rebond `ProxyJump` configuré.
        #[arg(long, conflicts_with = "jump")]
        clear_jump: bool,
        /// Nouveau chemin `IdentityFile` (`-i`).
        #[arg(short = 'i', long)]
        identity: Option<String>,
        /// Supprime l'`IdentityFile` configuré.
        #[arg(long, conflicts_with = "identity")]
        clear_identity: bool,
        /// Nom d'un secret existant dans `malo vault` pour le mot de passe SSH.
        #[arg(long, conflicts_with_all = ["clear_password_secret", "password_stdin"])]
        password_secret: Option<String>,
        /// Supprime la référence au mot de passe SSH stocké dans le coffre.
        #[arg(long, conflicts_with = "password_stdin")]
        clear_password_secret: bool,
        /// Lit un nouveau mot de passe SSH depuis `stdin` (chiffré dans `malo vault`).
        #[arg(long)]
        password_stdin: bool,
        /// Renomme l'alias de l'hôte.
        #[arg(long)]
        rename: Option<String>,
    },
    /// Retire un hôte SSH par son alias.
    #[command(visible_alias = "rm")]
    Remove {
        /// Alias de l'hôte SSH à retirer.
        alias: String,
    },
    /// Ouvre une fenêtre sécurisée pour que l'humain déclare un nouvel hôte SSH absent de `malo.toml`.
    Request {
        /// Alias de l'hôte SSH demandé.
        #[arg(long)]
        alias: String,
        /// Environnement suggéré à l'opérateur (`dev` par défaut).
        #[arg(long, value_enum)]
        env: Option<EnvArg>,
        /// Cible SSH suggérée (toujours vérifiable et modifiable par l'opérateur).
        #[arg(long)]
        target: Option<String>,
        /// Motif déclaré par l'appelant (obligatoire hors terminal interactif ; affiché comme non vérifié).
        #[arg(short = 'm', long, default_value = "")]
        reason: String,
        /// Décision simulée pour tests automatisés (aucun pop-up ouvert).
        #[arg(long, value_enum)]
        mock_decision: Option<MockDecision>,
    },
    /// Importe des hôtes depuis un fichier OpenSSH (`~/.ssh/config` par défaut, ou `--file`).
    Import {
        /// Chemin explicite du fichier OpenSSH à importer (défaut : `~/.ssh/config`).
        #[arg(long, value_name = "FICHIER")]
        file: Option<PathBuf>,
        /// Environnement attribué par défaut aux hôtes importés (`dev` par défaut).
        #[arg(long, value_enum, default_value_t = EnvArg::Dev)]
        env: EnvArg,
        /// Prévisualise les hôtes détectés sans modifier `malo.toml`.
        #[arg(short = 'n', long)]
        dry_run: bool,
    },
    /// Exporte les hôtes Malo au format OpenSSH `~/.ssh/config` sur `stdout`.
    Export,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EnvArg {
    Dev,
    Staging,
    Prod,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Exemples :\n  malo ssh exec --host dev-api -m \"Vérifier disque\" -- uptime -- df -h\n  malo ssh exec --host '#web,db-dev' -m \"Contrôle charge\" -- uptime"
)]
pub struct SshExecArgs {
    /// Alias, préfixe unique ou sélecteur multi-hôtes (`#tag,alias2`, max 10 hôtes).
    #[arg(long)]
    pub host: String,

    /// Motif déclaré par l'appelant (obligatoire hors terminal interactif ; affiché comme non vérifié).
    #[arg(short = 'm', long, default_value = "")]
    pub reason: String,

    /// Refuse immédiatement si l'hôte SSH est absent au lieu d'ouvrir l'invite d'enregistrement.
    #[arg(long)]
    pub no_prompt: bool,

    /// Décision simulée pour tests automatisés (aucun pop-up, aucune exécution SSH).
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,

    /// Prévisualise les vérifications et les arguments SSH sans pop-up ni exécution.
    #[arg(short = 'n', long)]
    pub dry_run: bool,

    /// Commandes atomiques séparées par `--` (max 5, max 1 000 caractères au total).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1.., required = true)]
    pub raw_args: Vec<String>,
}

#[derive(Debug, Args)]
pub struct SshConnectArgs {
    /// Alias ou préfixe unique de l'hôte SSH.
    pub alias: String,
    /// Motif déclaré par l'appelant (obligatoire hors terminal interactif ; affiché comme non vérifié).
    #[arg(short = 'm', long, default_value = "")]
    pub reason: String,
    /// Prévisualise la commande OpenSSH sans pop-up ni connexion.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Décision simulée pour tests automatisés.
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,
}

#[derive(Debug, Args)]
pub struct SshPingArgs {
    /// Sélecteur d'hôtes (`alias`, préfixe ou `#tag,alias2`) ; tous les hôtes non-prod si omis avec `--tag` absent.
    #[arg(long, conflicts_with = "tag")]
    pub host: Option<String>,
    /// Filtre par tag (ex. `dev`).
    #[arg(short = 't', long)]
    pub tag: Option<String>,
    /// Motif déclaré par l'appelant (obligatoire hors terminal interactif ; affiché comme non vérifié).
    #[arg(short = 'm', long, default_value = "")]
    pub reason: String,
    /// Prévisualise les sondes sans pop-up ni connexion réseau.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Décision simulée pour tests automatisés.
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,
}

#[derive(Debug, Args)]
pub struct SshCpArgs {
    /// Chemin source (local ou `alias:/chemin`).
    pub src: String,
    /// Chemin destination (local ou `alias:/chemin`).
    pub dst: String,
    /// Motif déclaré par l'appelant (obligatoire hors terminal interactif ; affiché comme non vérifié).
    #[arg(short = 'm', long, default_value = "")]
    pub reason: String,
    /// Prévisualise la commande `scp` sans pop-up ni transfert.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Décision simulée pour tests automatisés.
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,
}

#[derive(Debug, Args)]
pub struct SshTunnelArgs {
    /// Alias ou préfixe unique de l'hôte SSH (bloqué sur `prod`).
    pub alias: String,
    /// Spécification de port : `PORT`, `LOCAL:DISTANT` ou `LOCAL:HOTE:DISTANT` (lié à `127.0.0.1`).
    pub spec: String,
    /// Motif déclaré par l'appelant (obligatoire hors terminal interactif, affiché comme non vérifié).
    #[arg(short = 'm', long, default_value = "")]
    pub reason: String,
    /// Prévisualise la commande de tunnel sans pop-up ni connexion.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Décision simulée pour tests automatisés.
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,
}

#[derive(Debug, Args)]
pub struct SshCopyIdArgs {
    /// Alias ou préfixe unique de l'hôte SSH (bloqué sur `prod`).
    pub alias: String,
    /// Motif déclaré par l'appelant (obligatoire hors terminal interactif, affiché comme non vérifié).
    #[arg(short = 'm', long, default_value = "")]
    pub reason: String,
    /// Prévisualise la commande `ssh-copy-id` sans pop-up ni exécution.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Décision simulée pour tests automatisés.
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MockDecision {
    Allow,
    Deny,
}

#[derive(Debug, Args)]
pub struct SudoArgs {
    #[command(subcommand)]
    pub subcommand: SudoSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SudoSubcommand {
    /// Exécute une commande via `sudo -A -k` après filtre déterministe, notif et fenêtre critique (timer doublé, sans TTL).
    Exec(SudoExecArgs),
}

#[derive(Debug, Args)]
pub struct SudoExecArgs {
    /// Motif déclaré par l'appelant (obligatoire hors terminal interactif).
    #[arg(short = 'm', long, default_value = "")]
    pub reason: String,
    /// Prévisualise la commande et le filtre sans notification ni exécution.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Décision simulée pour tests automatisés (`allow` n'exécute jamais `sudo`).
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,
    /// Commande et arguments à exécuter via `sudo -A -k -- <cmd> [args...]`.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct GuardArgs {
    #[command(subcommand)]
    pub subcommand: GuardSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum GuardSubcommand {
    /// Affiche l'état du bouclier, du kill-switch et le nombre de règles actives.
    Status,
    /// Liste les dossiers protégés, globs et exclusions configurés.
    List,
    /// Valide la configuration `malo.toml` et la compilation des règles de garde.
    CheckConfig,
    /// Teste de façon déterministe si un chemin absolu serait protégé (codes retour : 0=autorisé/exclu, 1=protégé/refusé).
    TestRule {
        /// Chemin absolu du fichier à évaluer.
        path: PathBuf,
        /// Type d'accès à évaluer (`read` ou `write`).
        #[arg(value_enum)]
        action: AccessArg,
    },
    /// Demande officielle de lecture unique d'un fichier protégé (pas d'accès au dossier).
    /// Notification et accord obligatoires ; seul le contenu approuvé va sur stdout.
    Request {
        /// Chemin absolu d'un fichier ordinaire, sans lien, de 1 Mio au maximum.
        path: PathBuf,
        /// Pourquoi cette lecture est-elle nécessaire ? (visible par l'opérateur)
        #[arg(short = 'm', long, value_name = "MOTIF")]
        reason: String,
    },
    /// Ajoute un dossier protégé centralisé (`strict = true` par défaut ; chemin absolu recommandé).
    AddDir {
        /// Chemin du dossier à protéger.
        path: String,
        /// Libellé descriptif optionnel affiché dans les pop-ups.
        #[arg(long, default_value = "")]
        label: String,
        /// Option historique : permet les exclusions utilisateur, sans autorisation temporaire.
        #[arg(long)]
        allow_ttl: bool,
    },
    /// Retire un dossier protégé configuré.
    RemoveDir {
        /// Chemin exact du dossier à retirer.
        path: String,
    },
    /// Ajoute un motif glob de fichiers protégés (`strict = true` par défaut ; au Niveau 3 Linux couvre les montages marqués).
    AddFile {
        /// Motif glob (ex. `**/.env`, `**/site_config.json`).
        glob: String,
        /// Libellé descriptif optionnel affiché dans les pop-ups.
        #[arg(long, default_value = "")]
        label: String,
        /// Option historique : permet les exclusions utilisateur, sans autorisation temporaire.
        #[arg(long)]
        allow_ttl: bool,
    },
    /// Retire un motif glob de fichiers protégés.
    RemoveFile {
        /// Motif glob exact à retirer.
        glob: String,
    },
    /// Résume la couverture des règles actives sans installer d'interception noyau.
    DryRun,
    /// Lance le démon local IPC (Niveau 2) ou le bouclier `fanotify` (Niveau 3 Linux/WSL2).
    Daemon {
        /// Limite facultative du nombre de requêtes IPC servies (utile en test automatisé Niveau 2).
        #[arg(long)]
        max_requests: Option<usize>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AccessArg {
    Read,
    Write,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub subcommand: AuditSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AuditSubcommand {
    /// Affiche les dernières entrées du journal d'audit.
    Tail {
        /// Nombre maximal d'entrées récentes à afficher.
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
    /// Vérifie l'intégrité du segment actif (`audit.jsonl`) par rapport à `audit.state` et à l'ancre `audit.head`.
    Verify,
    /// Exporte le journal d'audit en JSON ou CSV (protégé contre l'injection de formules).
    Export {
        /// Format de sortie (`json` ou `csv`).
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// Fichier de destination optionnel (écrit sur `stdout` si omis).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExportFormat {
    Json,
    Csv,
}

#[derive(Debug, Args)]
pub struct LevelArgs {
    #[command(subcommand)]
    pub subcommand: LevelSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum LevelSubcommand {
    /// Affiche le niveau de sécurité actif.
    Show,
    /// Affiche l'aperçu explicite des changements avant transition vers un niveau (`1`, `2` ou `3`).
    Preview {
        /// Niveau cible à prévisualiser (`1`, `2` ou `3`).
        #[arg(value_parser = clap::value_parser!(u8).range(1..=3))]
        level: u8,
    },
    /// Active le Niveau 1 ou 2 (refuse l'auto-élévation vers `3` et la rétrogradation silencieuse du Niveau 3).
    Set {
        /// Niveau cible (`1` ou `2` ; `3` nécessite une installation manuelle via `malo level script`).
        #[arg(value_parser = clap::value_parser!(u8).range(1..=3))]
        level: u8,
    },
    /// Génère le script/modèle d'installation manuelle Niveau 3 à relire par un humain (jamais exécuté).
    Script {
        /// Système cible (`linux`, `macos` ou `windows`).
        #[arg(long = "os", value_enum)]
        target_os: ScriptOs,
        /// Chemin absolu personnalisé du binaire `malo`.
        #[arg(long)]
        bin: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ScriptOs {
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Args)]
pub struct VaultArgs {
    #[command(subcommand)]
    pub subcommand: VaultSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum VaultSubcommand {
    /// Enregistre ou met à jour un secret chiffré (saisie masquée TTY ou `--from-stdin`, jamais en argument CLI).
    Set {
        /// Identifiant du secret (caractères [A-Za-z0-9._-]).
        name: String,
        /// Type de secret (`api-key`, `token`, `password`, `generic` ; conservé lors d'une mise à jour si omis).
        #[arg(long, value_enum)]
        kind: Option<SecretKindArg>,
        /// Nom de variable d'environnement par défaut (ex. `GH_TOKEN` ; conservé lors d'une mise à jour si omis).
        #[arg(long)]
        env_var: Option<String>,
        /// Description humaine non secrète (conservée lors d'une mise à jour si omise).
        #[arg(long)]
        description: Option<String>,
        /// Lit la valeur secrète depuis un flux `stdin` pipé jusqu'à EOF (supporte les clés multi-lignes).
        #[arg(long)]
        from_stdin: bool,
    },
    /// Liste les métadonnées des secrets (nom, variable env, empreinte SHA-256 — jamais les valeurs).
    List,
    /// Supprime définitivement un secret du coffre.
    Remove {
        /// Identifiant du secret à supprimer.
        name: String,
    },
    /// Ouvre une fenêtre sécurisée pour que l'humain colle un secret absent et l'enregistre dans le coffre.
    Request {
        /// Identifiant du secret demandé.
        #[arg(long)]
        name: String,
        /// Type de secret attendu (`api-key`, `token`, `password`, `generic`).
        #[arg(long, value_enum, default_value_t = SecretKindArg::ApiKey)]
        kind: SecretKindArg,
        /// Variable d'environnement suggérée (dérivée du nom si omise).
        #[arg(long)]
        env_var: Option<String>,
        /// Motif déclaré par l'appelant (affiché comme non vérifié).
        #[arg(short = 'm', long, default_value = "")]
        reason: String,
        /// Décision simulée pour tests automatisés (aucun pop-up ouvert).
        #[arg(long, value_enum)]
        mock_decision: Option<MockDecision>,
    },
    /// Injecte aveuglément un ou plusieurs secrets dans une commande filtrée (sans jamais exposer leur valeur à l'IA).
    Exec(VaultExecArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SecretKindArg {
    ApiKey,
    Token,
    Password,
    Generic,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Exemples :\n  malo vault exec --secret github-token=GH_TOKEN -m \"Lister la CI\" -- gh run list\n  malo vault exec --secret api-a --secret api-b=KEY_B -m \"Test API\" -n -- curl https://api.exemple.test"
)]
pub struct VaultExecArgs {
    /// Secret à injecter (`nom` ou `nom=VAR_ENV`) ; drapeau répétable jusqu'à 5 fois.
    #[arg(long = "secret", required = true)]
    pub secrets: Vec<String>,

    /// Motif déclaré par l'appelant (obligatoire hors terminal interactif ; toujours affiché comme non vérifié).
    #[arg(short = 'm', long, default_value = "")]
    pub reason: String,

    /// Refuse immédiatement si un secret est absent du coffre au lieu d'ouvrir le pop-up de saisie.
    #[arg(long)]
    pub no_prompt: bool,

    /// Décision simulée pour tests automatisés (aucun pop-up, aucun déchiffrement, aucune exécution).
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,

    /// Prévisualise les vérifications sans déchiffrement, sans pop-up et sans exécution.
    #[arg(short = 'n', long)]
    pub dry_run: bool,

    /// Commande exécutée directement par `argv` (jamais via un shell).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1.., required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "drapeaux CLI mutuellement exclusifs pour les modes de `malo popup`"
)]
pub struct PopupArgs {
    /// Lit une trame `ApprovalRequest` sur `stdin` et renvoie `ApprovalResponse` sur `stdout`.
    #[arg(long, conflicts_with_all = ["stdio_approval_notify", "stdio_secret_prompt", "stdio_ssh_host_prompt", "demo_secret", "demo_ssh_host"])]
    pub stdio_approval: bool,
    /// Comme `--stdio-approval`, mais affiche d'abord une notification système native à cliquer.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_secret_prompt", "stdio_ssh_host_prompt", "demo_secret", "demo_ssh_host"])]
    pub stdio_approval_notify: bool,
    /// Lit une trame `SecretPromptRequest` sur `stdin` et renvoie `SecretPromptResponse` sur `stdout`.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_approval_notify", "stdio_ssh_host_prompt", "demo_secret", "demo_ssh_host"])]
    pub stdio_secret_prompt: bool,
    /// Lit une trame `SshHostPromptRequest` sur `stdin` et renvoie `SshHostPromptResponse` sur `stdout`.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_approval_notify", "stdio_secret_prompt", "demo_secret", "demo_ssh_host"])]
    pub stdio_ssh_host_prompt: bool,
    /// Lance un aperçu du pop-up de saisie sécurisée d'un secret.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_approval_notify", "stdio_secret_prompt", "stdio_ssh_host_prompt", "demo_ssh_host"])]
    pub demo_secret: bool,
    /// Lance un aperçu du pop-up d'enregistrement d'un nouvel hôte SSH.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_approval_notify", "stdio_secret_prompt", "stdio_ssh_host_prompt", "demo_secret"])]
    pub demo_ssh_host: bool,
}
