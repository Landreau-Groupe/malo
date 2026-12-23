use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "malo",
    version,
    about = "Suite SI locale déterministe : gouvernance IA, intégrité, garde SSH et protection fichiers (zéro IA, zéro réseau sortant)."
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
    /// Ouvre l'interface graphique native Slint (initialisation paresseuse).
    Gui,
    /// Ouvre un pop-up compact fail-closed (`--stdio-approval`, `--stdio-secret-prompt`, `--stdio-ssh-host-prompt`, `--demo-secret`, `--demo-ssh-host`).
    Popup(PopupArgs),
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
    #[arg(long)]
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
    /// Ajoute, liste, retire ou demande l'enregistrement d'hôtes SSH déclarés.
    Host(SshHostArgs),
    /// Filtre puis soumet à approbation humaine un lot borné de commandes SSH.
    Exec(SshExecArgs),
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
        #[arg(long)]
        target: String,
    },
    /// Liste les hôtes SSH configurés.
    List,
    /// Retire un hôte SSH par son alias.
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
        /// Motif déclaré par l'appelant (affiché comme non vérifié).
        #[arg(long, default_value = "")]
        reason: String,
        /// Décision simulée pour tests automatisés (aucun pop-up ouvert).
        #[arg(long, value_enum)]
        mock_decision: Option<MockDecision>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EnvArg {
    Dev,
    Staging,
    Prod,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Exemple :\n  malo ssh exec --host dev-api --reason \"Vérifier disque\" -- uptime -- df -h"
)]
pub struct SshExecArgs {
    /// Alias de l'hôte SSH déclaré.
    #[arg(long)]
    pub host: String,

    /// Motif déclaré par l'appelant (toujours affiché comme non vérifié).
    #[arg(long, default_value = "")]
    pub reason: String,

    /// Refuse immédiatement si l'hôte SSH est absent au lieu d'ouvrir l'invite d'enregistrement.
    #[arg(long)]
    pub no_prompt: bool,

    /// Décision simulée pour tests automatisés (aucun pop-up, aucune exécution SSH).
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,

    /// Prévisualise les vérifications et les arguments SSH sans pop-up ni exécution.
    #[arg(long)]
    pub dry_run: bool,

    /// Commandes atomiques séparées par `--` (max 5, max 1 000 caractères au total).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1..)]
    pub raw_args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MockDecision {
    Allow,
    Deny,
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
    /// Ajoute un dossier protégé centralisé (`strict = true` par défaut ; chemin absolu recommandé).
    AddDir {
        /// Chemin du dossier à protéger.
        path: String,
        /// Libellé descriptif optionnel affiché dans les pop-ups.
        #[arg(long, default_value = "")]
        label: String,
        /// Autorise la mise en cache TTL temporaire pour cette règle.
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
        /// Autorise la mise en cache TTL temporaire pour cette règle.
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
        #[arg(long, default_value = "")]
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
    after_help = "Exemples :\n  malo vault exec --secret github-token=GH_TOKEN -- gh run list\n  malo vault exec --secret api-a --secret api-b=KEY_B -- curl https://api.exemple.test"
)]
pub struct VaultExecArgs {
    /// Secret à injecter (`nom` ou `nom=VAR_ENV`) ; drapeau répétable jusqu'à 5 fois.
    #[arg(long = "secret", required = true)]
    pub secrets: Vec<String>,

    /// Motif déclaré par l'appelant (toujours affiché comme non vérifié).
    #[arg(long, default_value = "")]
    pub reason: String,

    /// Refuse immédiatement si un secret est absent du coffre au lieu d'ouvrir le pop-up de saisie.
    #[arg(long)]
    pub no_prompt: bool,

    /// Décision simulée pour tests automatisés (aucun pop-up, aucun déchiffrement, aucune exécution).
    #[arg(long, value_enum)]
    pub mock_decision: Option<MockDecision>,

    /// Prévisualise les vérifications sans déchiffrement, sans pop-up et sans exécution.
    #[arg(long)]
    pub dry_run: bool,

    /// Commande exécutée directement par `argv` (jamais via un shell).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1..)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "drapeaux CLI mutuellement exclusifs pour les modes de `malo popup`"
)]
pub struct PopupArgs {
    /// Lit une trame `ApprovalRequest` sur `stdin` et renvoie `ApprovalResponse` sur `stdout`.
    #[arg(long, conflicts_with_all = ["stdio_secret_prompt", "stdio_ssh_host_prompt", "demo_secret", "demo_ssh_host"])]
    pub stdio_approval: bool,
    /// Lit une trame `SecretPromptRequest` sur `stdin` et renvoie `SecretPromptResponse` sur `stdout`.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_ssh_host_prompt", "demo_secret", "demo_ssh_host"])]
    pub stdio_secret_prompt: bool,
    /// Lit une trame `SshHostPromptRequest` sur `stdin` et renvoie `SshHostPromptResponse` sur `stdout`.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_secret_prompt", "demo_secret", "demo_ssh_host"])]
    pub stdio_ssh_host_prompt: bool,
    /// Lance un aperçu du pop-up de saisie sécurisée d'un secret.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_secret_prompt", "stdio_ssh_host_prompt", "demo_ssh_host"])]
    pub demo_secret: bool,
    /// Lance un aperçu du pop-up d'enregistrement d'un nouvel hôte SSH.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_secret_prompt", "stdio_ssh_host_prompt", "demo_secret"])]
    pub demo_ssh_host: bool,
}
