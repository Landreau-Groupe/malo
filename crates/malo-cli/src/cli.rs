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
    #[arg(long, global = true)]
    pub portable: bool,

    /// Chemin explicite vers un fichier `malo.toml` (interdit au Niveau 3).
    #[arg(
        long,
        global = true,
        conflicts_with = "portable",
        value_name = "FICHIER"
    )]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Détecte la stack du dépôt et synchronise la gouvernance multi-IA avec manifeste SHA-256.
    Init(InitArgs),
    /// Vérifie le manifeste SHA-256, les secrets, l'obfuscation et les symlinks suspects.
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
    /// Ouvre un pop-up compact fail-closed (modes `--stdio-approval`, `--stdio-secret-prompt` ou `--demo-secret`).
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
    /// Ajoute, liste ou supprime des hôtes SSH déclarés.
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
        #[arg(long)]
        alias: String,
        #[arg(long, value_enum)]
        env: EnvArg,
        #[arg(long)]
        target: String,
    },
    /// Liste les hôtes SSH configurés.
    List,
    /// Retire un hôte SSH par son alias.
    Remove { alias: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EnvArg {
    Dev,
    Staging,
    Prod,
}

#[derive(Debug, Args)]
pub struct SshExecArgs {
    /// Alias de l'hôte SSH déclaré.
    #[arg(long)]
    pub host: String,

    /// Motif déclaré par l'appelant (toujours affiché comme non vérifié).
    #[arg(long, default_value = "")]
    pub reason: String,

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
    /// Valide la configuration `malo.toml` et la compilation des règles de garde.
    CheckConfig,
    /// Teste de façon déterministe si un chemin serait protégé pour `read` ou `write`.
    TestRule {
        path: PathBuf,
        #[arg(value_enum)]
        action: AccessArg,
    },
    /// Ajoute un dossier protégé centralisé (`strict = true` par défaut).
    AddDir {
        path: String,
        #[arg(long, default_value = "")]
        label: String,
        /// Autorise la mise en cache TTL temporaire pour cette règle.
        #[arg(long)]
        allow_ttl: bool,
    },
    /// Ajoute un motif glob de fichiers protégés partout sur le disque (`strict = true` par défaut).
    AddFile {
        glob: String,
        #[arg(long, default_value = "")]
        label: String,
        /// Autorise la mise en cache TTL temporaire pour cette règle.
        #[arg(long)]
        allow_ttl: bool,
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
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
    /// Vérifie l'intégrité complète de la chaîne SHA-256 et de l'ancre `audit.head`.
    Verify,
    /// Exporte le journal d'audit en JSON ou CSV (protégé contre l'injection de formules).
    Export {
        #[arg(long, value_enum)]
        format: ExportFormat,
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
    /// Affiche l'aperçu explicite des changements avant transition vers un niveau.
    Preview {
        #[arg(value_parser = clap::value_parser!(u8).range(1..=3))]
        level: u8,
    },
    /// Active le Niveau 1 ou 2 (refuse l'auto-élévation et la rétrogradation silencieuse du Niveau 3).
    Set {
        #[arg(value_parser = clap::value_parser!(u8).range(1..=3))]
        level: u8,
    },
    /// Génère le script d'installation manuelle Niveau 3 à relire par un humain (jamais exécuté).
    Script {
        #[arg(long = "os", value_enum)]
        target_os: ScriptOs,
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
        name: String,
        #[arg(long, value_enum, default_value_t = SecretKindArg::ApiKey)]
        kind: SecretKindArg,
        #[arg(long)]
        env_var: Option<String>,
        #[arg(long, default_value = "")]
        description: String,
        /// Lit la valeur secrète depuis un flux `stdin` pipé (au lieu d'un TTY interactif).
        #[arg(long)]
        from_stdin: bool,
    },
    /// Liste les métadonnées des secrets (nom, variable env, empreinte SHA-256 — jamais les valeurs).
    List,
    /// Supprime définitivement un secret du coffre.
    Remove { name: String },
    /// Ouvre une fenêtre sécurisée pour que l'humain colle un secret absent et l'enregistre dans le coffre.
    Request {
        #[arg(long)]
        name: String,
        #[arg(long, value_enum, default_value_t = SecretKindArg::ApiKey)]
        kind: SecretKindArg,
        #[arg(long)]
        env_var: Option<String>,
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
pub struct VaultExecArgs {
    /// Secret(s) à injecter (`nom` ou `nom=VAR_ENV`, max 5).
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
pub struct PopupArgs {
    /// Lit une trame `ApprovalRequest` sur `stdin` et renvoie `ApprovalResponse` sur `stdout`.
    #[arg(long, conflicts_with = "stdio_secret_prompt")]
    pub stdio_approval: bool,
    /// Lit une trame `SecretPromptRequest` sur `stdin` et renvoie `SecretPromptResponse` sur `stdout`.
    #[arg(long, conflicts_with = "stdio_approval")]
    pub stdio_secret_prompt: bool,
    /// Lance un aperçu du pop-up de saisie sécurisée d'un secret.
    #[arg(long, conflicts_with_all = ["stdio_approval", "stdio_secret_prompt"])]
    pub demo_secret: bool,
}
