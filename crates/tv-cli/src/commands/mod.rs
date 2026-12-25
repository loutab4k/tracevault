mod collect_cmd;
mod discover_cmd;
mod export_cmd;
mod improve_cmd;
mod query_cmd;
mod replicate_cmd;
mod revision;
mod skills_cmd;
mod staging;
mod sync_cmd;

use std::path::PathBuf;
use std::sync::Arc;

use crate::backend::Backend;
pub use crate::backend::VaultOptions;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use serde_json::json;
use tv_gateway::{AgentReadGateway, GatewayDeps, serve_mcp_stdio};
use tv_index::{DEFAULT_CACHE_MAX_BYTES, ReadOnlySqliteIndex, SecureCache, SqliteIndex};
use tv_spec::{DataRights, ReadView, Sensitivity};
use tv_vault::AgeSanitizedKeyRing;

pub use self::collect_cmd::CollectArgs;
use self::collect_cmd::cmd_collect;
pub use self::discover_cmd::{DiscoverArgs, Source, SourcePaths};
pub use self::export_cmd::{CliExportFormat, ExportArgs};
pub use self::improve_cmd::{ImproveArgs, ImproveCommand};
pub use self::query_cmd::{ReadArgs, SearchArgs};
use self::query_cmd::{cmd_gc, cmd_list, cmd_read, cmd_search, cmd_status};
pub use self::replicate_cmd::{ReplicateArgs, SecondaryArgs};
use self::revision::{cmd_scrub, cmd_upload_and_verify};
pub use self::skills_cmd::{SkillsArgs, SkillsCommand};
pub use self::sync_cmd::SyncArgs;
use crate::doctor::{CheckStatus, run_with_sources};
use crate::paths::{VaultPaths, initialize};
use crate::tui::run_interactive_tui;
pub(crate) use discover_cmd::adapter_error;

/// Archive coding sessions, verify encrypted backups and search sanitized cases.
#[derive(Debug, Parser)]
#[command(
    name = "tracevault",
    bin_name = "tracevault",
    version,
    help_template = "{about}\n{usage-heading} {usage}\nCommands:\n{subcommands}\nOptions:\n{options}\n"
)]
pub struct Cli {
    /// Set the directory for keys, index, staging and configuration.
    #[arg(
        long,
        global = true,
        env = "TRACEVAULT_HOME",
        display_order = 900,
        hide_env_values = true,
        value_name = "PATH"
    )]
    pub vault_home: Option<PathBuf>,
    /// Use a local encrypted vault at PATH (default: <vault-home>/vault).
    #[arg(long, global = true, value_name = "PATH", display_order = 901)]
    pub vault_dir: Option<PathBuf>,
    #[command(flatten)]
    pub remote: VaultOptions,
    /// Print machine-readable results and JSON errors.
    #[arg(long, global = true, display_order = 905)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

/// Data rights accepted by collection and filtering commands.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliDataRights {
    OwnOpen,
    OwnPrivate,
    ClientNda,
}

impl From<CliDataRights> for DataRights {
    fn from(v: CliDataRights) -> Self {
        match v {
            CliDataRights::OwnOpen => Self::OwnOpen,
            CliDataRights::OwnPrivate => Self::OwnPrivate,
            CliDataRights::ClientNda => Self::ClientNda,
        }
    }
}

/// Sensitivity levels accepted during collection.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSensitivity {
    Normal,
    Secret,
}

impl From<CliSensitivity> for Sensitivity {
    fn from(v: CliSensitivity) -> Self {
        match v {
            CliSensitivity::Normal => Self::Normal,
            CliSensitivity::Secret => Self::Secret,
        }
    }
}

/// Available sanitized read views.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliView {
    Card,
    Outline,
    Events,
    Blob,
}

impl From<CliView> for ReadView {
    fn from(v: CliView) -> Self {
        match v {
            CliView::Card => Self::Card,
            CliView::Outline => Self::Outline,
            CliView::Events => Self::Events,
            CliView::Blob => Self::Blob,
        }
    }
}

/// Operations available from the command line.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create a private archive and bind its two keys to the vault.
    Init,
    /// Show case counts and verification progress.
    Status,
    /// Check permissions, keys, vault metadata, policy and adapters.
    Doctor(SourcePaths),
    /// Find local sessions and PATH plugins without collecting data.
    Discover(DiscoverArgs),
    /// Collect new or updated sessions and optionally back them up.
    Sync(SyncArgs),
    /// Redact, stage and index one session and its linked artifacts.
    Collect(CollectArgs),
    /// Encrypt a staged revision and verify a complete restore.
    UploadAndVerify {
        /// Case identifier returned by collect or list.
        case_id: String,
        /// Select a revision number (default: latest).
        #[arg(long, value_name = "N")]
        revision: Option<u32>,
        /// Remove this staging directory after a verified restore.
        #[arg(long)]
        purge_staging: bool,
    },
    /// Check both key domains against a stored manifest.
    Scrub {
        /// Case to verify.
        case_id: String,
        /// Select a revision number (default: latest).
        #[arg(long, value_name = "N")]
        revision: Option<u32>,
    },
    /// Copy verified ciphertext to a separate vault and check it.
    Replicate(ReplicateArgs),
    /// Remove verified staging copies while keeping native sessions.
    PurgeStaging {
        /// Restrict cleanup to one indexed case.
        #[arg(long, value_name = "ID")]
        case_id: Option<String>,
    },
    /// List recent cases, masking vault-only metadata by default.
    #[command(alias = "ls")]
    List {
        /// Return up to this many cases (maximum 500).
        #[arg(long, default_value_t = 30)]
        limit: u32,
        /// Skip this many cases before returning results.
        #[arg(long, default_value_t = 0)]
        offset: u32,
        /// Show restricted repository IDs and verified sanitized titles without caching.
        #[arg(long)]
        include_vault_only: bool,
    },
    /// Search sanitized cases in the local full-text index.
    Search(SearchArgs),
    /// Read a framed card, outline, event page or text blob.
    Read(ReadArgs),
    /// Export verified, sanitized cases under an explicit rights policy.
    Export(ExportArgs),
    /// Analyze failures, draft proposals or evaluate held-out cases.
    Improve(ImproveArgs),
    /// Preview cleanup blockers without deleting native sessions.
    Gc {
        /// Inspect cleanup eligibility (the default).
        #[arg(long)]
        dry_run: bool,
        /// Request deletion (disabled, exits with status 2).
        #[arg(long)]
        execute: bool,
    },
    /// Explore searchable cases and verified details in the terminal.
    Tui,
    /// Serve read-only, sanitized MCP tools over standard I/O.
    Mcp,
    /// Print the version-matched agent skill document.
    Skills(SkillsArgs),
    /// Write a shell completion script to standard output.
    Completions {
        /// Shell to generate completions for.
        #[arg(value_enum)]
        shell: Shell,
    },
}

/// Process status and separated output streams for CLI embedders.
#[derive(Debug)]
pub struct CommandOutput {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    fn ok(stdout: String) -> Self {
        Self {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        }
    }

    pub(crate) fn err(exit_code: u8, message: impl Into<String>, as_json: bool) -> Self {
        let message = message.into();
        let stderr = if as_json {
            json!({"error":message.trim_end()}).to_string()
        } else {
            message
        };
        Self {
            exit_code,
            stdout: String::new(),
            stderr,
        }
    }
}

pub(crate) type CommandResult<T = String> = Result<T, (u8, String)>;

pub(crate) fn failure(error: impl std::fmt::Display) -> (u8, String) {
    (1, error.to_string())
}

pub(crate) fn invalid_argument(error: impl std::fmt::Display) -> (u8, String) {
    (2, error.to_string())
}

fn json_output(value: &impl serde::Serialize) -> CommandResult {
    serde_json::to_string_pretty(value).map_err(failure)
}

fn redactor(
    user: Option<&tv_spec::ArchivePolicy>,
    repo: Option<&tv_spec::ArchivePolicy>,
) -> CommandResult<tv_redact::RedactionEngine> {
    let extra: Vec<_> = [user, repo]
        .into_iter()
        .flatten()
        .flat_map(tv_spec::ArchivePolicy::redact_extra_patterns)
        .cloned()
        .collect();
    tv_redact::RedactionEngine::new(&extra)
        .map_err(|_| invalid_argument("invalid custom policy redaction pattern"))
}

fn open_primary(paths: &VaultPaths) -> CommandResult<(Backend, AgeSanitizedKeyRing)> {
    let vault = Backend::open(paths)?;
    let keys = AgeSanitizedKeyRing::load_file(&paths.sanitized_key).map_err(failure)?;
    Ok((vault, keys))
}

pub(crate) fn classification_label(class: tv_spec::Classification) -> String {
    let rights = match class.data_rights() {
        DataRights::OwnOpen => "own-open",
        DataRights::OwnPrivate => "own-private",
        DataRights::ClientNda => "client-nda",
    };
    let sensitivity = match class.sensitivity() {
        Sensitivity::Normal => "normal",
        Sensitivity::Secret => "secret",
    };
    format!("{rights}/{sensitivity}")
}

fn open_sanitized_gateway(
    paths: &VaultPaths,
) -> CommandResult<AgentReadGateway<ReadOnlySqliteIndex, Backend, AgeSanitizedKeyRing>> {
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(failure)?;
    let (vault, key_ring) = open_primary(paths)?;
    let cache =
        SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES).map_err(failure)?;
    Ok(AgentReadGateway::new(
        GatewayDeps {
            index,
            vault,
            key_ring,
        },
        cache,
    ))
}

fn completions(shell: Shell) -> CommandResult {
    let mut buffer = Vec::new();
    clap_complete::generate(shell, &mut Cli::command(), "tracevault", &mut buffer);
    String::from_utf8(buffer).map_err(failure)
}

async fn execute(paths: &VaultPaths, command: Command, as_json: bool) -> CommandResult {
    match command {
        Command::Init => {
            let meta = initialize(paths).await?;
            if as_json {
                json_output(&meta)
            } else {
                Ok(format!(
                    "Initialized tracevault at {}\n  sanitized recipient: {}\n  raw recipient:       {}",
                    paths.root.display(),
                    meta.sanitized_recipient,
                    meta.raw_recipient
                ))
            }
        }
        Command::Status => cmd_status(paths, as_json).await,
        Command::List {
            limit,
            offset,
            include_vault_only,
        } => cmd_list(paths, limit, offset, include_vault_only, as_json).await,
        Command::Discover(args) => discover_cmd::run(paths, &args, as_json),
        Command::Sync(args) => sync_cmd::run(paths, &args, as_json).await,
        Command::Collect(args) => cmd_collect(paths, &args, as_json).await,
        Command::UploadAndVerify {
            case_id,
            revision,
            purge_staging,
        } => cmd_upload_and_verify(paths, &case_id, revision, purge_staging, as_json).await,
        Command::Scrub { case_id, revision } => cmd_scrub(paths, &case_id, revision, as_json).await,
        Command::PurgeStaging { case_id } => staging::purge(paths, case_id, as_json),
        Command::Search(args) => cmd_search(paths, args, as_json),
        Command::Read(args) => cmd_read(paths, &args, as_json).await,
        Command::Export(args) => export_cmd::run(paths, args, as_json).await,
        Command::Improve(args) => improve_cmd::run(paths, &args, as_json),
        Command::Replicate(args) => replicate_cmd::run(paths, &args, as_json).await,
        Command::Gc { execute, .. } => cmd_gc(paths, execute, as_json),
        Command::Mcp => {
            serve_mcp_stdio(Arc::new(open_sanitized_gateway(paths)?))
                .await
                .map_err(failure)?;
            Ok(String::new())
        }
        Command::Tui => {
            run_interactive_tui(open_sanitized_gateway(paths)?)
                .await
                .map_err(failure)?;
            Ok(String::new())
        }
        Command::Skills(args) => skills_cmd::run(&args, as_json),
        Command::Completions { shell } => completions(shell),
        Command::Doctor(inputs) => {
            let report = run_with_sources(paths, &inputs).await;
            let output = if as_json {
                json_output(&report)?
            } else {
                report
                    .checks
                    .iter()
                    .map(|c| {
                        let tag = match c.status {
                            CheckStatus::Pass => "OK",
                            CheckStatus::Fail => "FAIL",
                            CheckStatus::Skip => "SKIP",
                        };
                        format!("[{tag}] {}: {}", c.name, c.detail)
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            if report.healthy {
                Ok(output)
            } else {
                Err((1, output))
            }
        }
    }
}

/// Run a parsed command and return its exit status without exiting the host.
pub async fn dispatch(cli: Cli) -> CommandOutput {
    let mut paths = VaultPaths::resolve(cli.vault_home.as_deref(), cli.vault_dir.as_deref());
    paths.options = cli.remote;
    let doctor = matches!(cli.command, Command::Doctor(_));
    match execute(&paths, cli.command, cli.json).await {
        Ok(out) => CommandOutput::ok(out),
        Err((code, report)) if doctor => {
            let mut out = CommandOutput::err(code, "archive health checks failed", cli.json);
            out.stdout = report;
            out
        }
        Err((code, message)) => CommandOutput::err(code, message, cli.json),
    }
}
