use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use serde::Serialize;
use tv_adapters::{
    AdapterError, ClaudeAdapter, CodexAdapter, CompiledPolicyRules, DiscoveredSession,
    GeminiCliAdapter, OpenCodeAdapter, SourceAdapter, T3Adapter, ZedAdapter,
    collect_repo_ids_for_cwd, discover_plugin_adapters,
};
use tv_redact::{RedactionEngine, Redactor};
use tv_spec::{ArchivePolicy, Classification};

use super::{CommandResult, failure, invalid_argument, json_output};
use crate::paths::{self, VaultPaths};

/// Select an adapter family for discovery and synchronization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Source {
    /// T3 Code threads.
    T3,
    /// Codex threads and rollouts.
    Codex,
    /// Claude Code project logs.
    Claude,
    /// Sessions from the local opencode.db database.
    #[value(name = "opencode")]
    OpenCode,
    /// Gemini CLI chat recordings.
    #[value(name = "gemini-cli")]
    GeminiCli,
    /// Zed agent threads.
    Zed,
    /// Executable tracevault-adapter-* plugins on PATH.
    Plugin,
}

/// Overrides for read-only native session sources.
#[derive(Debug, Default, Args)]
pub struct SourcePaths {
    /// Read T3 threads from this SQLite database.
    #[arg(long, value_name = "PATH")]
    pub t3_db: Option<PathBuf>,
    /// Read Codex state and rollouts from this directory.
    #[arg(long, value_name = "PATH")]
    pub codex_dir: Option<PathBuf>,
    /// Read Claude Code project logs from this directory.
    #[arg(long, value_name = "PATH")]
    pub claude_dir: Option<PathBuf>,
    /// Read sessions from this opencode.db SQLite database.
    #[arg(long, value_name = "PATH")]
    pub opencode_db: Option<PathBuf>,
    /// Read Gemini CLI chats from this directory (default: ~/.gemini/tmp).
    #[arg(long, value_name = "PATH")]
    pub gemini_dir: Option<PathBuf>,
    /// Read Zed agent threads from this SQLite database.
    #[arg(long, value_name = "PATH")]
    pub zed_db: Option<PathBuf>,
}

pub(super) fn reserved(name: &str) -> bool {
    matches!(
        name,
        "t3" | "codex" | "claude" | "opencode" | "gemini-cli" | "zed"
    )
}

fn codex_state(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("state_"))
                .and_then(|n| n.strip_suffix(".sqlite"))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
    })
}

impl SourcePaths {
    pub(super) fn t3_db(&self) -> PathBuf {
        self.t3_db.clone().unwrap_or_else(paths::default_t3_db)
    }
    pub(super) fn codex_dir(&self) -> PathBuf {
        self.codex_dir
            .clone()
            .unwrap_or_else(paths::default_codex_dir)
    }
    pub(super) fn claude_dir(&self) -> PathBuf {
        self.claude_dir
            .clone()
            .unwrap_or_else(paths::default_claude_dir)
    }
    pub(super) fn opencode_db(&self) -> PathBuf {
        self.opencode_db
            .clone()
            .unwrap_or_else(paths::default_opencode_db)
    }
    pub(super) fn gemini_dir(&self) -> PathBuf {
        self.gemini_dir
            .clone()
            .unwrap_or_else(paths::default_gemini_dir)
    }
    pub(super) fn zed_db(&self) -> PathBuf {
        self.zed_db.clone().unwrap_or_else(paths::default_zed_db)
    }

    pub(crate) fn adapters(&self, source: Option<Source>) -> Vec<Box<dyn SourceAdapter>> {
        let mut adapters: Vec<Box<dyn SourceAdapter>> = Vec::new();
        let wanted = |kind| source.is_none_or(|selected| selected == kind);
        if wanted(Source::T3) && (self.t3_db.is_some() || self.t3_db().is_file()) {
            adapters.push(Box::new(T3Adapter::new(self.t3_db())));
        }
        if wanted(Source::Codex) && (self.codex_dir.is_some() || codex_state(&self.codex_dir())) {
            adapters.push(Box::new(CodexAdapter::new(self.codex_dir())));
        }
        if wanted(Source::Claude) && (self.claude_dir.is_some() || self.claude_dir().is_dir()) {
            adapters.push(Box::new(ClaudeAdapter::new(self.claude_dir())));
        }
        if wanted(Source::OpenCode) && (self.opencode_db.is_some() || self.opencode_db().is_file())
        {
            adapters.push(Box::new(OpenCodeAdapter::new(self.opencode_db())));
        }
        if wanted(Source::GeminiCli) && (self.gemini_dir.is_some() || self.gemini_dir().is_dir()) {
            adapters.push(Box::new(GeminiCliAdapter::new(self.gemini_dir())));
        }
        if wanted(Source::Zed) && (self.zed_db.is_some() || self.zed_db().is_file()) {
            adapters.push(Box::new(ZedAdapter::new(self.zed_db())));
        }
        if wanted(Source::Plugin) {
            for plugin in discover_plugin_adapters() {
                if !reserved(plugin.source_name()) {
                    adapters.push(Box::new(plugin));
                }
            }
        }
        adapters
    }
}

/// Session selection shared by discover and sync.
#[derive(Debug, Args)]
pub struct DiscoverArgs {
    /// Scan one adapter family (default: all detected sources).
    #[arg(long, value_enum)]
    pub source: Option<Source>,
    #[command(flatten)]
    pub inputs: SourcePaths,
}

pub(crate) fn adapter_error(error: AdapterError) -> String {
    match error {
        // Plugin stderr and malformed payloads can contain the entire input.
        AdapterError::PluginProtocol(_) => "adapter plugin failed or returned invalid data".into(),
        AdapterError::MalformedRecord(_) => "malformed source record".into(),
        AdapterError::NotFound(_) => "session not found".into(),
        other => other.to_string(),
    }
}

pub(super) fn discover(adapter: &dyn SourceAdapter) -> CommandResult<Vec<DiscoveredSession>> {
    adapter.discover().map_err(|error| {
        failure(format!(
            "{} discovery failed: {}",
            adapter.source_name(),
            adapter_error(error)
        ))
    })
}

#[derive(Serialize)]
struct Session {
    source: String,
    native_id: String,
    title: String,
    updated_at: String,
}

struct DiscoveryPolicy {
    redactor: RedactionEngine,
    restricted: bool,
}

impl DiscoveryPolicy {
    fn for_target(
        cwd: Option<&Path>,
        repo_ids: &[String],
        user: Option<&(ArchivePolicy, CompiledPolicyRules)>,
    ) -> CommandResult<Self> {
        let local = paths::load_repo_policy(cwd).map_err(invalid_argument)?;
        let effective_user = match user {
            Some((policy, rules)) => {
                let repo_refs: Vec<&str> = repo_ids.iter().map(String::as_str).collect();
                let cwds: Vec<&Path> = cwd.into_iter().collect();
                Some(
                    rules
                        .resolve_policy(policy, &repo_refs, &cwds)
                        .map_err(invalid_argument)?,
                )
            }
            None => None,
        };
        let classification = Classification::resolve_layers(
            None,
            None,
            local.as_ref(),
            effective_user.as_ref(),
            None,
        );
        Ok(Self {
            redactor: super::redactor(effective_user.as_ref(), local.as_ref())?,
            restricted: classification.is_vault_only(),
        })
    }

    fn session(&self, item: &DiscoveredSession) -> Session {
        let clean = |text: &str| crate::terminal_field(&self.redactor.redact(text).text);
        let title = self.redactor.redact(&item.title);
        Session {
            source: clean(&item.source),
            native_id: clean(&item.native_id),
            title: if self.restricted || title.escalated_secret {
                "[vault_only]".into()
            } else {
                crate::terminal_field(&title.text)
            },
            updated_at: clean(&item.updated_at),
        }
    }
}

pub(super) fn run(paths: &VaultPaths, args: &DiscoverArgs, as_json: bool) -> CommandResult {
    let policy = paths.load_validated_policy().map_err(invalid_argument)?;
    let mut cache = BTreeMap::new();
    let mut rows = Vec::new();
    for adapter in args.inputs.adapters(args.source) {
        for item in discover(adapter.as_ref())? {
            let cwd = item.cwd.clone().filter(|p| !p.as_os_str().is_empty());
            let mut repos = BTreeSet::new();
            if let Some(repo) = item.repo_id.as_deref().filter(|s| !s.is_empty()) {
                repos.insert(repo.to_owned());
            }
            if let Some(dir) = cwd.as_deref() {
                repos.extend(collect_repo_ids_for_cwd(dir));
            }
            let repo_list: Vec<String> = repos.into_iter().collect();
            let key = (cwd, repo_list);
            let rules = match cache.entry(key) {
                Entry::Vacant(slot) => {
                    let (slot_cwd, slot_repos) = slot.key();
                    let rules = DiscoveryPolicy::for_target(
                        slot_cwd.as_deref(),
                        slot_repos,
                        policy.as_ref(),
                    )?;
                    slot.insert(rules)
                }
                Entry::Occupied(slot) => slot.into_mut(),
            };
            rows.push(rules.session(&item));
        }
    }
    rows.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| (&a.source, &a.native_id).cmp(&(&b.source, &b.native_id)))
    });
    if as_json {
        json_output(&rows)
    } else if rows.is_empty() {
        Ok("No sessions found. Run tracevault doctor to check detected sources.".to_owned())
    } else {
        Ok(rows
            .iter()
            .map(|row| {
                format!(
                    "{}  {}  {}  {}",
                    row.source, row.native_id, row.updated_at, row.title
                )
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }
}
