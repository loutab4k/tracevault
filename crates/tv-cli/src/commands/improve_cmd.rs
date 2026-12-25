use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use tv_adapters::CompiledPolicyRules;
use tv_improve::{
    CardProposalEngine, HoldoutConfig, ImproveError, ImproveFilter, ProposalEngine,
    write_proposal_atomic,
};
use tv_index::{
    IndexError, ReadOnlySqliteIndex, SearchableCardRecord, SearchableCardSource, SqliteIndex,
};
use tv_spec::{ArchivePolicy, CaseCard, CaseId, DataRights};

use super::{CliDataRights, CommandResult, failure, invalid_argument, json_output};
use crate::paths::VaultPaths;

struct PolicyFilteredCardSource<'a> {
    inner: &'a ReadOnlySqliteIndex,
    policy: &'a ArchivePolicy,
    rules: &'a CompiledPolicyRules,
    effective_rights: Vec<DataRights>,
}

impl PolicyFilteredCardSource<'_> {
    fn allows(&self, record: &SearchableCardRecord) -> Result<bool, IndexError> {
        let card = serde_json::from_str::<CaseCard>(&record.card_json)
            .map_err(|_| IndexError::Storage("invalid indexed card JSON".into()))?;
        Ok(!self.rules.vetoes_repo_read_for_rights(
            self.policy,
            card.repo_id.as_deref(),
            &self.effective_rights,
        ))
    }
}

impl SearchableCardSource for PolicyFilteredCardSource<'_> {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        let rows = self.inner.list_searchable_cards(allowed_rights, repo_id)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if self.allows(&row)? {
                out.push(row);
            }
        }
        Ok(out)
    }

    fn get_searchable_card(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
    ) -> Result<Option<SearchableCardRecord>, IndexError> {
        let Some(row) = self.inner.get_searchable_card(case_id, allowed_rights)? else {
            return Ok(None);
        };
        Ok(self.allows(&row)?.then_some(row))
    }
}

/// Shared analysis filters and requested operation.
#[derive(Debug, Args)]
pub struct ImproveArgs {
    /// Minimum number of cases required per failure cluster.
    #[arg(long, global = true, default_value_t = HoldoutConfig::default().min_cases_per_cluster)]
    pub min_cases: usize,
    /// Include these rights tiers, repeated or comma-separated. Client NDA is forbidden.
    #[arg(long, global = true, value_enum, value_delimiter = ',')]
    pub allow_rights: Vec<CliDataRights>,
    /// Restrict every analysis step to one repository ID.
    #[arg(long, global = true)]
    pub repo: Option<String>,
    /// Include subagent sessions in clustering and holdout evaluation.
    #[arg(long, global = true)]
    pub include_subagents: bool,
    #[command(subcommand)]
    pub command: ImproveCommand,
}

/// Analysis and proposal operations on searchable cases.
#[derive(Debug, Subcommand)]
pub enum ImproveCommand {
    /// Group searchable cases by failure tag.
    Cluster,
    /// Draft a Fix Ladder proposal for each cluster without applying changes.
    Propose {
        /// Save each proposal as a Markdown file here.
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },
    /// Measure failure cluster coverage on held-out cases.
    Eval {
        /// Percentage of cases to hold out (1 to 50).
        #[arg(long, default_value_t = HoldoutConfig::default().holdout_ratio_pct)]
        holdout_ratio: u8,
    },
}

fn improve_error(error: ImproveError) -> (u8, String) {
    match error {
        ImproveError::InsufficientEvidence(_) | ImproveError::ClientNdaNotAllowed => {
            invalid_argument(error)
        }
        _ => failure(error),
    }
}

fn propose(
    engine: &CardProposalEngine<'_>,
    min_cases: usize,
    output_dir: Option<&Path>,
    as_json: bool,
) -> CommandResult {
    let drafts = engine
        .cluster_failures(min_cases)
        .map_err(improve_error)?
        .iter()
        .map(|cluster| engine.draft_proposal(cluster))
        .collect::<Result<Vec<_>, _>>()
        .map_err(improve_error)?;
    if let Some(dir) = output_dir {
        for draft in &drafts {
            write_proposal_atomic(dir, draft).map_err(improve_error)?;
        }
    }
    if as_json {
        return json_output(&drafts);
    }
    if drafts.is_empty() {
        return Ok("No qualifying failure clusters.".into());
    }
    Ok(drafts
        .into_iter()
        .map(|d| d.markdown)
        .collect::<Vec<_>>()
        .join("\n"))
}

pub(super) fn run(paths: &VaultPaths, args: &ImproveArgs, as_json: bool) -> CommandResult {
    let mut config = HoldoutConfig {
        min_cases_per_cluster: args.min_cases,
        ..HoldoutConfig::default()
    };
    if let ImproveCommand::Eval { holdout_ratio } = args.command {
        config.holdout_ratio_pct = holdout_ratio;
    }
    config.validate().map_err(invalid_argument)?;
    let filter = ImproveFilter {
        allowed_rights: (!args.allow_rights.is_empty())
            .then(|| args.allow_rights.iter().copied().map(Into::into).collect()),
        repo_id: args.repo.clone(),
        include_subagents: args.include_subagents,
    };
    filter.validate().map_err(invalid_argument)?;
    let validated_policy = paths.load_validated_policy().map_err(invalid_argument)?;
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(failure)?;
    let effective_rights = filter
        .allowed_rights
        .clone()
        .unwrap_or_else(|| vec![DataRights::OwnOpen, DataRights::OwnPrivate]);
    let filtered;
    let source: &(dyn SearchableCardSource + Sync) = if let Some((policy, rules)) =
        validated_policy.as_ref()
        && (!policy.repo_rules().is_empty() || policy.explicit_unmatched_data_rights().is_some())
    {
        filtered = PolicyFilteredCardSource {
            inner: &index,
            policy,
            rules,
            effective_rights,
        };
        &filtered
    } else {
        &index
    };
    let engine = CardProposalEngine::new(source).with_filter(filter);
    match &args.command {
        ImproveCommand::Cluster => {
            let clusters = engine
                .cluster_failures(args.min_cases)
                .map_err(improve_error)?;
            if as_json {
                return json_output(&clusters);
            }
            if clusters.is_empty() {
                return Ok("No qualifying failure clusters.".into());
            }
            Ok(clusters
                .iter()
                .map(|c| format!("{}  {}", c.error_tag, c.summary))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        ImproveCommand::Propose { output_dir } => {
            propose(&engine, args.min_cases, output_dir.as_deref(), as_json)
        }
        ImproveCommand::Eval { .. } => {
            let report = engine.evaluate_holdout(&config).map_err(improve_error)?;
            if as_json {
                return json_output(&report);
            }
            Ok(format!(
                "{} training cases, {} clusters, {} holdout cases, {}/{} tagged cases covered ({:.2}%)",
                report.train_cases,
                report.train_clusters,
                report.holdout_cases,
                report.holdout_covered_cases,
                report.holdout_total_tagged_cases,
                f64::from(report.coverage_bps) / 100.0
            ))
        }
    }
}
