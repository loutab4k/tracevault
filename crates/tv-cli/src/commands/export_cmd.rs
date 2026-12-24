use std::path::PathBuf;

use clap::{Args, ValueEnum};
use tv_export::{ExportError, ExportFilter, ExportFormat, ExportRequest, VaultTrajectoryExporter};
use tv_index::SqliteIndex;
use tv_spec::CaseId;

use super::{CliDataRights, CommandResult, failure, invalid_argument, json_output, open_primary};
use crate::paths::VaultPaths;

/// Supported dataset formats.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliExportFormat {
    Parquet,
    Atif,
    Sft,
    Dpo,
    Rlvr,
    SweBench,
}

impl From<CliExportFormat> for ExportFormat {
    fn from(format: CliExportFormat) -> Self {
        match format {
            CliExportFormat::Parquet => Self::Parquet,
            CliExportFormat::Atif => Self::AtifJson,
            CliExportFormat::Sft => Self::SftJsonl,
            CliExportFormat::Dpo => Self::DpoJsonl,
            CliExportFormat::Rlvr => Self::RlvrJsonl,
            CliExportFormat::SweBench => Self::SweBench,
        }
    }
}

/// Export destination, rights and case selection.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Choose the output format.
    #[arg(long, value_enum)]
    pub format: CliExportFormat,
    /// Write the exported dataset to this file.
    #[arg(long)]
    pub output: PathBuf,
    /// Allow rights tiers, repeated or comma-separated. Client NDA is forbidden.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub allow_rights: Vec<CliDataRights>,
    /// Select a case ID. Repeat to include more cases.
    #[arg(long)]
    pub case_id: Vec<String>,
    /// Restrict export to this repository ID.
    #[arg(long)]
    pub repo: Option<String>,
    /// Restrict export to this outcome.
    #[arg(long)]
    pub outcome: Option<String>,
    /// Export at most this many eligible cases.
    #[arg(long)]
    pub limit: Option<u32>,
    /// Grant export only if the vault has no policy.toml.
    #[arg(long)]
    pub allow_export: bool,
}

fn export_error(error: ExportError) -> (u8, String) {
    match error {
        ExportError::RightsViolation | ExportError::EmptyRightsFilter => invalid_argument(error),
        ExportError::UnverifiedRevision(id) => failure(format!(
            "case {id} has no verified revision. Run tracevault upload-and-verify {id} first."
        )),
        ExportError::CaseNotFound(id) => failure(format!("case not found: {id}")),
        _ => failure(error),
    }
}

pub(super) async fn run(paths: &VaultPaths, args: ExportArgs, as_json: bool) -> CommandResult {
    let request = ExportRequest {
        format: args.format.into(),
        output_path: args.output,
        allowed_rights: args.allow_rights.into_iter().map(Into::into).collect(),
    };
    request.validate().map_err(export_error)?;
    let validated_policy = paths.load_validated_policy().map_err(invalid_argument)?;
    let policy_allow_export = validated_policy
        .as_ref()
        .map_or(args.allow_export, |(policy, _)| policy.allow_export());
    if !policy_allow_export {
        return Err(export_error(ExportError::RightsViolation));
    }
    let filter = ExportFilter {
        case_ids: args
            .case_id
            .into_iter()
            .map(CaseId::parse)
            .collect::<Result<_, _>>()
            .map_err(invalid_argument)?,
        repo_id: args.repo,
        outcome: args.outcome,
        limit: args.limit,
        policy_allow_export,
    };
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(failure)?;
    let (vault, keys) = open_primary(paths)?;
    let mut exporter = VaultTrajectoryExporter::new(index, vault, keys).with_filter(filter);
    if let Some((policy, rules)) = validated_policy
        && (!policy.repo_rules().is_empty() || policy.explicit_unmatched_data_rights().is_some())
    {
        let allowed_rights = request.allowed_rights.clone();
        exporter = exporter.with_repo_export_veto(move |repo_id| {
            rules.vetoes_repo_export_for_rights(&policy, repo_id, &allowed_rights)
        });
    }
    let report = exporter
        .export_report(&request)
        .await
        .map_err(export_error)?;
    if as_json {
        return json_output(&report);
    }
    Ok(format!(
        "Exported {} cases ({} events, {} skipped) to {}",
        report.exported_cases,
        report.exported_events,
        report.skipped_cases,
        report.output_path.display()
    ))
}
