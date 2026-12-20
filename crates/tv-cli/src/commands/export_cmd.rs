use std::path::PathBuf;

use clap::{Args, ValueEnum};
use tv_export::{ExportError, ExportFilter, ExportFormat, ExportRequest, VaultTrajectoryExporter};
use tv_index::SqliteIndex;
use tv_spec::{ArchivePolicy, CaseId};

use super::{CliDataRights, CommandResult, failure, invalid_argument, json_output, open_primary};
use crate::paths::VaultPaths;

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

#[derive(Debug, Args)]
pub struct ExportArgs {
    #[arg(long, value_enum)]
    pub format: CliExportFormat,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        help = "Allowed tiers, repeatable or comma-separated. client-nda is always refused"
    )]
    pub allow_rights: Vec<CliDataRights>,
    #[arg(long, help = "Include this case ID. Repeat to select more cases")]
    pub case_id: Vec<String>,
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub outcome: Option<String>,
    #[arg(long)]
    pub limit: Option<u32>,
    #[arg(
        long,
        help = "Permit export only when policy.toml is absent. Cannot override a policy"
    )]
    pub allow_export: bool,
}

fn export_error(error: ExportError) -> (u8, String) {
    match error {
        ExportError::RightsViolation | ExportError::EmptyRightsFilter => invalid_argument(error),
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
    let policy = paths.load_policy().map_err(invalid_argument)?;
    let policy_allow_export = policy
        .as_ref()
        .map_or(args.allow_export, ArchivePolicy::allow_export);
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
    let report = VaultTrajectoryExporter::new(index, vault, keys)
        .with_filter(filter)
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
