use clap::{Args, Subcommand};
use serde_json::json;

use super::{CommandResult, json_output};

const SKILL_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../skills/tracevault/SKILL.md"
));

/// Print the version-matched agent skill document.
#[derive(Debug, Args)]
pub struct SkillsArgs {
    #[command(subcommand)]
    pub command: SkillsCommand,
}

/// Skill document operations.
#[derive(Debug, Subcommand)]
pub enum SkillsCommand {
    /// Print SKILL.md for this tracevault version to standard output.
    Get,
}

pub(super) fn run(args: &SkillsArgs, as_json: bool) -> CommandResult {
    match args.command {
        SkillsCommand::Get if as_json => json_output(&json!({
            "name": "tracevault",
            "version": env!("CARGO_PKG_VERSION"),
            "content": SKILL_MD,
        })),
        SkillsCommand::Get => Ok(SKILL_MD.to_owned()),
    }
}
