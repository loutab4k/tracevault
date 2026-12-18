use schemars::schema_for;

use crate::policy::ArchivePolicy;
use crate::trajectory::{CaseCard, CaseManifest, EventSpan};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedSchema {
    pub filename: &'static str,
    pub json: String,
}

pub fn generate_all_schemas() -> Result<Vec<GeneratedSchema>, serde_json::Error> {
    let entries = [
        (
            "case-manifest.schema.json",
            serde_json::to_string_pretty(&schema_for!(CaseManifest))?,
        ),
        (
            "event-span.schema.json",
            serde_json::to_string_pretty(&schema_for!(EventSpan))?,
        ),
        (
            "case-card.schema.json",
            serde_json::to_string_pretty(&schema_for!(CaseCard))?,
        ),
        (
            "archive-policy.schema.json",
            serde_json::to_string_pretty(&schema_for!(ArchivePolicy))?,
        ),
    ];

    Ok(entries
        .into_iter()
        .map(|(filename, mut json)| {
            json.push('\n');
            GeneratedSchema { filename, json }
        })
        .collect())
}
