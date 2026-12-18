use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::classification::{Classification, DataRights, Sensitivity};
use crate::error::SpecError;

pub const POLICY_SCHEMA_VERSION: &str = "0.2";

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(rename = "ArchivePolicy")]
#[serde(deny_unknown_fields)]
struct RawArchivePolicy {
    #[serde(default = "default_policy_version")]
    schema_version: String,
    #[serde(default)]
    data_rights: DataRights,
    #[serde(default)]
    default_sensitivity: Sensitivity,
    #[serde(default)]
    allow_export: bool,
    #[serde(default)]
    redact_extra_patterns: Vec<String>,
    #[serde(default)]
    exclude_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawArchivePolicy")]
pub struct ArchivePolicy {
    schema_version: String,
    data_rights: DataRights,
    default_sensitivity: Sensitivity,
    allow_export: bool,
    redact_extra_patterns: Vec<String>,
    exclude_paths: Vec<String>,
}

fn default_policy_version() -> String {
    POLICY_SCHEMA_VERSION.to_owned()
}

impl Default for ArchivePolicy {
    fn default() -> Self {
        Self {
            schema_version: default_policy_version(),
            data_rights: DataRights::OwnPrivate,
            default_sensitivity: Sensitivity::Normal,
            allow_export: false,
            redact_extra_patterns: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

impl TryFrom<RawArchivePolicy> for ArchivePolicy {
    type Error = SpecError;

    fn try_from(raw: RawArchivePolicy) -> Result<Self, Self::Error> {
        let enforced = Classification::new(raw.data_rights, raw.default_sensitivity);
        let policy = Self {
            schema_version: raw.schema_version,
            data_rights: enforced.data_rights(),
            default_sensitivity: enforced.sensitivity(),
            allow_export: raw.allow_export,
            redact_extra_patterns: raw.redact_extra_patterns,
            exclude_paths: raw.exclude_paths,
        };
        policy.validate()?;
        Ok(policy)
    }
}

impl ArchivePolicy {
    pub fn parse_toml(raw: &str) -> Result<Self, SpecError> {
        let raw_policy: RawArchivePolicy =
            toml::from_str(raw).map_err(|e| SpecError::PolicyParse(e.to_string()))?;
        Self::try_from(raw_policy)
    }

    pub fn validate(&self) -> Result<(), SpecError> {
        if self.schema_version != POLICY_SCHEMA_VERSION && self.schema_version != "0.1" {
            return Err(SpecError::InvalidPolicy(format!(
                "unsupported schema_version {:?}",
                self.schema_version
            )));
        }
        if self.allow_export && self.classification().is_vault_only() {
            return Err(SpecError::InvalidPolicy(
                "vault_only (client_nda or secret) policy cannot set allow_export = true"
                    .to_owned(),
            ));
        }
        if self
            .redact_extra_patterns
            .iter()
            .any(|p| p.trim().is_empty() || p.contains('\0'))
        {
            return Err(SpecError::InvalidPolicy(
                "redact_extra_patterns entries must be non-empty and free of NUL bytes".to_owned(),
            ));
        }
        if self
            .exclude_paths
            .iter()
            .any(|p| p.trim().is_empty() || p.contains('\0'))
        {
            return Err(SpecError::InvalidPolicy(
                "exclude_paths entries must be non-empty and free of NUL bytes".to_owned(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }

    #[must_use]
    pub const fn allow_export(&self) -> bool {
        self.allow_export
    }

    #[must_use]
    pub fn redact_extra_patterns(&self) -> &[String] {
        &self.redact_extra_patterns
    }

    #[must_use]
    pub fn exclude_paths(&self) -> &[String] {
        &self.exclude_paths
    }

    #[must_use]
    pub const fn classification(&self) -> Classification {
        Classification::new(self.data_rights, self.default_sensitivity)
    }

    #[must_use]
    pub fn resolve_effective(
        cli_override: Option<Classification>,
        repo_policy: Option<&Self>,
        user_policy: Option<&Self>,
        existing: Option<Classification>,
    ) -> Classification {
        let mut eff: Option<Classification> = None;
        for candidate in [
            cli_override,
            repo_policy.map(Self::classification),
            user_policy.map(Self::classification),
            existing,
        ]
        .into_iter()
        .flatten()
        {
            eff = Some(match eff {
                Some(prev) => prev.ratchet(candidate),
                None => candidate,
            });
        }
        eff.unwrap_or_default()
    }
}
