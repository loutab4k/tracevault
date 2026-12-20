use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use crate::classification::{Classification, DataRights, Sensitivity};
use crate::error::SpecError;

pub const POLICY_SCHEMA_VERSION: &str = "0.2";

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(rename = "ArchivePolicy")]
#[serde(deny_unknown_fields)]
struct RawArchivePolicy {
    #[serde(default = "default_policy_version")]
    schema_version: String,
    data_rights: Option<DataRights>,
    default_sensitivity: Option<Sensitivity>,
    #[serde(default, deserialize_with = "deserialize_export_flag")]
    #[schemars(with = "bool", skip_serializing_if = "Option::is_none")]
    allow_export: Option<bool>,
    #[serde(default)]
    redact_extra_patterns: Vec<String>,
    #[serde(default)]
    exclude_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawArchivePolicy")]
pub struct ArchivePolicy {
    schema_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_rights: Option<DataRights>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_sensitivity: Option<Sensitivity>,
    #[serde(rename = "allow_export", skip_serializing_if = "Option::is_none")]
    explicit_allow_export: Option<bool>,
    redact_extra_patterns: Vec<String>,
    exclude_paths: Vec<String>,
}

fn default_policy_version() -> String {
    POLICY_SCHEMA_VERSION.to_owned()
}

fn deserialize_export_flag<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

impl Default for ArchivePolicy {
    fn default() -> Self {
        Self {
            schema_version: default_policy_version(),
            data_rights: None,
            default_sensitivity: None,
            explicit_allow_export: None,
            redact_extra_patterns: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

impl TryFrom<RawArchivePolicy> for ArchivePolicy {
    type Error = SpecError;

    fn try_from(raw: RawArchivePolicy) -> Result<Self, Self::Error> {
        let policy = Self {
            schema_version: raw.schema_version,
            data_rights: raw.data_rights,
            default_sensitivity: raw.default_sensitivity,
            explicit_allow_export: raw.allow_export,
            redact_extra_patterns: raw.redact_extra_patterns,
            exclude_paths: raw.exclude_paths,
        };
        policy.validate()?;
        Ok(policy)
    }
}

impl ArchivePolicy {
    #[cfg(kani)]
    pub(crate) fn from_axes(
        data_rights: Option<DataRights>,
        default_sensitivity: Option<Sensitivity>,
    ) -> Self {
        Self {
            data_rights,
            default_sensitivity,
            ..Self::default()
        }
    }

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
        if self.allow_export() && self.classification().is_vault_only() {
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

    /// Vault-home policy requires an explicit grant.
    #[must_use]
    pub const fn allow_export(&self) -> bool {
        matches!(self.explicit_allow_export, Some(true))
    }

    /// A repository vetoes export only with an explicit false.
    #[must_use]
    pub const fn explicit_allow_export(&self) -> Option<bool> {
        self.explicit_allow_export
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
    pub const fn explicit_data_rights(&self) -> Option<DataRights> {
        self.data_rights
    }

    #[must_use]
    pub const fn explicit_sensitivity(&self) -> Option<Sensitivity> {
        self.default_sensitivity
    }

    #[must_use]
    pub fn apply_to_axes(
        &self,
        rights: Option<DataRights>,
        sensitivity: Option<Sensitivity>,
    ) -> (Option<DataRights>, Option<Sensitivity>) {
        let rights = rights.max(self.data_rights);
        let sensitivity = sensitivity
            .max(self.default_sensitivity)
            .max(rights.and_then(DataRights::minimum_sensitivity));
        (rights, sensitivity)
    }

    #[must_use]
    pub const fn data_rights(&self) -> DataRights {
        self.classification().data_rights()
    }

    #[must_use]
    pub const fn default_sensitivity(&self) -> Sensitivity {
        self.classification().sensitivity()
    }

    #[must_use]
    pub const fn classification(&self) -> Classification {
        Classification::from_axes(self.data_rights, self.default_sensitivity)
    }

    #[must_use]
    pub fn resolve_effective(
        cli_override: Option<Classification>,
        repo_policy: Option<&Self>,
        user_policy: Option<&Self>,
        existing: Option<Classification>,
    ) -> Classification {
        Classification::resolve_layers(
            cli_override.map(Classification::data_rights),
            cli_override.map(Classification::sensitivity),
            repo_policy,
            user_policy,
            existing,
        )
    }
}
