use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use crate::classification::{Classification, DataRights, Sensitivity};
use crate::error::SpecError;
use crate::local_path::{has_glob_meta, has_ntfs_ads, is_windows_drive_abs};

pub const POLICY_SCHEMA_VERSION: &str = "0.2";

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(rename = "PolicyRule")]
#[serde(deny_unknown_fields)]
struct RawPolicyRule {
    pattern: String,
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

/// A monotonic policy overlay matched against a repository ID or working directory.
/// Rules can only tighten rights, sensitivity, redaction, exclusions, or veto export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawPolicyRule")]
pub struct PolicyRule {
    pattern: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_rights: Option<DataRights>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_sensitivity: Option<Sensitivity>,
    #[serde(rename = "allow_export", skip_serializing_if = "Option::is_none")]
    explicit_allow_export: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    redact_extra_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    exclude_paths: Vec<String>,
}

impl TryFrom<RawPolicyRule> for PolicyRule {
    type Error = SpecError;

    fn try_from(raw: RawPolicyRule) -> Result<Self, Self::Error> {
        let rule = Self {
            pattern: raw.pattern,
            data_rights: raw.data_rights,
            default_sensitivity: raw.default_sensitivity,
            explicit_allow_export: raw.allow_export,
            redact_extra_patterns: raw.redact_extra_patterns,
            exclude_paths: raw.exclude_paths,
        };
        rule.validate_common()?;
        Ok(rule)
    }
}

fn validate_pattern_list(entries: &[String], label: &str) -> Result<(), SpecError> {
    if entries
        .iter()
        .any(|p| p.trim().is_empty() || p.contains('\0'))
    {
        return Err(SpecError::InvalidPolicy(format!(
            "{label} entries must be non-empty and free of NUL bytes"
        )));
    }
    Ok(())
}

fn validate_path_pattern(
    pattern: &str,
    label: &str,
    allowlist_mode: bool,
) -> Result<(), SpecError> {
    if pattern.trim().is_empty() || pattern.chars().any(char::is_control) {
        return Err(SpecError::InvalidPolicy(format!(
            "{label} entries must be non-empty and free of control characters"
        )));
    }
    if pattern.contains('\\') {
        return Err(SpecError::InvalidPolicy(format!(
            "{label} pattern must use forward slashes '/' (for example ~/... or C:/...)"
        )));
    }
    if pattern.starts_with("//") {
        return Err(SpecError::InvalidPolicy(format!(
            "{label} pattern must not use UNC or network share prefixes"
        )));
    }
    let valid_root =
        pattern.starts_with('/') || pattern.starts_with("~/") || is_windows_drive_abs(pattern);
    if !valid_root {
        return Err(SpecError::InvalidPolicy(format!(
            "{label} pattern must start with '/', '~/', or a Windows drive root like 'C:/'"
        )));
    }
    if ((is_windows_drive_abs(pattern) || pattern.starts_with("~/")) && has_ntfs_ads(pattern))
        || pattern.contains("::$")
    {
        return Err(SpecError::InvalidPolicy(format!(
            "{label} pattern must not contain NTFS alternate data streams"
        )));
    }
    if pattern.split('/').any(|segment| segment == "..") {
        return Err(SpecError::InvalidPolicy(format!(
            "{label} pattern must not contain '..' path segments"
        )));
    }
    if allowlist_mode {
        if pattern.split('/').any(|segment| segment == ".") {
            return Err(SpecError::InvalidPolicy(format!(
                "{label} pattern must not contain '.' segments"
            )));
        }
        let trimmed = pattern.trim_end_matches('/');
        let body = if let Some(rest) = trimmed.strip_prefix("~/") {
            rest
        } else if is_windows_drive_abs(pattern) {
            trimmed.get(3..).unwrap_or("")
        } else {
            trimmed
        };
        let segments: Vec<&str> = body.split('/').filter(|s| !s.is_empty()).collect();
        if trimmed.is_empty()
            || trimmed == "~"
            || segments.is_empty()
            || !segments.iter().any(|s| !has_glob_meta(s))
        {
            return Err(SpecError::InvalidPolicy(format!(
                "{label} pattern must include a literal directory narrower than root or home directory"
            )));
        }
    }
    Ok(())
}

fn validate_allow_repo_pattern(pattern: &str) -> Result<(), SpecError> {
    if pattern.trim().is_empty()
        || pattern.chars().any(|c| c.is_control() || c.is_whitespace())
        || pattern.contains('\\')
    {
        return Err(SpecError::InvalidPolicy(
            "allow_repos entries must be non-empty and free of whitespace, backslashes, or control characters"
                .to_owned(),
        ));
    }
    let segments: Vec<&str> = pattern.split('/').collect();
    if segments.len() < 3
        || segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(SpecError::InvalidPolicy(
            "allow_repos pattern must contain host/owner/repo segments without '.' or '..'"
                .to_owned(),
        ));
    }
    if segments[0].contains(['*', '?', '[', ']', '{', '}']) {
        return Err(SpecError::InvalidPolicy(
            "allow_repos host segment must not contain glob wildcards".to_owned(),
        ));
    }
    Ok(())
}

impl PolicyRule {
    fn validate_common(&self) -> Result<(), SpecError> {
        if self.pattern.trim().is_empty() || self.pattern.chars().any(char::is_control) {
            return Err(SpecError::InvalidPolicy(
                "policy rule pattern must be non-empty and free of control characters".to_owned(),
            ));
        }
        if self.explicit_allow_export == Some(true) {
            return Err(SpecError::InvalidPolicy(
                "policy rules are monotonic ratchets and cannot set allow_export = true".to_owned(),
            ));
        }
        validate_pattern_list(&self.redact_extra_patterns, "redact_extra_patterns")?;
        validate_pattern_list(&self.exclude_paths, "exclude_paths")?;
        Ok(())
    }

    fn validate_as_path_rule(&self) -> Result<(), SpecError> {
        self.validate_common()?;
        validate_path_pattern(&self.pattern, "path_rules", false)
    }

    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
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
    pub const fn vetoes_export(&self) -> bool {
        matches!(self.explicit_allow_export, Some(false))
            || matches!(self.data_rights, Some(DataRights::ClientNda))
            || matches!(self.default_sensitivity, Some(Sensitivity::Secret))
    }
}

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
    #[serde(default)]
    repo_rules: Vec<PolicyRule>,
    #[serde(default)]
    path_rules: Vec<PolicyRule>,
    unmatched_data_rights: Option<DataRights>,
    #[serde(default)]
    allow_repos: Vec<String>,
    #[serde(default)]
    allow_paths: Vec<String>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    repo_rules: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    path_rules: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unmatched_data_rights: Option<DataRights>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allow_repos: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allow_paths: Vec<String>,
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
            repo_rules: Vec::new(),
            path_rules: Vec::new(),
            unmatched_data_rights: None,
            allow_repos: Vec::new(),
            allow_paths: Vec::new(),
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
            repo_rules: raw.repo_rules,
            path_rules: raw.path_rules,
            unmatched_data_rights: raw.unmatched_data_rights,
            allow_repos: raw.allow_repos,
            allow_paths: raw.allow_paths,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Pure scalar policy validation for `unmatched_data_rights` and allowlist presence.
#[must_use]
pub const fn validate_allowlist_axes(
    data_rights: Option<DataRights>,
    default_sensitivity: Option<Sensitivity>,
    allow_export: bool,
    unmatched_data_rights: Option<DataRights>,
    has_allowlist: bool,
) -> bool {
    match unmatched_data_rights {
        Some(DataRights::ClientNda) => {
            !matches!(data_rights, Some(DataRights::ClientNda))
                && !matches!(default_sensitivity, Some(Sensitivity::Secret))
                && (!allow_export || has_allowlist)
        }
        Some(_) => false,
        None => !has_allowlist,
    }
}

/// Pure scalar axis resolution for unmatched fallback and vault-only export veto.
#[must_use]
pub const fn resolve_allowlist_axes(
    mut rights: Option<DataRights>,
    mut sensitivity: Option<Sensitivity>,
    mut allow_export: Option<bool>,
    unmatched_data_rights: Option<DataRights>,
    allowlist_passed: bool,
) -> (Option<DataRights>, Option<Sensitivity>, Option<bool>) {
    if !allowlist_passed
        && let Some(unmatched) = unmatched_data_rights
        && matches!(
            rights,
            None | Some(DataRights::OwnOpen | DataRights::OwnPrivate)
        )
    {
        rights = Some(unmatched);
    }
    if matches!(rights, Some(DataRights::ClientNda)) {
        sensitivity = Some(Sensitivity::Secret);
    }
    if matches!(rights, Some(DataRights::ClientNda))
        || matches!(sensitivity, Some(Sensitivity::Secret))
    {
        allow_export = Some(false);
    }
    (rights, sensitivity, allow_export)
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
        validate_pattern_list(&self.redact_extra_patterns, "redact_extra_patterns")?;
        validate_pattern_list(&self.exclude_paths, "exclude_paths")?;
        for rule in &self.repo_rules {
            rule.validate_common()?;
        }
        for rule in &self.path_rules {
            rule.validate_as_path_rule()?;
        }
        let has_allowlist = !self.allow_repos.is_empty() || !self.allow_paths.is_empty();
        match self.unmatched_data_rights {
            Some(DataRights::ClientNda) => {
                if self.data_rights == Some(DataRights::ClientNda)
                    || self.default_sensitivity == Some(Sensitivity::Secret)
                {
                    return Err(SpecError::InvalidPolicy(
                        "unmatched_data_rights cannot be combined with vault_only base data_rights or default_sensitivity"
                            .to_owned(),
                    ));
                }
                if self.allow_export() && !has_allowlist {
                    return Err(SpecError::InvalidPolicy(
                        "unmatched_data_rights with allow_export = true requires non-empty allow_repos or allow_paths"
                            .to_owned(),
                    ));
                }
            }
            Some(_) => {
                return Err(SpecError::InvalidPolicy(
                    "unmatched_data_rights currently supports only client_nda".to_owned(),
                ));
            }
            None if has_allowlist => {
                return Err(SpecError::InvalidPolicy(
                    "allow_repos and allow_paths require unmatched_data_rights = \"client_nda\""
                        .to_owned(),
                ));
            }
            None => {}
        }
        for pattern in &self.allow_repos {
            validate_allow_repo_pattern(pattern)?;
        }
        for pattern in &self.allow_paths {
            validate_path_pattern(pattern, "allow_paths", true)?;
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
    pub fn repo_rules(&self) -> &[PolicyRule] {
        &self.repo_rules
    }

    #[must_use]
    pub fn path_rules(&self) -> &[PolicyRule] {
        &self.path_rules
    }

    #[must_use]
    pub const fn explicit_unmatched_data_rights(&self) -> Option<DataRights> {
        self.unmatched_data_rights
    }

    #[must_use]
    pub fn allow_repos(&self) -> &[String] {
        &self.allow_repos
    }

    #[must_use]
    pub fn allow_paths(&self) -> &[String] {
        &self.allow_paths
    }

    /// Materialize matched rules on top of this policy as a strictly monotonic ratchet.
    pub fn apply_matched_rules(&self, matched: &[&PolicyRule]) -> Result<Self, SpecError> {
        self.materialize_resolution(matched, true)
    }

    /// Materialize matched rules and the allowlist outcome into a flat effective policy.
    /// Clears rule/allowlist lists so NDA escalations never self-conflict with `validate()`.
    pub fn materialize_resolution(
        &self,
        matched: &[&PolicyRule],
        allowlist_passed: bool,
    ) -> Result<Self, SpecError> {
        let mut rights = self.data_rights;
        let mut sensitivity = self.default_sensitivity;
        let mut allow_export = self.explicit_allow_export;
        let mut redact: BTreeSet<String> = self.redact_extra_patterns.iter().cloned().collect();
        let mut exclude: BTreeSet<String> = self.exclude_paths.iter().cloned().collect();
        for rule in matched {
            rights = rights.max(rule.data_rights);
            sensitivity = sensitivity.max(rule.default_sensitivity);
            if rule.vetoes_export() {
                allow_export = Some(false);
            }
            redact.extend(rule.redact_extra_patterns.iter().cloned());
            exclude.extend(rule.exclude_paths.iter().cloned());
        }
        (rights, sensitivity, allow_export) = resolve_allowlist_axes(
            rights,
            sensitivity,
            allow_export,
            self.unmatched_data_rights,
            allowlist_passed,
        );
        let merged = Self {
            schema_version: self.schema_version.clone(),
            data_rights: rights,
            default_sensitivity: sensitivity,
            explicit_allow_export: allow_export,
            redact_extra_patterns: redact.into_iter().collect(),
            exclude_paths: exclude.into_iter().collect(),
            repo_rules: Vec::new(),
            path_rules: Vec::new(),
            unmatched_data_rights: None,
            allow_repos: Vec::new(),
            allow_paths: Vec::new(),
        };
        merged.validate()?;
        Ok(merged)
    }

    /// Escalate this policy monotonically to `client_nda` / `secret` with `allow_export = false`.
    pub fn escalate_client_nda(&self) -> Result<Self, SpecError> {
        let mut escalated = self.clone();
        escalated.data_rights = Some(DataRights::ClientNda);
        escalated.default_sensitivity = Some(Sensitivity::Secret);
        escalated.explicit_allow_export = Some(false);
        escalated.repo_rules.clear();
        escalated.path_rules.clear();
        escalated.unmatched_data_rights = None;
        escalated.allow_repos.clear();
        escalated.allow_paths.clear();
        escalated.validate()?;
        Ok(escalated)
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
