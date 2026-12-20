use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::SpecError;
use crate::policy::ArchivePolicy;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum DataRights {
    OwnOpen,
    #[default]
    OwnPrivate,
    ClientNda,
}

impl DataRights {
    pub(crate) const fn minimum_sensitivity(self) -> Option<Sensitivity> {
        match self {
            Self::ClientNda => Some(Sensitivity::Secret),
            Self::OwnOpen | Self::OwnPrivate => None,
        }
    }

    #[must_use]
    pub const fn ratchet(self, incoming: Self) -> Self {
        match (self, incoming) {
            (Self::ClientNda, _) | (_, Self::ClientNda) => Self::ClientNda,
            (Self::OwnPrivate, _) | (_, Self::OwnPrivate) => Self::OwnPrivate,
            (Self::OwnOpen, Self::OwnOpen) => Self::OwnOpen,
        }
    }

    #[must_use]
    pub const fn allows_agent_read(self) -> bool {
        !matches!(self, Self::ClientNda)
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Sensitivity {
    #[default]
    Normal,
    Secret,
}

impl Sensitivity {
    #[must_use]
    pub const fn ratchet(self, incoming: Self) -> Self {
        match (self, incoming) {
            (Self::Secret, _) | (_, Self::Secret) => Self::Secret,
            (Self::Normal, Self::Normal) => Self::Normal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum LinkConfidence {
    Exact,
    Heuristic,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(rename = "Classification")]
struct RawClassification {
    data_rights: DataRights,
    sensitivity: Sensitivity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawClassification")]
pub struct Classification {
    data_rights: DataRights,
    sensitivity: Sensitivity,
}

impl TryFrom<RawClassification> for Classification {
    type Error = SpecError;

    fn try_from(raw: RawClassification) -> Result<Self, Self::Error> {
        let classification = Self::new(raw.data_rights, raw.sensitivity);
        if classification.sensitivity() != raw.sensitivity {
            return Err(SpecError::InvalidClassification);
        }
        Ok(classification)
    }
}

impl Classification {
    pub(crate) const fn from_axes(
        rights: Option<DataRights>,
        sensitivity: Option<Sensitivity>,
    ) -> Self {
        let rights = match rights {
            Some(rights) => rights,
            None => DataRights::OwnPrivate,
        };
        let sensitivity = match sensitivity {
            Some(sensitivity) => sensitivity,
            None => Sensitivity::Normal,
        };
        Self::new(rights, sensitivity)
    }

    #[must_use]
    pub fn resolve_layers(
        cli_rights: Option<DataRights>,
        cli_sensitivity: Option<Sensitivity>,
        repo_policy: Option<&ArchivePolicy>,
        user_policy: Option<&ArchivePolicy>,
        existing: Option<Self>,
    ) -> Self {
        let mut rights = cli_rights.max(existing.map(Self::data_rights));
        let mut sensitivity = cli_sensitivity.max(existing.map(Self::sensitivity));
        for policy in [repo_policy, user_policy].into_iter().flatten() {
            (rights, sensitivity) = policy.apply_to_axes(rights, sensitivity);
        }
        Self::from_axes(rights, sensitivity)
    }

    #[must_use]
    pub const fn new(data_rights: DataRights, sensitivity: Sensitivity) -> Self {
        let sensitivity = match data_rights.minimum_sensitivity() {
            Some(minimum) => sensitivity.ratchet(minimum),
            None => sensitivity,
        };
        Self {
            data_rights,
            sensitivity,
        }
    }

    #[must_use]
    pub const fn data_rights(self) -> DataRights {
        self.data_rights
    }

    #[must_use]
    pub const fn sensitivity(self) -> Sensitivity {
        self.sensitivity
    }

    #[must_use]
    pub const fn ratchet(self, incoming: Self) -> Self {
        let rights = self.data_rights.ratchet(incoming.data_rights);
        let sens = self.sensitivity.ratchet(incoming.sensitivity);
        Self::new(rights, sens)
    }

    #[must_use]
    pub const fn is_vault_only(self) -> bool {
        matches!(self.data_rights, DataRights::ClientNda)
            || matches!(self.sensitivity, Sensitivity::Secret)
    }

    /// Applies the classification veto to the export flag persisted on a manifest.
    #[must_use]
    pub const fn effective_allow_export(self, allow_export: bool) -> bool {
        allow_export && !self.is_vault_only()
    }
}

impl Default for Classification {
    fn default() -> Self {
        Self::from_axes(None, None)
    }
}
