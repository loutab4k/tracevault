use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::SpecError;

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
pub enum DataRights {
    OwnOpen,
    #[default]
    OwnPrivate,
    ClientNda,
}

impl DataRights {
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
        if matches!(raw.data_rights, DataRights::ClientNda)
            && !matches!(raw.sensitivity, Sensitivity::Secret)
        {
            return Err(SpecError::InvalidClassification);
        }
        Ok(Self::new(raw.data_rights, raw.sensitivity))
    }
}

impl Classification {
    #[must_use]
    pub const fn new(data_rights: DataRights, sensitivity: Sensitivity) -> Self {
        let enforced_sensitivity = if matches!(data_rights, DataRights::ClientNda) {
            Sensitivity::Secret
        } else {
            sensitivity
        };
        Self {
            data_rights,
            sensitivity: enforced_sensitivity,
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
}

impl Default for Classification {
    fn default() -> Self {
        Self::new(DataRights::OwnPrivate, Sensitivity::Normal)
    }
}
