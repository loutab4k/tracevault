pub mod engine;
pub mod entropy;
mod prefilter;
mod replacement;
mod values;

use std::collections::BTreeMap;

use thiserror::Error;
use tv_spec::{Classification, Sensitivity};

pub use engine::RedactionEngine;

#[derive(Debug, Error)]
pub enum RedactionError {
    #[error("invalid custom redaction pattern: {0}")]
    InvalidPattern(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RedactionOutcome {
    pub text: String,
    pub counts: BTreeMap<String, usize>,
    pub escalated_secret: bool,
}

impl RedactionOutcome {
    #[must_use]
    pub const fn resolve_classification(&self, current: Classification) -> Classification {
        if self.escalated_secret {
            current.ratchet(Classification::new(
                current.data_rights(),
                Sensitivity::Secret,
            ))
        } else {
            current
        }
    }
}

pub trait Redactor: Send + Sync {
    fn redact(&self, input: &str) -> RedactionOutcome;
}
