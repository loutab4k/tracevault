use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tv_index::SearchableCardSource;

use crate::cluster::{groups, tags};
use crate::{ImproveError, ImproveFilter};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldoutConfig {
    pub holdout_ratio_pct: u8,
    pub min_cases_per_cluster: usize,
}

impl Default for HoldoutConfig {
    fn default() -> Self {
        Self {
            holdout_ratio_pct: 20,
            min_cases_per_cluster: 2,
        }
    }
}

impl HoldoutConfig {
    pub fn validate(&self) -> Result<(), ImproveError> {
        if !(1..=50).contains(&self.holdout_ratio_pct) {
            return Err(ImproveError::EvalFailed(
                "holdout_ratio_pct must be in 1..=50".into(),
            ));
        }
        if self.min_cases_per_cluster == 0 {
            return Err(ImproveError::EvalFailed(
                "min_cases_per_cluster must be positive".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldoutReport {
    pub total_searchable_cases: usize,
    pub train_cases: usize,
    pub holdout_cases: usize,
    pub train_clusters: usize,
    pub holdout_covered_cases: usize,
    pub holdout_total_tagged_cases: usize,
    pub coverage_bps: u32,
    pub matched_tags: Vec<String>,
    pub uncovered_holdout_tags: Vec<String>,
}

/// Evaluates all searchable cards, including private cases. Use [`evaluate_holdout_filtered`] to restrict the scope.
pub fn evaluate_holdout(
    source: &dyn SearchableCardSource,
    config: &HoldoutConfig,
) -> Result<HoldoutReport, ImproveError> {
    evaluate_holdout_filtered(source, config, &ImproveFilter::default())
}

/// Splits only the cases admitted by the filter into training and holdout sets.
pub fn evaluate_holdout_filtered(
    source: &dyn SearchableCardSource,
    config: &HoldoutConfig,
    filter: &ImproveFilter,
) -> Result<HoldoutReport, ImproveError> {
    let scope = filter.cards(source)?;
    config.validate()?;
    let (holdout, train): (Vec<_>, Vec<_>) = scope.all()?.into_iter().partition(|card| {
        let digest = Sha256::digest(card.case_id.as_str().as_bytes());
        let bucket = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]) % 100;
        bucket < u64::from(config.holdout_ratio_pct)
    });
    let clusters = groups(&train, config.min_cases_per_cluster);
    let mut matched = BTreeSet::new();
    let mut uncovered = BTreeSet::new();
    let mut tagged = 0;
    let mut covered = 0;
    for card in &holdout {
        let case_tags = tags(card);
        if case_tags.is_empty() {
            continue;
        }
        tagged += 1;
        let mut hit = false;
        for tag in case_tags {
            if clusters.contains_key(tag) {
                matched.insert(tag);
                hit = true;
            } else {
                uncovered.insert(tag);
            }
        }
        covered += usize::from(hit);
    }
    let bps = (covered * 10_000).checked_div(tagged).unwrap_or_default();
    Ok(HoldoutReport {
        total_searchable_cases: train.len() + holdout.len(),
        train_cases: train.len(),
        holdout_cases: holdout.len(),
        train_clusters: clusters.len(),
        holdout_covered_cases: covered,
        holdout_total_tagged_cases: tagged,
        coverage_bps: u32::try_from(bps)
            .map_err(|_| ImproveError::EvalFailed("coverage overflow".into()))?,
        matched_tags: matched.into_iter().map(str::to_owned).collect(),
        uncovered_holdout_tags: uncovered.into_iter().map(str::to_owned).collect(),
    })
}
