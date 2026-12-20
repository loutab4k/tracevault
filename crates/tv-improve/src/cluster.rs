use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use tv_index::SearchableCardSource;
use tv_spec::CaseCard;

use crate::{FailureCluster, ImproveError, ImproveFilter};

pub(crate) fn tags(card: &CaseCard) -> BTreeSet<&str> {
    card.error_tags
        .iter()
        .map(|tag| tag.trim())
        .filter(|tag| !tag.is_empty())
        .collect()
}

pub(crate) fn groups(cards: &[CaseCard], min_cases: usize) -> BTreeMap<&str, Vec<&CaseCard>> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for card in cards {
        for tag in tags(card) {
            groups.entry(tag).or_default().push(card);
        }
    }
    groups.retain(|_, group| group.len() >= min_cases);
    groups
}

pub(crate) fn repo(card: &CaseCard) -> Option<&str> {
    card.repo_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn examples<'a>(values: impl Iterator<Item = &'a str>, fallback: &str) -> String {
    let distinct = values.filter(|s| !s.is_empty()).collect::<BTreeSet<_>>();
    if distinct.is_empty() {
        return fallback.into();
    }
    let mut items = distinct
        .iter()
        .take(3)
        .map(|s| s.chars().take(80).collect::<String>())
        .collect::<Vec<_>>();
    if distinct.len() > items.len() {
        items.push(format!("+{} more", distinct.len() - items.len()));
    }
    items.join(", ")
}

pub(crate) fn summary(cards: &[&CaseCard]) -> String {
    let repos = examples(cards.iter().filter_map(|card| repo(card)), "shared");
    let outcomes = examples(cards.iter().map(|card| card.outcome.trim()), "unknown");
    let count = cards.len();
    let noun = if count == 1 { "case" } else { "cases" };
    format!("{count} {noun}. Repos: {repos}. Outcomes: {outcomes}.")
}

/// Groups only eligible cards, applying the minimum count after filtering.
pub fn cluster_failures(
    source: &dyn SearchableCardSource,
    min_cases: usize,
    filter: &ImproveFilter,
) -> Result<Vec<FailureCluster>, ImproveError> {
    let scope = filter.cards(source)?;
    if min_cases == 0 {
        return Err(ImproveError::InsufficientEvidence(
            "min_cases must be positive".into(),
        ));
    }
    let cards = scope.all()?;
    let mut clusters = Vec::new();
    for (tag, group) in groups(&cards, min_cases) {
        let mut case_ids = group
            .iter()
            .map(|card| card.case_id.clone())
            .collect::<Vec<_>>();
        case_ids.sort_unstable();
        clusters.push(FailureCluster {
            error_tag: tag.into(),
            case_ids,
            summary: summary(&group),
        });
    }
    clusters.sort_by_key(|cluster| Reverse(cluster.case_ids.len()));
    Ok(clusters)
}
