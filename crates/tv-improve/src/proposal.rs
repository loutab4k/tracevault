use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use sha2::{Digest, Sha256};
use tv_index::SearchableCardSource;
use tv_spec::CaseCard;

use crate::cluster::{repo, summary, tags};
use crate::{FailureCluster, FixLadderLevel, ImproveError, ImproveFilter, ProposalDraft};

fn ladder(tag: &str) -> FixLadderLevel {
    let tag = tag.to_ascii_lowercase();
    let contains = |keywords: &[&str]| keywords.iter().any(|key| tag.contains(key));
    if contains(&[
        "lint", "format", "type", "test", "compile", "clippy", "build",
    ]) {
        FixLadderLevel::TestLinterHook
    } else if contains(&[
        "tls",
        "tuf",
        "tool",
        "dependency",
        "timeout",
        "network",
        "install",
        "permission",
    ]) || tag
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|s| s == "cli")
    {
        FixLadderLevel::ToolOrCliGuard
    } else if contains(&["schema", "migration", "config", "repo", "sql", "db"]) {
        FixLadderLevel::ProjectRule
    } else if contains(&["secret", "security", "policy", "nda", "auth", "redact"]) {
        FixLadderLevel::SharedPolicy
    } else {
        FixLadderLevel::PromptHint
    }
}

fn change(level: FixLadderLevel) -> &'static str {
    match level {
        FixLadderLevel::TestLinterHook => {
            "Add a regression test or lint check that reproduces the failure."
        }
        FixLadderLevel::ToolOrCliGuard => {
            "Check the failing prerequisite before invoking the tool and report how to correct it."
        }
        FixLadderLevel::ProjectRule => {
            "Document the verified constraint in the affected repository's rules."
        }
        FixLadderLevel::SharedPolicy => {
            "Review the affected access or handling rule across projects and propose a shared policy update."
        }
        FixLadderLevel::PromptHint => {
            "Add a short prompt hint describing the trigger and the verified workaround."
        }
    }
}

fn target(cards: &[CaseCard]) -> String {
    let mut counts = BTreeMap::<_, usize>::new();
    for name in cards.iter().filter_map(repo) {
        *counts.entry(name).or_default() += 1;
    }
    counts
        .into_iter()
        .min_by_key(|&(name, count)| (Reverse(count), name))
        .map_or_else(|| "shared".into(), |(name, _)| name.into())
}

fn proposal_id(tag: &str, cards: &[CaseCard]) -> String {
    let mut slug = tag
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    slug.truncate(96);
    let slug = slug.trim_end_matches('-');
    let slug = if slug.is_empty() { "tag" } else { slug };
    let mut hash = Sha256::new();
    hash.update(tag.as_bytes());
    for card in cards {
        hash.update(b"\0");
        hash.update(card.case_id.as_str().as_bytes());
    }
    let bytes = hash.finalize();
    let suffix = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    format!("prop-{slug}-{suffix:08x}")
}

fn code(text: &str) -> String {
    let value = text.replace(['\n', '\r'], " ");
    if !value.contains('`') {
        return format!("`{value}`");
    }
    let fence = "`".repeat(
        value
            .split(|c| c != '`')
            .map(str::len)
            .max()
            .unwrap_or_default()
            + 1,
    );
    format!("{fence} {value} {fence}")
}

fn list<'a>(values: impl Iterator<Item = &'a String>) -> String {
    let entries = values
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>();
    if entries.is_empty() {
        return "- None recorded.\n".into();
    }
    let mut text = String::new();
    for entry in entries {
        let _ = writeln!(text, "- {}", code(entry));
    }
    text
}

fn markdown(
    id: &str,
    tag: &str,
    level: FixLadderLevel,
    target_repo: &str,
    cards: &[CaseCard],
) -> String {
    let title = code(tag);
    let repo = code(target_repo);
    let evidence = cards
        .iter()
        .map(|card| format!("- `{}`", card.case_id))
        .collect::<Vec<_>>()
        .join("\n");
    let observed = code(&summary(&cards.iter().collect::<Vec<_>>()));
    let proposed = change(level);
    let worked = list(cards.iter().flat_map(|c| &c.what_worked));
    let dead = list(cards.iter().flat_map(|c| &c.dead_ends));
    let commands = list(cards.iter().flat_map(|c| &c.verification_commands));
    format!(
        "# Fix Ladder proposal for {title}

**Manual Review Required (Never Auto-Applied)**

- Proposal ID: `{id}`
- Fix Ladder level: `{level:?}`
- Target repo: {repo}

## Evidence case IDs

{evidence}

## Observed summary

{observed}

## Root Cause

Confirm the cause of {title} against the evidence before changing the repository.

## Proposed Change

{proposed}

## What worked

{worked}
## Dead ends

{dead}
## Verification Plan

Reproduce the trigger, check a held-out case, then run regression checks.
Review the recorded commands before running any of them.

### Verification commands

{commands}"
    )
}

/// Rechecks every evidence ID under the current scope before rendering the proposal.
pub fn draft_proposal(
    source: &dyn SearchableCardSource,
    cluster: &FailureCluster,
    filter: &ImproveFilter,
) -> Result<ProposalDraft, ImproveError> {
    let scope = filter.cards(source)?;
    let tag = cluster.error_tag.trim();
    if tag.is_empty() || cluster.case_ids.is_empty() {
        return Err(ImproveError::InsufficientEvidence(
            "expected a tag and evidence".into(),
        ));
    }
    let cards = scope.evidence(&cluster.case_ids)?;
    if cards.iter().any(|card| !tags(card).contains(tag)) {
        return Err(ImproveError::InsufficientEvidence(
            "evidence does not support the selected tag".into(),
        ));
    }
    let proposal_id = proposal_id(tag, &cards);
    let fix_ladder_level = ladder(tag);
    let target_repo = target(&cards);
    let markdown = markdown(&proposal_id, tag, fix_ladder_level, &target_repo, &cards);
    Ok(ProposalDraft {
        proposal_id,
        error_tag: tag.into(),
        fix_ladder_level,
        target_repo,
        markdown,
    })
}
