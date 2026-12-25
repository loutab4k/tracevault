use std::collections::BTreeSet;

use tv_index::{SearchableCardRecord, SearchableCardSource};
use tv_spec::{CaseCard, CaseId, DataRights};

use crate::{ImproveError, ImproveFilter};

pub(crate) struct Cards<'a> {
    source: &'a dyn SearchableCardSource,
    rights: Option<&'a [DataRights]>,
    repo: Option<&'a str>,
    include_subagents: bool,
}

impl ImproveFilter {
    pub(crate) fn cards<'a>(
        &'a self,
        source: &'a dyn SearchableCardSource,
    ) -> Result<Cards<'a>, ImproveError> {
        self.validate()?;
        Ok(Cards {
            source,
            rights: self.allowed_rights.as_deref(),
            repo: self.repo_id.as_deref(),
            include_subagents: self.include_subagents,
        })
    }
}

fn missing_evidence() -> ImproveError {
    ImproveError::InsufficientEvidence("searchable case required".into())
}

impl Cards<'_> {
    fn decode(&self, record: &SearchableCardRecord) -> Result<CaseCard, ImproveError> {
        let card: CaseCard = serde_json::from_str(&record.card_json)
            .map_err(|_| ImproveError::EvalFailed("invalid indexed card JSON".into()))?;
        if card.case_id != record.case_id {
            return Err(ImproveError::EvalFailed(
                "indexed card case ID mismatch".into(),
            ));
        }
        if self.repo.is_some() && self.repo != card.repo_id.as_deref() {
            return Err(ImproveError::EvalFailed(
                "indexed card repository mismatch".into(),
            ));
        }
        Ok(card)
    }

    fn matching(
        &self,
        mut include: impl FnMut(&CaseId) -> bool,
    ) -> Result<Vec<CaseCard>, ImproveError> {
        self.source
            .list_searchable_cards(self.rights, self.repo)
            .map_err(|_| ImproveError::EvalFailed("cannot list searchable cards".into()))?
            .into_iter()
            .filter(|record| include(&record.case_id))
            .map(|record| self.decode(&record))
            .collect()
    }

    pub(crate) fn all(&self) -> Result<Vec<CaseCard>, ImproveError> {
        let cards = self.matching(|_| true)?;
        if self.include_subagents {
            Ok(cards)
        } else {
            Ok(cards
                .into_iter()
                .filter(|card| card.parent_session_id.is_none())
                .collect())
        }
    }

    pub(crate) fn evidence(&self, case_ids: &[CaseId]) -> Result<Vec<CaseCard>, ImproveError> {
        let mut ids = case_ids.iter().collect::<BTreeSet<_>>();
        // Always read via list_searchable_cards so all evidence is checked in a single snapshot.
        let mut cards = self.matching(|id| ids.remove(id))?;
        if !ids.is_empty()
            || (!self.include_subagents
                && cards.iter().any(|card| card.parent_session_id.is_some()))
        {
            return Err(missing_evidence());
        }
        cards.sort_unstable_by(|a, b| a.case_id.cmp(&b.case_id));
        Ok(cards)
    }
}
