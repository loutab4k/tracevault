use tv_index::SqliteIndex;
use tv_spec::{CaseCard, CaseId};

use crate::ImproveError;

fn decode_card(id: &CaseId, json: &str) -> Result<CaseCard, ImproveError> {
    let card: CaseCard = serde_json::from_str(json)
        .map_err(|_| ImproveError::EvalFailed("invalid indexed card JSON".into()))?;
    if &card.case_id != id {
        return Err(ImproveError::EvalFailed(
            "indexed card case ID mismatch".into(),
        ));
    }
    Ok(card)
}

pub(crate) fn read_card(index: &SqliteIndex, id: &CaseId) -> Result<CaseCard, ImproveError> {
    let json = index
        .get_searchable_card_json(id)
        .map_err(|_| ImproveError::EvalFailed("cannot read indexed card".into()))?
        .ok_or_else(|| ImproveError::InsufficientEvidence("searchable case required".into()))?;
    decode_card(id, &json)
}

pub(crate) fn searchable_cards(index: &SqliteIndex) -> Result<Vec<CaseCard>, ImproveError> {
    index
        .list_searchable_cards_json()
        .map_err(|_| ImproveError::EvalFailed("cannot list searchable cards".into()))?
        .into_iter()
        .map(|(id, json)| decode_card(&id, &json))
        .collect()
}
