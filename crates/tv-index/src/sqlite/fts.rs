use std::collections::HashSet;

use rusqlite::{OptionalExtension, Transaction, params, params_from_iter, types::Value};
use tv_spec::{CaseId, RevisionNumber};

use super::reader::SEARCHABLE;
use super::{ReadOnlySqliteIndex, str_to_link_conf};
use crate::{DistilledRevisionWrite, IndexError, SearchHit, SearchQuery};

fn build_fts_match_expr(raw: &str) -> Option<String> {
    let mut expr = String::new();
    let mut seen = HashSet::new();
    for term in raw
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|s| !s.is_empty() && seen.insert(*s))
    {
        if !expr.is_empty() {
            expr.push_str(" AND ");
        }
        expr.push('"');
        for ch in term.chars() {
            if ch == '"' {
                expr.push('"');
            }
            expr.push(ch);
        }
        expr.push('"');
    }
    if expr.is_empty() && !raw.trim().is_empty() {
        expr.push_str("\"\"");
    }
    (!expr.is_empty()).then_some(expr)
}

pub(super) fn remove_search_data(tx: &Transaction<'_>, case_id: &CaseId) -> Result<(), IndexError> {
    let id = case_id.as_str();
    let rowid: Option<i64> = tx
        .query_row(
            "DELETE FROM case_fts_map WHERE case_id = ?1 RETURNING fts_rowid",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(rowid) = rowid {
        tx.execute("DELETE FROM cases_fts WHERE rowid = ?1", [rowid])?;
    }
    tx.execute("DELETE FROM case_error_tags WHERE case_id = ?1", [id])?;
    Ok(())
}

pub(super) fn insert_search_data(
    tx: &Transaction<'_>,
    write: &DistilledRevisionWrite,
) -> Result<(), IndexError> {
    let id = write.manifest.case_id().as_str();
    let card = &write.card;
    let rowid: i64 = tx.query_row(
        "INSERT INTO case_fts_map (case_id) VALUES (?1) RETURNING fts_rowid",
        [id],
        |row| row.get(0),
    )?;
    tx.execute(
        "INSERT INTO cases_fts (rowid, case_id, title, goal, what_worked, dead_ends,
                               error_tags, sanitized_excerpt)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            rowid,
            id,
            card.title,
            card.goal,
            card.what_worked.join("\n"),
            card.dead_ends.join("\n"),
            card.error_tags.join(" "),
            write.sanitized_excerpt
        ],
    )?;
    let mut tags = tx.prepare(
        "INSERT INTO case_error_tags(tag, case_id) VALUES (?1, ?2)
         ON CONFLICT(tag, case_id) DO NOTHING",
    )?;
    for tag in &card.error_tags {
        tags.execute([tag.as_str(), id])?;
    }
    Ok(())
}

fn search_statement(query: &SearchQuery) -> (String, Vec<Value>) {
    let mut values = Vec::new();
    let (snippet, source, order) = if let Some(expr) = build_fts_match_expr(&query.query) {
        values.push(Value::Text(expr));
        (
            "snippet(cases_fts, -1, '[', ']', '...', 16)",
            "cases_fts JOIN cases c ON c.case_id = cases_fts.case_id WHERE cases_fts MATCH ? AND",
            "bm25(cases_fts), ",
        )
    } else {
        ("substr(c.sanitized_excerpt, 1, 160)", "cases c WHERE", "")
    };
    let mut sql = format!(
        "SELECT c.case_id, c.latest_revision, c.title, c.repo_id, c.outcome,
                c.link_confidence, c.error_tags_json, {snippet}, c.updated_at
         FROM {source} {SEARCHABLE}"
    );
    for (field, clause) in [
        (&query.repo_id, " AND c.repo_id = ?"),
        (&query.outcome, " AND c.outcome = ?"),
        (
            &query.error_tag,
            " AND c.case_id IN (SELECT case_id FROM case_error_tags WHERE tag = ?)",
        ),
        (&query.date_from, " AND c.updated_at >= ?"),
        (&query.date_to, " AND c.updated_at <= ?"),
    ] {
        if let Some(value) = field.as_ref().filter(|s| !s.is_empty()) {
            sql.push_str(clause);
            values.push(Value::Text(value.clone()));
        }
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(order);
    sql.push_str("c.updated_at DESC, c.case_id ASC LIMIT ? OFFSET ?");
    values.push(Value::Integer(i64::from(query.limit.clamp(1, 100))));
    values.push(Value::Integer(i64::from(query.offset)));
    (sql, values)
}

impl ReadOnlySqliteIndex {
    pub(super) fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError> {
        let (sql, values) = search_statement(query);
        self.lock_conn()?
            .prepare(&sql)?
            .query_and_then(params_from_iter(values), |row| {
                Ok(SearchHit {
                    case_id: CaseId::parse(row.get::<_, String>(0)?)?,
                    revision: RevisionNumber::new(row.get(1)?)?,
                    title: row.get(2)?,
                    repo_id: row.get(3)?,
                    outcome: row.get(4)?,
                    link_confidence: str_to_link_conf(&row.get::<_, String>(5)?)?,
                    error_tags: serde_json::from_str(&row.get::<_, String>(6)?)?,
                    snippet: row.get(7)?,
                    updated_at: row.get(8)?,
                })
            })?
            .collect()
    }
}
