pub use crate::sqlite::{configure_pragmas, init_schema};

pub const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    latest_revision INTEGER NOT NULL CHECK (latest_revision >= 1),
    latest_verified_revision INTEGER CHECK (latest_verified_revision BETWEEN 1 AND latest_revision),
    allow_export INTEGER NOT NULL DEFAULT 1 CHECK (allow_export IN (0, 1)),
    benchmark_candidate INTEGER NOT NULL DEFAULT 0 CHECK (benchmark_candidate IN (0, 1)),
    parent_session_id TEXT,
    data_rights TEXT NOT NULL CHECK (data_rights IN ('own_open', 'own_private', 'client_nda')),
    sensitivity TEXT NOT NULL CHECK (sensitivity IN ('normal', 'secret')),
    link_confidence TEXT NOT NULL CHECK (link_confidence IN ('exact', 'heuristic')),
    repo_id TEXT,
    outcome TEXT NOT NULL,
    title TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    card_json TEXT NOT NULL,
    error_tags_json TEXT NOT NULL,
    sanitized_excerpt TEXT NOT NULL,
    CHECK (data_rights != 'client_nda' OR sensitivity = 'secret')
);

CREATE TABLE IF NOT EXISTS revisions (
    case_id TEXT NOT NULL REFERENCES cases(case_id),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    data_rights TEXT NOT NULL CHECK (data_rights IN ('own_open', 'own_private', 'client_nda')),
    sensitivity TEXT NOT NULL CHECK (sensitivity IN ('normal', 'secret')),
    link_confidence TEXT NOT NULL CHECK (link_confidence IN ('exact', 'heuristic')),
    allow_export INTEGER NOT NULL DEFAULT 1 CHECK (allow_export IN (0, 1)),
    original_data_rights TEXT CHECK (original_data_rights IN ('own_open', 'own_private', 'client_nda')),
    original_sensitivity TEXT CHECK (original_sensitivity IN ('normal', 'secret')),
    state TEXT NOT NULL CHECK (state IN (
        'discovered', 'collected', 'sanitized', 'distilled', 'uploaded_primary',
        'restored_verified', 'replicated_secondary', 'cleanup_eligible',
        'quarantined', 'cleaned'
    )),
    snapshot_id TEXT,
    manifest_sha256 TEXT NOT NULL,
    verified_at TEXT,
    sanitized_objects_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    PRIMARY KEY (case_id, revision),
    CHECK (data_rights != 'client_nda' OR sensitivity = 'secret')
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    source TEXT NOT NULL,
    storage_kind TEXT NOT NULL,
    source_path TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    state TEXT NOT NULL CHECK (state IN (
        'discovered', 'collected', 'sanitized', 'distilled', 'uploaded_primary',
        'restored_verified', 'replicated_secondary', 'cleanup_eligible',
        'quarantined', 'cleaned'
    )),
    PRIMARY KEY (artifact_id, case_id, revision),
    FOREIGN KEY (case_id, revision) REFERENCES revisions(case_id, revision)
);

CREATE TABLE IF NOT EXISTS case_error_tags (
    tag TEXT NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    PRIMARY KEY (tag, case_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS case_fts_map (
    fts_rowid INTEGER PRIMARY KEY,
    case_id TEXT NOT NULL UNIQUE REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS pending_purges (
    generation INTEGER PRIMARY KEY AUTOINCREMENT
);

CREATE VIRTUAL TABLE IF NOT EXISTS cases_fts USING fts5(
    case_id UNINDEXED,
    title,
    goal,
    what_worked,
    dead_ends,
    error_tags,
    sanitized_excerpt,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS patterns (
    pattern_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_case_rev ON artifacts(case_id, revision);
CREATE INDEX IF NOT EXISTS idx_case_error_tags_case ON case_error_tags(case_id);
CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_cases_repo ON cases(repo_id);
CREATE INDEX IF NOT EXISTS idx_revisions_state ON revisions(state);
";

pub(crate) const POST_MIGRATE_INDEXES_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_cases_benchmark ON cases(benchmark_candidate) WHERE benchmark_candidate = 1;
";

pub(crate) const ADDED_COLUMNS: &[(&str, &str, &str)] = &[
    (
        "cases",
        "latest_verified_revision",
        "INTEGER CHECK (latest_verified_revision BETWEEN 1 AND latest_revision)",
    ),
    (
        "cases",
        "allow_export",
        "INTEGER NOT NULL DEFAULT 1 CHECK (allow_export IN (0, 1))",
    ),
    (
        "cases",
        "benchmark_candidate",
        "INTEGER NOT NULL DEFAULT 0 CHECK (benchmark_candidate IN (0, 1))",
    ),
    ("cases", "parent_session_id", "TEXT"),
    (
        "revisions",
        "allow_export",
        "INTEGER NOT NULL DEFAULT 1 CHECK (allow_export IN (0, 1))",
    ),
    (
        "revisions",
        "original_data_rights",
        "TEXT CHECK (original_data_rights IN ('own_open', 'own_private', 'client_nda'))",
    ),
    (
        "revisions",
        "original_sensitivity",
        "TEXT CHECK (original_sensitivity IN ('normal', 'secret'))",
    ),
];

pub(crate) const EFFECTIVE_POLICY: &str = "
    CASE WHEN c.data_rights = 'client_nda'
              OR MAX(h.data_rights = 'client_nda' OR h.original_data_rights = 'client_nda')
         THEN 'client_nda'
         WHEN c.data_rights = 'own_private'
              OR MAX(h.data_rights = 'own_private' OR h.original_data_rights = 'own_private')
         THEN 'own_private' ELSE c.data_rights END AS effective_rights,
    CASE WHEN c.sensitivity = 'secret'
              OR MAX(h.sensitivity = 'secret' OR h.original_sensitivity = 'secret'
                     OR h.data_rights = 'client_nda' OR h.original_data_rights = 'client_nda')
         THEN 'secret' ELSE c.sensitivity END AS effective_sensitivity,
    c.allow_export = 1 AND MIN(h.allow_export) = 1 AS exportable";

pub(crate) fn backfill_policy() -> String {
    format!(
        r"
UPDATE revisions SET
    original_data_rights = COALESCE(original_data_rights, data_rights),
    original_sensitivity = COALESCE(original_sensitivity, sensitivity);

WITH history AS MATERIALIZED (
    SELECT c.case_id, {EFFECTIVE_POLICY},
        MAX(h.revision) FILTER (WHERE h.state IN ('restored_verified', 'replicated_secondary',
            'cleanup_eligible', 'quarantined', 'cleaned')) AS verified
    FROM cases c JOIN revisions h USING (case_id) GROUP BY c.case_id
)
UPDATE cases AS c SET
    data_rights = h.effective_rights, sensitivity = h.effective_sensitivity,
    allow_export = h.exportable, latest_verified_revision = h.verified
FROM history AS h WHERE c.case_id = h.case_id;

UPDATE cases SET allow_export = 0, title = '[vault_only]', card_json = '{{}}',
    error_tags_json = '[]', sanitized_excerpt = '', parent_session_id = NULL
WHERE data_rights = 'client_nda' OR sensitivity = 'secret';

UPDATE revisions AS r SET data_rights = c.data_rights, sensitivity = c.sensitivity,
    allow_export = c.allow_export FROM cases AS c WHERE r.case_id = c.case_id;
"
    )
}

pub(crate) const LEGACY_TAGS: &str = r"
SELECT DISTINCT t.value AS tag, c.case_id FROM cases c, json_each(c.error_tags_json) t
WHERE c.sensitivity = 'normal' AND c.data_rights != 'client_nda' AND t.type = 'text';
";

pub(crate) const BACKFILL_FTS: &str = r"
DELETE FROM cases_fts;
INSERT INTO cases_fts(cases_fts) VALUES('rebuild');
DELETE FROM case_fts_map;
INSERT INTO case_fts_map(case_id)
SELECT case_id FROM cases WHERE data_rights != 'client_nda' AND sensitivity = 'normal';

INSERT INTO cases_fts(rowid, case_id, title, goal, what_worked, dead_ends, error_tags, sanitized_excerpt)
SELECT m.fts_rowid, c.case_id, c.title, json_extract(c.card_json, '$.goal'),
    (SELECT group_concat(value, char(10)) FROM json_each(c.card_json, '$.what_worked')),
    (SELECT group_concat(value, char(10)) FROM json_each(c.card_json, '$.dead_ends')),
    (SELECT group_concat(value, ' ') FROM json_each(c.error_tags_json)),
    c.sanitized_excerpt
FROM case_fts_map m JOIN cases c USING (case_id);
";
