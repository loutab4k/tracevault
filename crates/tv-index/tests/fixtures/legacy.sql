CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    latest_revision INTEGER NOT NULL CHECK (latest_revision >= 1),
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

CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_cases_repo ON cases(repo_id);
CREATE INDEX IF NOT EXISTS idx_revisions_state ON revisions(state);
