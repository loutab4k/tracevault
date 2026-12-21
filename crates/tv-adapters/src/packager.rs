use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use tv_redact::Redactor;
use tv_spec::{
    ArchivePolicy, CaseCard, CaseManifest, CaseManifestInit, CaseSignals, Classification,
    DataRights, EventSpan, EventType, HexDigest64, ManifestArtifactEntry, OTF_SCHEMA_VERSION,
    ProjectMetadata, ProvenanceMetadata, RevisionNumber, SafeRelPath, Sensitivity,
};

mod encode;
mod exclusions;
mod publish;

use encode::{FileBuffer, check_size, pretty_json};
use exclusions::{ExcludedPaths, is_tool_event};

pub fn validate_exclude_patterns(patterns: &[String]) -> Result<(), AdapterError> {
    exclusions::validate_exclude_patterns(patterns)
}

use publish::write_staged_files_atomically;

use crate::blobs::{BLOB_THRESHOLD_BYTES, PREVIEW_EDGE_CHARS, offload_event_content};
use crate::distiller::{CardDistiller, DeterministicCardDistiller, DistillInput};
use crate::hash::{blake3_digest, sha256_digest, sha256_hex_string};
use crate::linker::LinkedCase;
use crate::{AdapterError, RawAdapterEvent, SourceSession};

#[derive(Debug, Clone)]
pub struct StageOptions<'a> {
    pub staging_root: &'a Path,
    pub revision: RevisionNumber,
    pub repo_policy: Option<&'a ArchivePolicy>,
    pub user_policy: Option<&'a ArchivePolicy>,
    pub cli_data_rights: Option<DataRights>,
    pub cli_sensitivity: Option<Sensitivity>,
    pub existing_classification: Option<Classification>,
    pub existing_allow_export: Option<bool>,
    pub home_rules_sha: Option<String>,
    pub dotfiles_sha: Option<String>,
    pub refuse_existing_stage_dir: bool,
}

impl<'a> StageOptions<'a> {
    #[must_use]
    pub const fn new(staging_root: &'a Path, revision: RevisionNumber) -> Self {
        Self {
            staging_root,
            revision,
            repo_policy: None,
            user_policy: None,
            cli_data_rights: None,
            cli_sensitivity: None,
            existing_classification: None,
            existing_allow_export: None,
            home_rules_sha: None,
            dotfiles_sha: None,
            refuse_existing_stage_dir: true,
        }
    }

    fn resolve_policy(&self, secret: bool) -> (Classification, bool) {
        let resolved = Classification::resolve_layers(
            self.cli_data_rights,
            self.cli_sensitivity,
            self.repo_policy,
            self.user_policy,
            self.existing_classification,
        );
        let classification = if secret {
            Classification::new(resolved.data_rights(), Sensitivity::Secret)
        } else {
            resolved
        };
        let repo_export = self
            .repo_policy
            .and_then(ArchivePolicy::explicit_allow_export);
        let user_export = self
            .user_policy
            .and_then(ArchivePolicy::explicit_allow_export);
        let no_veto = repo_export != Some(false)
            && user_export != Some(false)
            && self.existing_allow_export != Some(false);
        let allow_export = classification.effective_allow_export(no_veto);
        (classification, allow_export)
    }
}

#[derive(Debug, Clone)]
pub struct StagedCase {
    pub stage_dir: PathBuf,
    pub manifest: CaseManifest,
    pub card: CaseCard,
    pub events: Vec<EventSpan>,
    pub blobs: BTreeMap<HexDigest64, Bytes>,
    pub redaction_counts: BTreeMap<String, usize>,
    pub files_content: BTreeMap<SafeRelPath, Bytes>,
}

struct Redactions<'a> {
    redactor: &'a dyn Redactor,
    counts: BTreeMap<String, usize>,
    secret: bool,
}

impl Redactions<'_> {
    fn text(&mut self, value: &str) -> String {
        let redacted = self.redactor.redact(value);
        for (kind, count) in redacted.counts {
            *self.counts.entry(kind).or_default() += count;
        }
        self.secret |= redacted.escalated_secret;
        redacted.text
    }

    fn excluded(&mut self) -> String {
        self.secret = true;
        *self.counts.entry("EXCLUDED_PATH".to_owned()).or_default() += 1;
        "[REDACTED:EXCLUDED_PATH]".to_owned()
    }
}

struct OrderedEvent<'a> {
    raw: &'a RawAdapterEvent,
    nanos: Option<i64>,
    excluded: bool,
}

fn collect_ordered_events<'a>(
    sessions: &'a [SourceSession],
    exclusions: &ExcludedPaths,
) -> Vec<OrderedEvent<'a>> {
    let mut flat = Vec::new();
    for session in sessions {
        let excluded = exclusions.event_ids(session);
        let start = flat.len();
        let mut last_seen = None;
        for raw in &session.events {
            let at = DateTime::parse_from_rfc3339(&raw.ts)
                .ok()
                .and_then(|dt| dt.with_timezone(&Utc).timestamp_nanos_opt());
            let first_dated = last_seen.is_none() && at.is_some();
            last_seen = at.or(last_seen);
            flat.push(OrderedEvent {
                raw,
                nanos: last_seen,
                excluded: !excluded.is_empty()
                    && is_tool_event(raw)
                    && (excluded.contains(raw.span_id.as_str())
                        || raw
                            .parent_span_id
                            .as_deref()
                            .is_some_and(|id| excluded.contains(id))),
            });
            if first_dated && flat.len() > start + 1 {
                let group = &mut flat[start..];
                group.rotate_right(1);
                for leading in &mut group[1..] {
                    leading.nanos = at;
                }
            }
        }
    }
    flat.sort_by_key(|event| (event.nanos.is_none(), event.nanos));
    flat
}

struct RedactedEvents {
    jsonl: Bytes,
    events: Vec<EventSpan>,
    blobs: BTreeMap<HexDigest64, Bytes>,
}

fn redact_and_offload_events(
    linked: &LinkedCase,
    redactions: &mut Redactions<'_>,
    exclusions: &ExcludedPaths,
) -> Result<RedactedEvents, AdapterError> {
    let ordered = collect_ordered_events(&linked.sessions, exclusions);
    let mut events = Vec::with_capacity(ordered.len());
    let mut jsonl = FileBuffer::new();
    let mut blobs = BTreeMap::new();

    for (idx, event) in ordered.into_iter().enumerate() {
        let raw = event.raw;
        let (content, reasoning) = if event.excluded {
            (redactions.excluded(), None)
        } else {
            (
                redactions.text(&raw.raw_content),
                raw.reasoning.as_deref().map(|r| redactions.text(r)),
            )
        };
        check_size("redacted event content", content.len())?;
        let seq =
            NonZeroU64::new(u64::try_from(idx + 1).unwrap_or(u64::MAX)).unwrap_or(NonZeroU64::MIN);
        let span = EventSpan {
            case_id: linked.case_id.clone(),
            seq,
            span_id: raw.span_id.clone(),
            parent_span_id: raw.parent_span_id.clone(),
            ts: raw.ts.clone(),
            source: raw.source.clone(),
            actor: raw.actor,
            event_type: raw.event_type,
            tool_name: raw.tool_name.as_deref().map(|name| redactions.text(name)),
            exit_code: raw.exit_code,
            tokens: raw.tokens,
            duration_ms: raw.duration_ms,
            content,
            blob_ref: None,
            reasoning,
        };

        let offloaded = offload_event_content(span, BLOB_THRESHOLD_BYTES, PREVIEW_EDGE_CHARS)?;
        if let (Some(digest), Some(blob_bytes)) = (offloaded.blob_sha256, offloaded.blob_bytes) {
            blobs.insert(digest, blob_bytes);
        }
        jsonl.event(&offloaded.event)?;
        events.push(offloaded.event);
    }

    Ok(RedactedEvents {
        events,
        blobs,
        jsonl: jsonl.finish(),
    })
}

fn build_project_and_provenance(
    sessions: &[SourceSession],
    redactions: &mut Redactions<'_>,
    opts: &StageOptions<'_>,
) -> (ProjectMetadata, ProvenanceMetadata) {
    let repo_id = sessions
        .iter()
        .rev()
        .find_map(|s| s.repo_id.as_deref())
        .map(str::to_owned)
        .or_else(|| {
            sessions
                .iter()
                .rev()
                .find_map(|s| s.cwd.as_deref().and_then(crate::infer_repo_id_from_cwd))
        })
        .map(|r| redactions.text(&r));
    let parent_session_id = sessions
        .first()
        .and_then(|s| s.parent_session_id.as_deref())
        .map(|p| redactions.text(p));
    let cwd_hash = sessions.iter().find_map(|s| s.cwd.as_ref()).map(|p| {
        let normalized = p.to_string_lossy();
        format!("sha256:{}", sha256_hex_string(normalized.as_bytes()))
    });

    let branch = sessions
        .iter()
        .find_map(|s| s.branch.as_deref())
        .map(|b| redactions.text(b));
    let base_commit = sessions
        .iter()
        .find_map(|s| s.base_commit.as_deref())
        .map(|s| redactions.text(s));
    let final_commit = sessions
        .iter()
        .find_map(|s| s.final_commit.as_deref())
        .map(|s| redactions.text(s));

    let mut clients = Vec::new();
    let mut models = Vec::new();
    for s in sessions {
        if !clients.contains(&s.source) {
            clients.push(s.source.clone());
        }
        for m in &s.models {
            let model = redactions.text(m);
            if !models.contains(&model) {
                models.push(model);
            }
        }
    }

    (
        ProjectMetadata {
            repo_id,
            cwd_hash,
            branch,
            base_commit,
            final_commit,
        },
        ProvenanceMetadata {
            clients,
            models: Some(models),
            home_rules_sha: opts.home_rules_sha.as_deref().map(|s| redactions.text(s)),
            dotfiles_sha: opts.dotfiles_sha.as_deref().map(|s| redactions.text(s)),
            parent_session_id,
        },
    )
}

fn assemble_staged_files(
    sessions: &[SourceSession],
    jsonl: Bytes,
    blobs: &BTreeMap<HexDigest64, Bytes>,
    card: &CaseCard,
) -> Result<(BTreeMap<SafeRelPath, Bytes>, Vec<ManifestArtifactEntry>), AdapterError> {
    let mut files_content: BTreeMap<SafeRelPath, Bytes> = BTreeMap::new();
    let mut artifacts = Vec::with_capacity(sessions.len());

    for session in sessions {
        let raw = &session.raw_artifact;
        let rel = SafeRelPath::parse(format!("raw/{}", raw.raw_filename.as_str()))?;
        if files_content.contains_key(&rel) {
            return Err(AdapterError::MalformedRecord(format!(
                "duplicate raw artifact filename: {}",
                rel.as_str()
            )));
        }
        files_content.insert(rel, raw.raw_bytes.clone());
        artifacts.push(ManifestArtifactEntry {
            artifact_id: raw.artifact_id.clone(),
            source: raw.source.clone(),
            storage_kind: raw.storage_kind.clone(),
            source_path: raw.source_path.to_string_lossy().into_owned(),
            raw_sha256: raw.raw_sha256.clone(),
            size_bytes: u64::try_from(raw.raw_bytes.len()).unwrap_or(u64::MAX),
        });
    }

    files_content.insert(SafeRelPath::parse("sanitized/events.jsonl")?, jsonl);

    for (digest, blob_bytes) in blobs {
        let rel = SafeRelPath::parse(format!("sanitized/blobs/{digest}.txt"))?;
        files_content.insert(rel, blob_bytes.clone());
    }

    files_content.insert(
        SafeRelPath::parse("distilled/card.json")?,
        pretty_json(card)?,
    );

    Ok((files_content, artifacts))
}

pub fn stage_case(
    linked: &LinkedCase,
    redactor: &dyn Redactor,
    distiller: Option<&dyn CardDistiller>,
    opts: &StageOptions<'_>,
) -> Result<StagedCase, AdapterError> {
    if linked.sessions.is_empty() {
        return Err(AdapterError::MalformedRecord(
            "cannot stage empty linked case".to_owned(),
        ));
    }
    let primary = &linked.sessions[0];
    let exclusions = ExcludedPaths::compile(opts)?;
    exclusions.check_cwds(&linked.sessions)?;
    for session in &linked.sessions {
        check_size("raw artifact", session.raw_artifact.raw_bytes.len())?;
    }

    let mut redactions = Redactions {
        redactor,
        counts: BTreeMap::new(),
        secret: false,
    };
    let RedactedEvents {
        events,
        blobs,
        jsonl,
    } = redact_and_offload_events(linked, &mut redactions, &exclusions)?;
    let (project, provenance) =
        build_project_and_provenance(&linked.sessions, &mut redactions, opts);
    let redacted_title = redactions.text(&primary.title);
    let outcome = redactions.text(&primary.outcome);

    let default_distiller = DeterministicCardDistiller;
    let card_distiller = distiller.unwrap_or(&default_distiller);
    let models_slice = provenance.models.as_deref().unwrap_or(&[]);
    let card = card_distiller.distill(&DistillInput {
        case_id: &linked.case_id,
        title: &redacted_title,
        repo_id: project.repo_id.as_deref(),
        parent_session_id: provenance.parent_session_id.as_deref(),
        outcome: &outcome,
        models: models_slice,
        events: &events,
    });

    let (final_class, allow_export) = opts.resolve_policy(redactions.secret);
    let (files_content, artifacts) = assemble_staged_files(&linked.sessions, jsonl, &blobs, &card)?;

    let mut files_sha256 = BTreeMap::new();
    let mut files_blake3 = BTreeMap::new();
    for (rel, content) in &files_content {
        files_sha256.insert(rel.clone(), sha256_digest(content)?);
        files_blake3.insert(rel.clone(), blake3_digest(content)?);
    }

    let verification_ran = !card.verification_commands.is_empty();
    let has_errors = events
        .iter()
        .any(|e| e.event_type == EventType::Error || e.exit_code.is_some_and(|c| c != 0));
    let signals = CaseSignals {
        outcome,
        verification_ran,
        tests_passed: verification_ran && !has_errors,
        human_corrections: 0,
        benchmark_candidate: false,
    };

    let manifest = CaseManifest::new(CaseManifestInit {
        schema_version: OTF_SCHEMA_VERSION.to_owned(),
        case_id: linked.case_id.clone(),
        revision: opts.revision,
        data_rights: final_class.data_rights(),
        sensitivity: final_class.sensitivity(),
        allow_export,
        link_confidence: linked.link_confidence,
        project,
        provenance,
        signals,
        artifacts,
        files_sha256,
        files_blake3,
    })?;

    let manifest_json = pretty_json(&manifest)?;
    let stage_dir = write_staged_files_atomically(
        opts.staging_root,
        linked.case_id.as_str(),
        opts.revision,
        &files_content,
        &manifest_json,
        opts.refuse_existing_stage_dir,
    )?;

    Ok(StagedCase {
        stage_dir,
        manifest,
        card,
        events,
        blobs,
        redaction_counts: redactions.counts,
        files_content,
    })
}
