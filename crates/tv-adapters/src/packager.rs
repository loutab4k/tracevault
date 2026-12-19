use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::num::NonZeroU64;
use std::path::{Component, Path, PathBuf};

use bytes::Bytes;
use tv_redact::Redactor;
use tv_spec::{
    ArchivePolicy, CaseCard, CaseManifest, CaseManifestInit, CaseSignals, Classification,
    DataRights, EventSpan, EventType, HexDigest64, ManifestArtifactEntry, OTF_SCHEMA_VERSION,
    ProjectMetadata, ProvenanceMetadata, RevisionNumber, SafeRelPath, Sensitivity,
};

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
    pub home_rules_sha: Option<String>,
    pub dotfiles_sha: Option<String>,
    pub refuse_existing_stage_dir: bool,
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

fn ensure_dir_0700_stepwise(base: &Path, rel: &Path) -> Result<PathBuf, AdapterError> {
    let mut cur = base.to_path_buf();
    if let Ok(meta) = fs::symlink_metadata(&cur) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AdapterError::SourceIo(format!(
                "staging base is not a non-symlink directory: {}",
                cur.display()
            )));
        }
    } else {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&cur)
            .map_err(|e| AdapterError::SourceIo(format!("create staging root failed: {e}")))?;
    }

    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err(AdapterError::SourceIo(
                "invalid non-normal component in staging path".to_owned(),
            ));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(AdapterError::SourceIo(format!(
                    "refusing symlink in staging path: {}",
                    cur.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(&cur).map_err(|err| {
                    AdapterError::SourceIo(format!("create staging dir failed: {err}"))
                })?;
            }
            Err(e) => {
                return Err(AdapterError::SourceIo(format!(
                    "stat staging dir failed: {e}"
                )));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))
                .map_err(|e| AdapterError::SourceIo(format!("chmod dir 0700 failed: {e}")))?;
        }
    }
    Ok(cur)
}

fn write_file_0600_synced(path: &Path, bytes: &[u8]) -> Result<(), AdapterError> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| AdapterError::SourceIo(format!("create staged file failed: {e}")))?;
    f.write_all(bytes)
        .map_err(|e| AdapterError::SourceIo(format!("write staged file failed: {e}")))?;
    f.sync_all()
        .map_err(|e| AdapterError::SourceIo(format!("sync staged file failed: {e}")))
}

fn merge_counts(target: &mut BTreeMap<String, usize>, delta: &BTreeMap<String, usize>) {
    for (k, &v) in delta {
        *target.entry(k.clone()).or_insert(0) += v;
    }
}

fn collect_ordered_events(sessions: &[SourceSession]) -> Vec<(usize, &RawAdapterEvent)> {
    let mut flat: Vec<(usize, &RawAdapterEvent)> = Vec::new();
    for session in sessions {
        for (idx, ev) in session.events.iter().enumerate() {
            flat.push((idx, ev));
        }
    }
    flat.sort_by(|(idx_a, a), (idx_b, b)| {
        a.ts.cmp(&b.ts)
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| idx_a.cmp(idx_b))
    });
    flat
}

struct RedactedEvents {
    events: Vec<EventSpan>,
    blobs: BTreeMap<HexDigest64, Bytes>,
    counts: BTreeMap<String, usize>,
    escalated_secret: bool,
}

fn redact_and_offload_events(
    linked: &LinkedCase,
    redactor: &dyn Redactor,
) -> Result<RedactedEvents, AdapterError> {
    let ordered = collect_ordered_events(&linked.sessions);
    let mut events = Vec::with_capacity(ordered.len());
    let mut blobs = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let mut escalated_secret = false;

    for (idx, (_, raw_ev)) in ordered.into_iter().enumerate() {
        let red = redactor.redact(&raw_ev.raw_content);
        merge_counts(&mut counts, &red.counts);
        escalated_secret |= red.escalated_secret;

        let redacted_reasoning = raw_ev.reasoning.as_ref().map(|r| {
            let rr = redactor.redact(r);
            merge_counts(&mut counts, &rr.counts);
            escalated_secret |= rr.escalated_secret;
            rr.text
        });

        let seq =
            NonZeroU64::new(u64::try_from(idx + 1).unwrap_or(u64::MAX)).unwrap_or(NonZeroU64::MIN);
        let span = EventSpan {
            case_id: linked.case_id.clone(),
            seq,
            span_id: raw_ev.span_id.clone(),
            parent_span_id: raw_ev.parent_span_id.clone(),
            ts: raw_ev.ts.clone(),
            source: raw_ev.source.clone(),
            actor: raw_ev.actor,
            event_type: raw_ev.event_type,
            tool_name: raw_ev.tool_name.clone(),
            exit_code: raw_ev.exit_code,
            tokens: raw_ev.tokens,
            duration_ms: raw_ev.duration_ms,
            content: red.text,
            blob_ref: None,
            reasoning: redacted_reasoning,
        };

        let offloaded = offload_event_content(span, BLOB_THRESHOLD_BYTES, PREVIEW_EDGE_CHARS)?;
        if let (Some(digest), Some(blob_bytes)) = (offloaded.blob_sha256, offloaded.blob_bytes) {
            blobs.insert(digest, blob_bytes);
        }
        events.push(offloaded.event);
    }

    Ok(RedactedEvents {
        events,
        blobs,
        counts,
        escalated_secret,
    })
}

fn build_project_and_provenance(
    sessions: &[SourceSession],
    redactor: &dyn Redactor,
    counts: &mut BTreeMap<String, usize>,
    home_rules_sha: Option<String>,
    dotfiles_sha: Option<String>,
) -> (ProjectMetadata, ProvenanceMetadata, bool) {
    let primary = &sessions[0];
    let mut escalated = false;

    let raw_repo = sessions
        .iter()
        .rev()
        .find_map(|s| s.repo_id.clone())
        .or_else(|| primary.repo_id.clone());
    let repo_id = raw_repo.map(|r| {
        let out = redactor.redact(&r);
        merge_counts(counts, &out.counts);
        escalated |= out.escalated_secret;
        out.text
    });

    let cwd = primary
        .cwd
        .as_ref()
        .or_else(|| sessions.iter().find_map(|s| s.cwd.as_ref()));
    let cwd_hash = cwd.map(|p| {
        let normalized = p.to_string_lossy();
        format!("sha256:{}", sha256_hex_string(normalized.as_bytes()))
    });

    let raw_branch = primary
        .branch
        .clone()
        .or_else(|| sessions.iter().find_map(|s| s.branch.clone()));
    let branch = raw_branch.map(|b| {
        let out = redactor.redact(&b);
        merge_counts(counts, &out.counts);
        escalated |= out.escalated_secret;
        out.text
    });

    let base_commit = sessions.iter().find_map(|s| s.base_commit.clone());
    let final_commit = sessions.iter().find_map(|s| s.final_commit.clone());

    let mut clients = Vec::new();
    let mut models = Vec::new();
    for s in sessions {
        if !clients.iter().any(|c| c == &s.source) {
            clients.push(s.source.clone());
        }
        for m in &s.models {
            if !models.iter().any(|existing| existing == m) {
                models.push(m.clone());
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
            home_rules_sha,
            dotfiles_sha,
        },
        escalated,
    )
}

fn write_staged_files_atomically(
    staging_root: &Path,
    case_id: &str,
    rev: RevisionNumber,
    files: &BTreeMap<SafeRelPath, Bytes>,
    manifest_bytes: &[u8],
    refuse_existing: bool,
) -> Result<PathBuf, AdapterError> {
    let parent = ensure_dir_0700_stepwise(staging_root, &PathBuf::from("cases").join(case_id))?;
    let final_dir = parent.join(format!("rev-{}", rev.get()));
    if refuse_existing && fs::symlink_metadata(&final_dir).is_ok() {
        return Err(AdapterError::SourceIo(format!(
            "refusing to overwrite existing stage dir: {}",
            final_dir.display()
        )));
    }

    let tmp_guard = tempfile::Builder::new()
        .prefix(".tmp-stage-")
        .tempdir_in(&parent)
        .map_err(|e| AdapterError::SourceIo(format!("create temp stage dir failed: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp_guard.path(), fs::Permissions::from_mode(0o700))
            .map_err(|e| AdapterError::SourceIo(format!("chmod temp stage dir failed: {e}")))?;
    }

    for (rel, bytes) in files {
        let rel_path = Path::new(rel.as_str());
        if let Some(rel_parent) = rel_path.parent()
            && !rel_parent.as_os_str().is_empty()
        {
            let _ = ensure_dir_0700_stepwise(tmp_guard.path(), rel_parent)?;
        }
        write_file_0600_synced(&tmp_guard.path().join(rel_path), bytes)?;
    }
    write_file_0600_synced(&tmp_guard.path().join("manifest.json"), manifest_bytes)?;

    let had_existing = fs::symlink_metadata(&final_dir).is_ok();
    if refuse_existing && had_existing {
        return Err(AdapterError::SourceIo(format!(
            "refusing to overwrite existing stage dir: {}",
            final_dir.display()
        )));
    }
    let backup_dir = if !refuse_existing && had_existing {
        let bak = parent.join(format!(
            ".bak-stage-rev-{}-{}",
            rev.get(),
            std::process::id()
        ));
        fs::rename(&final_dir, &bak)
            .map_err(|e| AdapterError::SourceIo(format!("move existing stage dir failed: {e}")))?;
        Some(bak)
    } else {
        None
    };

    let tmp_path = tmp_guard.keep();
    if let Err(err) = fs::rename(&tmp_path, &final_dir) {
        if let Some(bak) = backup_dir {
            let _ = fs::rename(&bak, &final_dir);
        }
        let _ = fs::remove_dir_all(&tmp_path);
        return Err(AdapterError::SourceIo(format!(
            "commit staged dir failed: {err}"
        )));
    }
    if let Some(bak) = backup_dir {
        let _ = fs::remove_dir_all(&bak);
    }
    Ok(final_dir)
}

fn assemble_staged_files(
    sessions: &[SourceSession],
    events: &[EventSpan],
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

    let mut events_buf = String::new();
    for ev in events {
        let line = serde_json::to_string(ev)
            .map_err(|e| AdapterError::MalformedRecord(format!("serialize event failed: {e}")))?;
        events_buf.push_str(&line);
        events_buf.push('\n');
    }
    files_content.insert(
        SafeRelPath::parse("sanitized/events.jsonl")?,
        Bytes::from(events_buf.into_bytes()),
    );

    for (digest, blob_bytes) in blobs {
        let rel = SafeRelPath::parse(format!("sanitized/blobs/{digest}.txt"))?;
        files_content.insert(rel, blob_bytes.clone());
    }

    let mut card_json = serde_json::to_string_pretty(card)
        .map_err(|e| AdapterError::MalformedRecord(format!("serialize card failed: {e}")))?;
    card_json.push('\n');
    files_content.insert(
        SafeRelPath::parse("distilled/card.json")?,
        Bytes::from(card_json.into_bytes()),
    );

    Ok((files_content, artifacts))
}

fn resolve_classification(opts: &StageOptions<'_>, escalated_secret: bool) -> Classification {
    let base = ArchivePolicy::resolve_effective(
        None,
        opts.repo_policy,
        opts.user_policy,
        opts.existing_classification,
    );
    let has_policy = opts.repo_policy.is_some()
        || opts.user_policy.is_some()
        || opts.existing_classification.is_some();

    let rights = match opts.cli_data_rights {
        Some(dr) if has_policy => base.data_rights().ratchet(dr),
        Some(dr) => dr,
        None => base.data_rights(),
    };
    let sens = match opts.cli_sensitivity {
        Some(s) => base.sensitivity().ratchet(s),
        None => base.sensitivity(),
    };
    let mut final_class = Classification::new(rights, sens);
    if escalated_secret {
        final_class = final_class.ratchet(Classification::new(rights, Sensitivity::Secret));
    }
    final_class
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
    let RedactedEvents {
        events,
        blobs,
        mut counts,
        mut escalated_secret,
    } = redact_and_offload_events(linked, redactor)?;

    let (project, provenance, proj_escalated) = build_project_and_provenance(
        &linked.sessions,
        redactor,
        &mut counts,
        opts.home_rules_sha.clone(),
        opts.dotfiles_sha.clone(),
    );
    escalated_secret |= proj_escalated;

    let default_distiller = DeterministicCardDistiller;
    let card_distiller = distiller.unwrap_or(&default_distiller);
    let redacted_title = redactor.redact(&primary.title);
    merge_counts(&mut counts, &redacted_title.counts);
    escalated_secret |= redacted_title.escalated_secret;

    let models_slice = provenance.models.as_deref().unwrap_or(&[]);
    let card = card_distiller.distill(&DistillInput {
        case_id: &linked.case_id,
        title: &redacted_title.text,
        repo_id: project.repo_id.as_deref(),
        outcome: &primary.outcome,
        models: models_slice,
        events: &events,
    });

    let final_class = resolve_classification(opts, escalated_secret);
    let (files_content, artifacts) =
        assemble_staged_files(&linked.sessions, &events, &blobs, &card)?;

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
        outcome: primary.outcome.clone(),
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
        link_confidence: linked.link_confidence,
        project,
        provenance,
        signals,
        artifacts,
        files_sha256,
        files_blake3,
    })?;

    let mut manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| AdapterError::MalformedRecord(format!("serialize manifest failed: {e}")))?;
    manifest_json.push('\n');

    let stage_dir = write_staged_files_atomically(
        opts.staging_root,
        linked.case_id.as_str(),
        opts.revision,
        &files_content,
        manifest_json.as_bytes(),
        opts.refuse_existing_stage_dir,
    )?;

    Ok(StagedCase {
        stage_dir,
        manifest,
        card,
        events,
        blobs,
        redaction_counts: counts,
        files_content,
    })
}
