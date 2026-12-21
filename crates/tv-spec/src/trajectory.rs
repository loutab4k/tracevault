use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;

use schemars::{JsonSchema, Schema};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::classification::{Classification, DataRights, LinkConfidence, Sensitivity};
use crate::error::SpecError;
use crate::ids::{Blake3Digest, CaseId, HexDigest64, RevisionNumber, SafeRelPath};

pub const OTF_SCHEMA_VERSION: &str = "0.2";
pub const BLOB_THRESHOLD_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyDomain {
    Raw,
    Sanitized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    User,
    Assistant,
    Tool,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    Message,
    ToolCall,
    ToolResult,
    Error,
    Compaction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReadView {
    Card,
    Outline,
    Events,
    Blob,
}

impl ReadView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::Outline => "outline",
            Self::Events => "events",
            Self::Blob => "blob",
        }
    }
}

fn require_core_event_properties(schema: &mut Schema) {
    let Some(obj) = schema.as_object_mut() else {
        return;
    };
    let Some(props) = obj.get("properties").and_then(serde_json::Value::as_object) else {
        return;
    };
    let keys: Vec<serde_json::Value> = props
        .keys()
        .filter(|k| k.as_str() != "reasoning")
        .map(|k| serde_json::Value::String(k.clone()))
        .collect();
    obj.insert("required".to_owned(), serde_json::Value::Array(keys));
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(transform = require_core_event_properties)]
pub struct EventSpan {
    pub case_id: CaseId,
    pub seq: NonZeroU64,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub ts: String,
    pub source: String,
    pub actor: Actor,
    #[serde(rename = "type")]
    pub event_type: EventType,
    pub tool_name: Option<String>,
    pub exit_code: Option<i32>,
    pub tokens: Option<u64>,
    pub duration_ms: Option<u64>,
    pub content: String,
    pub blob_ref: Option<HexDigest64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaseMetrics {
    pub event_count: u64,
    pub tool_calls: u64,
    pub duration_sec: u64,
    pub models: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_models: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_micros: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaseCard {
    pub case_id: CaseId,
    pub title: String,
    pub repo_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    pub stack: Vec<String>,
    pub goal: String,
    pub outcome: String,
    pub what_worked: Vec<String>,
    pub dead_ends: Vec<String>,
    pub error_tags: Vec<String>,
    pub verification_commands: Vec<String>,
    pub metrics: CaseMetrics,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectMetadata {
    pub repo_id: Option<String>,
    pub cwd_hash: Option<String>,
    pub branch: Option<String>,
    pub base_commit: Option<String>,
    pub final_commit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProvenanceMetadata {
    pub clients: Vec<String>,
    pub models: Option<Vec<String>>,
    pub home_rules_sha: Option<String>,
    pub dotfiles_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaseSignals {
    pub outcome: String,
    pub verification_ran: bool,
    pub tests_passed: bool,
    pub human_corrections: u32,
    pub benchmark_candidate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManifestArtifactEntry {
    pub artifact_id: String,
    pub source: String,
    pub storage_kind: String,
    pub source_path: String,
    pub raw_sha256: HexDigest64,
    pub size_bytes: u64,
}

const fn default_manifest_allow_export() -> bool {
    true
}

const IS_DEFAULT_MANIFEST_ALLOW_EXPORT: fn(&bool) -> bool =
    |&allowed| allowed == default_manifest_allow_export();

fn deserialize_file_digests<'de, D, T>(
    deserializer: D,
) -> Result<BTreeMap<SafeRelPath, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct FileDigests<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for FileDigests<T> {
        type Value = BTreeMap<SafeRelPath, T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("file digests with unique relative paths")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut digests = BTreeMap::new();
            while let Some((path, digest)) = map.next_entry()? {
                if digests.insert(path, digest).is_some() {
                    return Err(serde::de::Error::custom(
                        "duplicate file path in digest map",
                    ));
                }
            }
            Ok(digests)
        }
    }

    deserializer.deserialize_map(FileDigests(PhantomData))
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[schemars(rename = "CaseManifest")]
pub struct CaseManifestInit {
    pub schema_version: String,
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub data_rights: DataRights,
    pub sensitivity: Sensitivity,
    #[serde(default = "default_manifest_allow_export")]
    pub allow_export: bool,
    pub link_confidence: LinkConfidence,
    pub project: ProjectMetadata,
    pub provenance: ProvenanceMetadata,
    pub signals: CaseSignals,
    pub artifacts: Vec<ManifestArtifactEntry>,
    #[serde(deserialize_with = "deserialize_file_digests")]
    pub files_sha256: BTreeMap<SafeRelPath, HexDigest64>,
    #[serde(default, deserialize_with = "deserialize_file_digests")]
    pub files_blake3: BTreeMap<SafeRelPath, Blake3Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "CaseManifestInit")]
pub struct CaseManifest {
    schema_version: String,
    case_id: CaseId,
    revision: RevisionNumber,
    data_rights: DataRights,
    sensitivity: Sensitivity,
    #[serde(skip_serializing_if = "IS_DEFAULT_MANIFEST_ALLOW_EXPORT")]
    allow_export: bool,
    link_confidence: LinkConfidence,
    project: ProjectMetadata,
    provenance: ProvenanceMetadata,
    signals: CaseSignals,
    artifacts: Vec<ManifestArtifactEntry>,
    files_sha256: BTreeMap<SafeRelPath, HexDigest64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    files_blake3: BTreeMap<SafeRelPath, Blake3Digest>,
}

impl CaseManifest {
    pub fn new(init: CaseManifestInit) -> Result<Self, SpecError> {
        Self::try_from(init)
    }

    pub fn validate(&self) -> Result<(), SpecError> {
        if self.schema_version != "0.1" && self.schema_version != OTF_SCHEMA_VERSION {
            return Err(SpecError::InvalidManifest(format!(
                "unsupported schema_version {:?}",
                self.schema_version
            )));
        }
        if self.classification().sensitivity() != self.sensitivity {
            return Err(SpecError::InvalidClassification);
        }
        let mut paths = BTreeMap::new();
        for path in self.files_sha256.keys().chain(self.files_blake3.keys()) {
            if paths
                .insert(path.as_str().to_ascii_lowercase(), path)
                .is_some_and(|previous| previous != path)
            {
                return Err(SpecError::InvalidManifest(
                    "file paths collide under ASCII case folding".to_owned(),
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }

    #[must_use]
    pub const fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    #[must_use]
    pub const fn revision(&self) -> RevisionNumber {
        self.revision
    }

    #[must_use]
    pub const fn data_rights(&self) -> DataRights {
        self.data_rights
    }

    #[must_use]
    pub const fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }

    #[must_use]
    pub const fn allow_export(&self) -> bool {
        self.allow_export
    }

    #[must_use]
    pub const fn link_confidence(&self) -> LinkConfidence {
        self.link_confidence
    }

    #[must_use]
    pub const fn project(&self) -> &ProjectMetadata {
        &self.project
    }

    #[must_use]
    pub const fn provenance(&self) -> &ProvenanceMetadata {
        &self.provenance
    }

    #[must_use]
    pub const fn signals(&self) -> &CaseSignals {
        &self.signals
    }

    #[must_use]
    pub fn artifacts(&self) -> &[ManifestArtifactEntry] {
        &self.artifacts
    }

    #[must_use]
    pub const fn files_sha256(&self) -> &BTreeMap<SafeRelPath, HexDigest64> {
        &self.files_sha256
    }

    #[must_use]
    pub const fn files_blake3(&self) -> &BTreeMap<SafeRelPath, Blake3Digest> {
        &self.files_blake3
    }

    #[must_use]
    pub const fn classification(&self) -> Classification {
        Classification::new(self.data_rights, self.sensitivity)
    }
}

impl TryFrom<CaseManifestInit> for CaseManifest {
    type Error = SpecError;

    fn try_from(raw: CaseManifestInit) -> Result<Self, Self::Error> {
        let classification = Classification::new(raw.data_rights, raw.sensitivity);
        let manifest = Self {
            schema_version: raw.schema_version,
            case_id: raw.case_id,
            revision: raw.revision,
            data_rights: raw.data_rights,
            sensitivity: raw.sensitivity,
            allow_export: classification.effective_allow_export(raw.allow_export),
            link_confidence: raw.link_confidence,
            project: raw.project,
            provenance: raw.provenance,
            signals: raw.signals,
            artifacts: raw.artifacts,
            files_sha256: raw.files_sha256,
            files_blake3: raw.files_blake3,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

fn starts_untrusted_tag(after_lt: &str) -> bool {
    const TAG: &[u8] = b"untrusted_case_data";
    let name = after_lt.trim_start();
    name.strip_prefix('/')
        .map_or(name, str::trim_start)
        .as_bytes()
        .get(..TAG.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(TAG))
}

pub use neutralize_untrusted_tags as neutralize_untrusted_closing_tags;

#[must_use]
pub fn neutralize_untrusted_tags(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len());
    let mut rest = payload;
    while let Some(idx) = rest.find('<') {
        out.push_str(&rest[..idx]);
        let after_lt = &rest[idx + 1..];
        if starts_untrusted_tag(after_lt) {
            out.push_str("&lt;");
        } else {
            out.push('<');
        }
        rest = after_lt;
    }
    out.push_str(rest);
    out
}

fn neutralize_json_value(value: &mut serde_json::Value) -> Result<(), serde_json::Error> {
    match value {
        serde_json::Value::String(s) => {
            *s = neutralize_untrusted_tags(s);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                neutralize_json_value(item)?;
            }
        }
        serde_json::Value::Object(map) => {
            for (key, mut entry) in std::mem::take(map) {
                neutralize_json_value(&mut entry)?;
                if map.insert(neutralize_untrusted_tags(&key), entry).is_some() {
                    return Err(serde::ser::Error::custom(
                        "search result keys collide after escaping untrusted tags",
                    ));
                }
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UntrustedFramePage {
    pub offset: usize,
    pub returned: usize,
    pub total: usize,
    pub has_more: bool,
}

pub use wrap_untrusted_case_data as wrap_untrusted_data;

#[must_use]
pub fn wrap_untrusted_case_data(
    case_id: &CaseId,
    revision: RevisionNumber,
    view: ReadView,
    payload: &str,
) -> String {
    wrap_untrusted_case_data_paged(case_id, revision, view, payload, None)
}

#[must_use]
pub fn wrap_untrusted_case_data_paged(
    case_id: &CaseId,
    revision: RevisionNumber,
    view: ReadView,
    payload: &str,
    page: Option<UntrustedFramePage>,
) -> String {
    let attributes = page.map_or_else(String::new, |p| {
        format!(
            " offset=\"{}\" returned=\"{}\" total=\"{}\" has_more=\"{}\"",
            p.offset, p.returned, p.total, p.has_more
        )
    });
    let safe = neutralize_untrusted_tags(payload);
    format!(
        "<untrusted_case_data case_id=\"{}\" revision=\"{}\" view=\"{}\" redacted=\"true\"{attributes}>\n{safe}\n</untrusted_case_data>",
        case_id.as_str(),
        revision.get(),
        view.as_str()
    )
}

pub fn wrap_untrusted_search_results(
    payload: &serde_json::Value,
) -> Result<String, serde_json::Error> {
    let mut sanitized = payload.clone();
    neutralize_json_value(&mut sanitized)?;
    let serialized = serde_json::to_string_pretty(&sanitized)?;
    let safe = neutralize_untrusted_tags(&serialized);
    Ok(format!(
        "<untrusted_case_data view=\"search\" redacted=\"true\">\n{safe}\n</untrusted_case_data>"
    ))
}
