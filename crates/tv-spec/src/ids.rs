use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroU32;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::SpecError;

pub const CASE_ID_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$";
pub const HEX64_PATTERN: &str = "^[0-9a-f]{64}$";
pub const SNAPSHOT_ID_PATTERN: &str = "^[0-9a-f]{8,64}$";

fn is_lower_hex(s: &str, min_len: usize, max_len: usize) -> bool {
    let len = s.len();
    len >= min_len
        && len <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_case_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 3 || bytes.len() > 128 {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CaseId(String);

impl CaseId {
    pub fn parse(raw: impl Into<String>) -> Result<Self, SpecError> {
        let s = raw.into();
        if !is_valid_case_id(&s) {
            return Err(SpecError::InvalidCaseId(s));
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CaseId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for CaseId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("CaseId")
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 3,
            "maxLength": 128,
            "pattern": CASE_ID_PATTERN
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct RevisionNumber(NonZeroU32);

impl RevisionNumber {
    pub fn new(value: u32) -> Result<Self, SpecError> {
        NonZeroU32::new(value)
            .map(Self)
            .ok_or(SpecError::InvalidRevision(value))
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    pub fn next(self) -> Result<Self, SpecError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(SpecError::RevisionOverflow)
    }
}

impl fmt::Display for RevisionNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rev-{}", self.0.get())
    }
}

impl<'de> Deserialize<'de> for RevisionNumber {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u32::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct HexDigest64(String);

impl HexDigest64 {
    pub fn parse(kind: &'static str, raw: impl Into<String>) -> Result<Self, SpecError> {
        let s = raw.into();
        if !is_lower_hex(&s, 64, 64) {
            return Err(SpecError::InvalidDigest { kind, value: s });
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HexDigest64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HexDigest64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse("hex64", raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for HexDigest64 {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("HexDigest64")
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 64,
            "maxLength": 64,
            "pattern": HEX64_PATTERN
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Blake3Digest(HexDigest64);

impl Blake3Digest {
    pub fn parse(raw: impl Into<String>) -> Result<Self, SpecError> {
        HexDigest64::parse("blake3", raw).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub fn prefix2(&self) -> &str {
        &self.0.as_str()[..2]
    }
}

impl fmt::Display for Blake3Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Blake3Digest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for Blake3Digest {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("Blake3Digest")
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        HexDigest64::json_schema(generator)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "alg", content = "hex", rename_all = "snake_case")]
pub enum ContentDigest {
    Blake3(Blake3Digest),
    Sha256(HexDigest64),
}

impl ContentDigest {
    #[must_use]
    pub fn hex(&self) -> &str {
        match self {
            Self::Blake3(h) => h.as_str(),
            Self::Sha256(h) => h.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SnapshotId(String);

impl SnapshotId {
    pub fn parse(raw: impl Into<String>) -> Result<Self, SpecError> {
        let s = raw.into();
        if !is_lower_hex(&s, 8, 64) {
            return Err(SpecError::InvalidSnapshotId(s));
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for SnapshotId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for SnapshotId {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("SnapshotId")
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 8,
            "maxLength": 64,
            "pattern": SNAPSHOT_ID_PATTERN
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SafeRelPath(String);

impl SafeRelPath {
    pub fn parse(raw: impl Into<String>) -> Result<Self, SpecError> {
        let s = raw.into();
        if s.is_empty()
            || s.starts_with('/')
            || s.ends_with('/')
            || s.contains('\0')
            || s.contains('\\')
        {
            return Err(SpecError::InvalidRelativePath(s));
        }
        if s.split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(SpecError::InvalidRelativePath(s));
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_agent_readable_layer(&self) -> bool {
        self.0.starts_with("sanitized/") || self.0.starts_with("distilled/")
    }
}

impl<'de> Deserialize<'de> for SafeRelPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for SafeRelPath {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("SafeRelPath")
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 1,
            "pattern": "^(?:[^./\\\\\\x00][^/\\\\\\x00]*|\\.(?:[^./\\\\\\x00][^/\\\\\\x00]*|\\.[^/\\\\\\x00]+))(?:/(?:[^./\\\\\\x00][^/\\\\\\x00]*|\\.(?:[^./\\\\\\x00][^/\\\\\\x00]*|\\.[^/\\\\\\x00]+)))*$"
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SafeFilename(String);

impl SafeFilename {
    pub fn parse(raw: impl Into<String>) -> Result<Self, SpecError> {
        let s = raw.into();
        if s.is_empty()
            || s == "."
            || s == ".."
            || s.contains('/')
            || s.contains('\\')
            || s.contains('\0')
        {
            return Err(SpecError::InvalidFilename(s));
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for SafeFilename {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for SafeFilename {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("SafeFilename")
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 1,
            "pattern": "^[^/\\\\\\x00]+$"
        })
    }
}
