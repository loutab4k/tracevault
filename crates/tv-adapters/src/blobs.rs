use bytes::Bytes;
use tv_spec::{EventSpan, HexDigest64, SpecError};

use crate::hash::sha256_digest;

pub const BLOB_THRESHOLD_BYTES: usize = 8 * 1024;
pub const PREVIEW_EDGE_CHARS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffloadOutcome {
    pub event: EventSpan,
    pub blob_sha256: Option<HexDigest64>,
    pub blob_bytes: Option<Bytes>,
}

fn slice_head_chars(text: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => &text[..idx],
        None => text,
    }
}

fn slice_tail_chars(text: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match text.char_indices().rev().nth(max_chars - 1) {
        Some((idx, _)) => &text[idx..],
        None => text,
    }
}

pub fn offload_event_content(
    mut event: EventSpan,
    threshold_bytes: usize,
    edge_chars: usize,
) -> Result<OffloadOutcome, SpecError> {
    let encoded = event.content.as_bytes();
    if encoded.len() <= threshold_bytes {
        return Ok(OffloadOutcome {
            event,
            blob_sha256: None,
            blob_bytes: None,
        });
    }

    let digest = sha256_digest(encoded)?;
    let blob_bytes = Bytes::copy_from_slice(encoded);
    let head = slice_head_chars(&event.content, edge_chars);
    let tail = slice_tail_chars(&event.content, edge_chars);
    let preview = format!(
        "{head}\n...[OFFLOADED {} bytes -> blob:{digest}]...\n{tail}",
        encoded.len()
    );
    event.content = preview;
    event.blob_ref = Some(digest.clone());

    Ok(OffloadOutcome {
        event,
        blob_sha256: Some(digest),
        blob_bytes: Some(blob_bytes),
    })
}
