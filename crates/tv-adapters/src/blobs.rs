use bytes::Bytes;
use tv_spec::{EventSpan, HexDigest64, SpecError};

use crate::hash::sha256_digest;

pub const BLOB_THRESHOLD_BYTES: usize = 8 * 1024;
pub const PREVIEW_EDGE_CHARS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OffloadOutcome {
    Inline,
    Offloaded { sha256: HexDigest64, bytes: Bytes },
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
    event: &mut EventSpan,
    threshold_bytes: usize,
    edge_chars: usize,
) -> Result<OffloadOutcome, SpecError> {
    let encoded = event.content.as_bytes();
    if encoded.len() <= threshold_bytes {
        return Ok(OffloadOutcome::Inline);
    }

    let sha256 = sha256_digest(encoded)?;
    let head = slice_head_chars(&event.content, edge_chars);
    let tail = slice_tail_chars(&event.content, edge_chars);
    let preview = format!(
        "{head}\n...[OFFLOADED {} bytes -> blob:{sha256}]...\n{tail}",
        encoded.len()
    );
    let bytes = Bytes::from(std::mem::replace(&mut event.content, preview));
    event.blob_ref = Some(sha256.clone());

    Ok(OffloadOutcome::Offloaded { sha256, bytes })
}
