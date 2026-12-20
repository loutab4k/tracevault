use std::io::{self, Write};

use bytes::Bytes;
use serde::Serialize;
use serde::ser::{SerializeMap, Serializer};
use tv_spec::EventSpan;

use crate::{AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES};

pub(super) fn check_size(kind: &str, bytes: usize) -> Result<(), AdapterError> {
    if bytes as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return Err(AdapterError::MalformedRecord(format!(
            "{kind} exceeded the 128 MiB per-file staging limit"
        )));
    }
    Ok(())
}

pub(super) struct FileBuffer {
    bytes: Vec<u8>,
    limit: u64,
}

impl FileBuffer {
    pub(super) fn new() -> Self {
        Self {
            bytes: Vec::new(),
            limit: DEFAULT_MAX_DECOMPRESSED_BYTES,
        }
    }

    pub(super) fn event(&mut self, event: &EventSpan) -> Result<(), AdapterError> {
        if event.source == "codex" {
            serde_json::to_writer(&mut *self, &CodexEventLine(event))
        } else {
            serde_json::to_writer(&mut *self, event)
        }
        .map_err(|e| {
            AdapterError::MalformedRecord(format!("encode sanitized/events.jsonl: {e}"))
        })?;
        self.newline()
    }

    fn newline(&mut self) -> Result<(), AdapterError> {
        self.write_all(b"\n")
            .map_err(|e| AdapterError::MalformedRecord(e.to_string()))
    }

    pub(super) fn finish(self) -> Bytes {
        self.bytes.into()
    }
}

impl Write for FileBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(buf.len()) as u64 > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "serialized file exceeded the 128 MiB per-file staging limit",
            ));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn pretty_json(value: &impl Serialize) -> Result<Bytes, AdapterError> {
    let mut buffer = FileBuffer::new();
    serde_json::to_writer_pretty(&mut buffer, value)
        .map_err(|e| AdapterError::MalformedRecord(format!("serialize staged JSON failed: {e}")))?;
    buffer.newline()?;
    Ok(buffer.finish())
}

struct CodexEventLine<'a>(&'a EventSpan);

impl Serialize for CodexEventLine<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let ev = self.0;
        let mut line = serializer.serialize_map(None)?;
        line.serialize_entry("case_id", &ev.case_id)?;
        line.serialize_entry("parent_span_id", &ev.parent_span_id)?;
        line.serialize_entry("source", &ev.source)?;
        line.serialize_entry("tool_name", &ev.tool_name)?;
        line.serialize_entry("exit_code", &ev.exit_code)?;
        line.serialize_entry("tokens", &ev.tokens)?;
        line.serialize_entry("duration_ms", &ev.duration_ms)?;
        line.serialize_entry("blob_ref", &ev.blob_ref)?;
        line.serialize_entry("seq", &ev.seq)?;
        line.serialize_entry("span_id", &ev.span_id)?;
        line.serialize_entry("ts", &ev.ts)?;
        line.serialize_entry("actor", &ev.actor)?;
        line.serialize_entry("type", &ev.event_type)?;
        line.serialize_entry("content", &ev.content)?;
        if let Some(reasoning) = &ev.reasoning {
            line.serialize_entry("reasoning", reasoning)?;
        }
        line.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_limit_counts_encoded_bytes_and_every_line_break()
    -> Result<(), Box<dyn std::error::Error>> {
        let event: EventSpan = serde_json::from_str(
            r#"{"case_id":"case-001","span_id":"one","seq":1,"ts":"","source":"demo","actor":"tool","type":"tool_result","content":"\u0000\n"}"#,
        )?;
        let length = serde_json::to_vec(&event)?.len() as u64 + 1;
        let mut buffer = FileBuffer::new();
        buffer.limit = 2 * length;
        buffer.event(&event)?;
        buffer.event(&event)?;
        assert_eq!(buffer.bytes.len() as u64, buffer.limit);
        assert!(buffer.event(&event).is_err());
        let mut short = FileBuffer::new();
        short.limit = length - 1;
        assert!(short.event(&event).is_err());
        Ok(())
    }
}
