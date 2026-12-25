use std::fs::File;
use std::io::BufRead;
use std::sync::{Arc, LazyLock};

use arrow_array::{ArrayRef, Int32Array, RecordBatch, StringArray, UInt32Array, UInt64Array};
use arrow_schema::{DataType, Field, Schema, SchemaRef};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use tv_spec::{Actor, DataRights, EventSpan, EventType, HexDigest64};

use crate::ExportError;
use crate::exporter::Trajectory;

const MAX_ROWS: usize = 4096;
const TARGET_BYTES: usize = 8 * 1024 * 1024;

static SCHEMA: LazyLock<SchemaRef> = LazyLock::new(|| {
    use DataType::{Int32, UInt32, UInt64, Utf8};
    Arc::new(Schema::new(vec![
        Field::new("case_id", Utf8, false),
        Field::new("revision", UInt32, false),
        Field::new("data_rights", Utf8, false),
        Field::new("repo_id", Utf8, true),
        Field::new("outcome", Utf8, false),
        Field::new("title", Utf8, false),
        Field::new("seq", UInt64, false),
        Field::new("span_id", Utf8, false),
        Field::new("parent_span_id", Utf8, true),
        Field::new("ts", Utf8, false),
        Field::new("source", Utf8, false),
        Field::new("actor", Utf8, false),
        Field::new("event_type", Utf8, false),
        Field::new("tool_name", Utf8, true),
        Field::new("exit_code", Int32, true),
        Field::new("tokens", UInt64, true),
        Field::new("duration_ms", UInt64, true),
        Field::new("content", Utf8, false),
        Field::new("reasoning", Utf8, true),
        Field::new("blob_ref", Utf8, true),
    ]))
});

pub(super) struct ParquetWriter<'a> {
    inner: ArrowWriter<&'a mut File>,
    // Count pending events and previously submitted batches in the same row group.
    group_bytes: usize,
}

impl<'a> ParquetWriter<'a> {
    pub fn new(file: &'a mut File) -> Result<Self, ExportError> {
        let properties = WriterProperties::builder()
            .set_compression(Compression::ZSTD(ZstdLevel::default()))
            .set_max_row_group_row_count(Some(MAX_ROWS))
            .build();
        Ok(Self {
            inner: ArrowWriter::try_new(file, Arc::clone(&SCHEMA), Some(properties))?,
            group_bytes: 0,
        })
    }

    pub fn write(&mut self, data: &Trajectory, reader: impl BufRead) -> Result<usize, ExportError> {
        let card = &data.card;
        let repeated_bytes = card.title.len()
            + card.outcome.len()
            + card.repo_id.as_deref().map_or(0, str::len)
            + card.case_id.as_str().len()
            + rights(data.rights).len();
        let mut batch = Vec::new();
        let count = data.events(reader, |event| {
            let bytes = repeated_bytes + event_bytes(&event);
            if self.group_bytes != 0 && self.group_bytes + bytes > TARGET_BYTES {
                self.write_batch(data, &mut batch)?;
                self.inner.flush()?;
                self.group_bytes = 0;
            }
            batch.push(event);
            self.group_bytes += bytes;
            if self.inner.in_progress_rows() + batch.len() >= MAX_ROWS {
                self.write_batch(data, &mut batch)?;
                self.inner.flush()?;
                self.group_bytes = 0;
            }
            Ok(())
        })?;
        self.write_batch(data, &mut batch)?;
        Ok(count)
    }

    fn write_batch(
        &mut self,
        data: &Trajectory,
        events: &mut Vec<EventSpan>,
    ) -> Result<(), ExportError> {
        if !events.is_empty() {
            let batch = RecordBatch::try_new(Arc::clone(&SCHEMA), columns(data, events))?;
            self.inner.write(&batch)?;
            events.clear();
        }
        Ok(())
    }

    pub fn finish(self) -> Result<(), ExportError> {
        self.inner.close()?;
        Ok(())
    }
}

fn event_bytes(event: &EventSpan) -> usize {
    size_of::<EventSpan>()
        + event.content.len()
        + event.reasoning.as_deref().map_or(0, str::len)
        + event.span_id.len()
        + event.parent_span_id.as_deref().map_or(0, str::len)
        + event.ts.len()
        + event.source.len()
        + actor(event).len()
        + kind(event).len()
        + event.tool_name.as_deref().map_or(0, str::len)
        + event
            .blob_ref
            .as_ref()
            .map_or(0, |digest| digest.as_str().len())
}

fn rights(value: DataRights) -> &'static str {
    match value {
        DataRights::OwnOpen => "own_open",
        DataRights::OwnPrivate => "own_private",
        DataRights::ClientNda => "client_nda",
    }
}

fn actor(event: &EventSpan) -> &'static str {
    match event.actor {
        Actor::User => "user",
        Actor::Assistant => "assistant",
        Actor::Tool => "tool",
        Actor::System => "system",
    }
}

fn kind(event: &EventSpan) -> &'static str {
    match event.event_type {
        EventType::Message => "message",
        EventType::ToolCall => "tool_call",
        EventType::ToolResult => "tool_result",
        EventType::Error => "error",
        EventType::Compaction => "compaction",
    }
}

fn columns(data: &Trajectory, events: &[EventSpan]) -> Vec<ArrayRef> {
    let card = &data.card;
    let repeated = |s: Option<&str>| -> ArrayRef {
        Arc::new(StringArray::from_iter(std::iter::repeat_n(s, events.len())))
    };
    let text = |value: fn(&EventSpan) -> Option<&str>| -> ArrayRef {
        Arc::new(StringArray::from_iter(events.iter().map(value)))
    };
    vec![
        repeated(Some(card.case_id.as_str())),
        Arc::new(UInt32Array::from(vec![data.revision.get(); events.len()])),
        repeated(Some(rights(data.rights))),
        repeated(card.repo_id.as_deref()),
        repeated(Some(&card.outcome)),
        repeated(Some(&card.title)),
        Arc::new(UInt64Array::from_iter_values(
            events.iter().map(|e| e.seq.get()),
        )),
        text(|e| Some(&e.span_id)),
        text(|e| e.parent_span_id.as_deref()),
        text(|e| Some(&e.ts)),
        text(|e| Some(&e.source)),
        text(|e| Some(actor(e))),
        text(|e| Some(kind(e))),
        text(|e| e.tool_name.as_deref()),
        Arc::new(Int32Array::from_iter(events.iter().map(|e| e.exit_code))),
        Arc::new(UInt64Array::from_iter(events.iter().map(|e| e.tokens))),
        Arc::new(UInt64Array::from_iter(events.iter().map(|e| e.duration_ms))),
        text(|e| Some(&e.content)),
        text(|e| e.reasoning.as_deref()),
        text(|e| e.blob_ref.as_ref().map(HexDigest64::as_str)),
    ]
}
