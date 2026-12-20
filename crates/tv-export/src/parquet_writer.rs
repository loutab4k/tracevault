use std::fs::File;
use std::sync::{Arc, LazyLock};

use arrow_array::{ArrayRef, Int32Array, RecordBatch, StringArray, UInt32Array, UInt64Array};
use arrow_schema::{DataType, Field, Schema, SchemaRef};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use tv_spec::{Actor, DataRights, EventSpan, EventType, HexDigest64};

use crate::ExportError;
use crate::exporter::Trajectory;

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

pub(super) fn new(file: &mut File) -> Result<ArrowWriter<&mut File>, ExportError> {
    let properties = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    Ok(ArrowWriter::try_new(
        file,
        Arc::clone(&SCHEMA),
        Some(properties),
    )?)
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
    let rights = match data.rights {
        DataRights::OwnOpen => "own_open",
        DataRights::OwnPrivate => "own_private",
        DataRights::ClientNda => "client_nda",
    };
    let repeated = |s: Option<&str>| -> ArrayRef {
        Arc::new(StringArray::from_iter(std::iter::repeat_n(s, events.len())))
    };
    let text = |value: fn(&EventSpan) -> Option<&str>| -> ArrayRef {
        Arc::new(StringArray::from_iter(events.iter().map(value)))
    };
    vec![
        repeated(Some(card.case_id.as_str())),
        Arc::new(UInt32Array::from(vec![data.revision.get(); events.len()])),
        repeated(Some(rights)),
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

pub(super) fn write(
    writer: &mut ArrowWriter<&mut File>,
    data: &Trajectory,
) -> Result<(), ExportError> {
    let card = &data.card;
    let repeated_bytes = card.title.len()
        + card.outcome.len()
        + card.repo_id.as_ref().map_or(0, String::len)
        + card.case_id.as_str().len();
    let batch_size = (8 * 1024 * 1024 / repeated_bytes).clamp(1, 8192);
    for events in data.events.chunks(batch_size) {
        let batch = RecordBatch::try_new(Arc::clone(&SCHEMA), columns(data, events))?;
        writer.write(&batch)?;
    }
    Ok(())
}
