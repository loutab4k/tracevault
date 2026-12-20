use std::fs::File;
use std::io::{BufRead, BufWriter, Write};

use serde::Serialize;
use serde_json::{Value, json};
use tv_spec::{Actor, CaseCard, EventSpan, EventType, HexDigest64};

use crate::exporter::Trajectory;
use crate::parquet_writer::ParquetWriter;
use crate::{ATIF_SCHEMA_VERSION, ExportError, ExportFormat};

pub(super) enum Writer<'a> {
    Parquet(Box<ParquetWriter<'a>>),
    Json {
        output: BufWriter<&'a mut File>,
        format: ExportFormat,
        first: bool,
    },
}

impl<'a> Writer<'a> {
    pub fn new(format: ExportFormat, file: &'a mut File) -> Result<Self, ExportError> {
        if format == ExportFormat::Parquet {
            return Ok(Self::Parquet(Box::new(ParquetWriter::new(file)?)));
        }
        let mut output = BufWriter::new(file);
        if format == ExportFormat::AtifJson {
            output.write_all(b"[")?;
        }
        Ok(Self::Json {
            output,
            format,
            first: true,
        })
    }

    pub fn accepts(&self, card: &CaseCard) -> bool {
        if matches!(
            self,
            Self::Json {
                format: ExportFormat::DpoJsonl,
                ..
            }
        ) {
            return [&card.what_worked, &card.dead_ends]
                .into_iter()
                .all(|side| side.iter().any(|text| !text.trim().is_empty()));
        }
        true
    }

    pub fn write(&mut self, data: &Trajectory, reader: impl BufRead) -> Result<usize, ExportError> {
        match self {
            Self::Parquet(writer) => writer.write(data, reader),
            Self::Json {
                output,
                format,
                first,
            } => {
                if *format == ExportFormat::AtifJson && !*first {
                    output.write_all(b",")?;
                }
                let count = write_row(output, *format, data, reader)?;
                output.write_all(b"\n")?;
                *first = false;
                Ok(count)
            }
        }
    }

    pub fn finish(self) -> Result<(), ExportError> {
        match self {
            Self::Parquet(writer) => writer.finish()?,
            Self::Json {
                mut output, format, ..
            } => {
                if format == ExportFormat::AtifJson {
                    output.write_all(b"]")?;
                }
                output.flush()?;
            }
        }
        Ok(())
    }
}

fn write_json(output: &mut impl Write, value: &impl Serialize) -> Result<(), ExportError> {
    serde_json::to_writer(output, value).map_err(std::io::Error::other)?;
    Ok(())
}

fn write_row(
    output: &mut impl Write,
    format: ExportFormat,
    data: &Trajectory,
    reader: impl BufRead,
) -> Result<usize, ExportError> {
    let card = &data.card;
    let fields = match format {
        ExportFormat::AtifJson => json!({
            "schema_version": ATIF_SCHEMA_VERSION,
            "case_id": card.case_id,
            "revision": data.revision,
            "data_rights": data.rights,
            "repo_id": card.repo_id,
            "outcome": card.outcome,
            "title": card.title,
        }),
        ExportFormat::SftJsonl => json!({
            "case_id": card.case_id,
            "revision": data.revision,
            "data_rights": data.rights,
            "repo_id": card.repo_id,
            "outcome": card.outcome,
        }),
        ExportFormat::DpoJsonl => json!({
            "case_id": card.case_id,
            "revision": data.revision,
            "prompt": card.goal,
            "chosen": card.what_worked.join("\n"),
            "rejected": card.dead_ends.join("\n"),
            "outcome": card.outcome,
        }),
        ExportFormat::RlvrJsonl => json!({
            "case_id": card.case_id,
            "revision": data.revision,
            "prompt": card.goal,
            "verification_commands": card.verification_commands,
            "reward": if card.outcome == "success" { 1.0 } else { 0.0 },
            "error_tags": card.error_tags,
        }),
        ExportFormat::SweBench => json!({
            "instance_id": card.case_id,
            "repo": card.repo_id,
            "problem_statement": card.goal,
            "verification_commands": card.verification_commands,
            "outcome": card.outcome,
            "patch_hints": card.what_worked,
            "error_tags": card.error_tags,
        }),
        ExportFormat::Parquet => return Err(ExportError::Io("expected JSON format".into())),
    };
    if matches!(format, ExportFormat::DpoJsonl | ExportFormat::SweBench) {
        let count = data.events(reader, |_| Ok(()))?;
        write_json(output, &fields)?;
        return Ok(count);
    }
    let Value::Object(fields) = fields else {
        return Err(ExportError::InvalidTrajectory("JSON row"));
    };
    output.write_all(b"{")?;
    for (name, value) in fields {
        write_json(output, &name)?;
        output.write_all(b":")?;
        write_json(output, &value)?;
        output.write_all(b",")?;
    }
    let messages = format == ExportFormat::SftJsonl;
    output.write_all(if messages {
        b"\"messages\":["
    } else {
        b"\"steps\":["
    })?;
    let mut first = true;
    let count = data.events(reader, |event| {
        if !first {
            output.write_all(b",")?;
        }
        first = false;
        write_event(output, event, messages)
    })?;
    output.write_all(b"]}")?;
    Ok(count)
}

#[derive(Serialize)]
struct Message {
    role: Actor,
    content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning: Option<String>,
}

#[derive(Serialize)]
struct TrajectoryStep {
    step_id: u64,
    span_id: String,
    parent_span_id: Option<String>,
    timestamp: String,
    source: String,
    role: Actor,
    kind: EventType,
    tool_name: Option<String>,
    exit_code: Option<i32>,
    content: String,
    reasoning: Option<String>,
    blob_ref: Option<HexDigest64>,
}

fn write_event(
    output: &mut impl Write,
    event: EventSpan,
    messages: bool,
) -> Result<(), ExportError> {
    if messages {
        return write_json(
            output,
            &Message {
                role: event.actor,
                content: event.content,
                reasoning: event.reasoning,
            },
        );
    }
    write_json(
        output,
        &TrajectoryStep {
            step_id: event.seq.get(),
            span_id: event.span_id,
            parent_span_id: event.parent_span_id,
            timestamp: event.ts,
            source: event.source,
            role: event.actor,
            kind: event.event_type,
            tool_name: event.tool_name,
            exit_code: event.exit_code,
            content: event.content,
            reasoning: event.reasoning,
            blob_ref: event.blob_ref,
        },
    )
}
