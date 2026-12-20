use std::fs::File;
use std::io::{BufWriter, Write};

use parquet::arrow::ArrowWriter;
use serde_json::{Value, json};
use tv_spec::EventSpan;

use crate::exporter::Trajectory;
use crate::{ExportError, ExportFormat, parquet_writer};

pub(super) enum Writer<'a> {
    Parquet(Box<ArrowWriter<&'a mut File>>),
    Json {
        output: BufWriter<&'a mut File>,
        format: ExportFormat,
        first: bool,
    },
}

impl<'a> Writer<'a> {
    pub fn new(format: ExportFormat, file: &'a mut File) -> Result<Self, ExportError> {
        if format == ExportFormat::Parquet {
            return Ok(Self::Parquet(Box::new(parquet_writer::new(file)?)));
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

    pub fn write(&mut self, data: &Trajectory) -> Result<(), ExportError> {
        match self {
            Self::Parquet(writer) => parquet_writer::write(writer, data),
            Self::Json {
                output,
                format,
                first,
            } => {
                if *format == ExportFormat::AtifJson && !*first {
                    output.write_all(b",")?;
                }
                let row = json_row(*format, data)?;
                serde_json::to_writer(&mut *output, &row).map_err(std::io::Error::other)?;
                output.write_all(b"\n")?;
                *first = false;
                Ok(())
            }
        }
    }

    pub fn finish(self) -> Result<(), ExportError> {
        match self {
            Self::Parquet(writer) => {
                writer.close()?;
            }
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

fn steps(events: &[EventSpan]) -> Vec<Value> {
    events
        .iter()
        .map(|event| {
            json!({
                "step_id": event.seq,
                "span_id": event.span_id,
                "parent_span_id": event.parent_span_id,
                "timestamp": event.ts,
                "source": event.source,
                "role": event.actor,
                "kind": event.event_type,
                "tool_name": event.tool_name,
                "exit_code": event.exit_code,
                "content": event.content,
                "reasoning": event.reasoning,
                "blob_ref": event.blob_ref,
            })
        })
        .collect()
}

fn message(event: &EventSpan) -> Value {
    let mut row = json!({"role": event.actor, "content":event.content});
    if let Some(reasoning) = &event.reasoning {
        row["reasoning"] = json!(reasoning);
    }
    row
}

fn json_row(format: ExportFormat, data: &Trajectory) -> Result<Value, ExportError> {
    let card = &data.card;
    Ok(match format {
        ExportFormat::AtifJson => json!({
            "schema_version": "ATIF-v1.6",
            "case_id": card.case_id,
            "revision": data.revision,
            "data_rights": data.rights,
            "repo_id": card.repo_id,
            "outcome": card.outcome,
            "title": card.title,
            "steps": steps(&data.events),
        }),
        ExportFormat::SftJsonl => json!({
            "case_id": card.case_id,
            "revision": data.revision,
            "data_rights": data.rights,
            "repo_id": card.repo_id,
            "outcome": card.outcome,
            "messages": data.events.iter().map(message).collect::<Vec<_>>(),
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
            "steps": steps(&data.events),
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
    })
}
