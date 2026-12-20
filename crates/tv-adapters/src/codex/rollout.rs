use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{Map, Value};
use tv_spec::{Actor, EventType};

use crate::{AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, RawAdapterEvent, numeric_exit_code};

struct Capture {
    file: File,
    raw: Vec<u8>,
}

impl Read for Capture {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        if self.raw.len() as u64 + n as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "raw rollout exceeds 128 MiB",
            ));
        }
        self.raw.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

pub(super) struct Rollout {
    pub(super) raw_bytes: Bytes,
    pub(super) events: Vec<RawAdapterEvent>,
    pub(super) cwd: Option<PathBuf>,
}

pub(super) fn load(path: &Path) -> Result<Rollout, AdapterError> {
    let source_error = |e| AdapterError::SourceIo(format!("open rollout failed: {e}"));
    let file = File::open(path).map_err(source_error)?;
    let len = file.metadata().map_err(source_error)?.len();
    if len > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return Err(AdapterError::MalformedRecord(
            "raw rollout exceeds 128 MiB".to_owned(),
        ));
    }
    let mut source = Capture {
        file,
        raw: Vec::with_capacity(usize::try_from(len).unwrap_or_default()),
    };
    let (events, cwd) = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zst"))
    {
        let init_error = |e| AdapterError::MalformedRecord(format!("zstd init failed: {e}"));
        let mut decoder = zstd::stream::read::Decoder::new(&mut source).map_err(init_error)?;
        decoder
            .window_log_max(DEFAULT_MAX_DECOMPRESSED_BYTES.ilog2())
            .map_err(init_error)?;
        parse_events(decoder)?
    } else {
        parse_events(&mut source)?
    };
    Ok(Rollout {
        raw_bytes: Bytes::from(source.raw),
        events,
        cwd,
    })
}

fn parse_events(
    reader: impl Read,
) -> Result<(Vec<RawAdapterEvent>, Option<PathBuf>), AdapterError> {
    let mut reader = BufReader::new(reader.take(DEFAULT_MAX_DECOMPRESSED_BYTES + 1));
    let mut events = Vec::new();
    let mut call_spans = BTreeMap::new();
    let mut cwd = None;
    let mut bytes = 0u64;
    let mut line = Vec::new();
    let mut line_number = 0;
    let mut invalid = None;
    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| AdapterError::MalformedRecord(format!("rollout read failed: {e}")))?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        if bytes > DEFAULT_MAX_DECOMPRESSED_BYTES {
            return Err(AdapterError::MalformedRecord(
                "rollout exceeds 128 MiB decompression cap".to_owned(),
            ));
        }
        line_number += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if let Some(index) = invalid {
            return Err(AdapterError::MalformedRecord(format!(
                "invalid rollout jsonl at line {index}"
            )));
        }
        match serde_json::from_slice::<Value>(&line) {
            Ok(Value::Object(record)) => {
                if cwd.is_none()
                    && record.get("type").and_then(Value::as_str) == Some("session_meta")
                {
                    cwd = record
                        .get("payload")
                        .and_then(|p| p.get("cwd"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from);
                }
                if let Some(event) = parse_record(&record, events.len() + 1, &mut call_spans) {
                    events.push(event);
                }
            }
            Ok(_) => {}
            Err(_) => invalid = Some(line_number),
        }
    }
    Ok((events, cwd))
}

fn parse_record(
    record: &Map<String, Value>,
    seq: usize,
    call_spans: &mut BTreeMap<String, String>,
) -> Option<RawAdapterEvent> {
    let payload = record.get("payload")?.as_object()?;
    match record.get("type")?.as_str()? {
        "response_item" => return parse_response_item(record, payload, seq, call_spans),
        "event_msg" => {}
        _ => return None,
    }
    let (span_id, event_type, raw_content) = match payload.get("type")?.as_str()? {
        "task_complete" => {
            let turn_id = payload
                .get("turn_id")
                .and_then(Value::as_str)
                .map_or_else(|| seq.to_string(), str::to_owned);
            (
                format!("codex:turn_complete:{turn_id}"),
                EventType::Message,
                "task_complete".to_owned(),
            )
        }
        "error" => (
            format!("codex:error:{seq}"),
            EventType::Error,
            stringify_field(payload.get("message")),
        ),
        _ => return None,
    };
    Some(RawAdapterEvent {
        span_id,
        parent_span_id: None,
        ts: record
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        source: "codex".to_owned(),
        actor: Actor::System,
        event_type,
        tool_name: None,
        exit_code: None,
        tokens: None,
        duration_ms: payload.get("duration_ms").and_then(Value::as_u64),
        raw_content,
        reasoning: None,
    })
}

fn extract_message_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => {
            let mut parts = Vec::new();
            for item in items {
                match item {
                    Value::String(s) => parts.push(s.as_str()),
                    Value::Object(obj) => {
                        let txt = obj
                            .get("text")
                            .or_else(|| obj.get("input_text"))
                            .or_else(|| obj.get("output_text"))
                            .and_then(Value::as_str);
                        if let Some(t) = txt {
                            parts.push(t);
                        }
                    }
                    _ => {}
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn stringify_field(val: Option<&Value>) -> String {
    match val {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn extract_meta_exit_code(value: &Value) -> Option<i32> {
    value
        .get("exit_code")
        .or_else(|| value.get("metadata")?.get("exit_code"))
        .and_then(numeric_exit_code)
}

fn parse_exit_code(raw_output: Option<&Value>, content: &str) -> Option<i32> {
    static CODE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(v) = raw_output.and_then(extract_meta_exit_code) {
        return Some(v);
    }
    if raw_output.is_some_and(Value::is_string)
        && content.trim_start().starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<Value>(content)
        && let Some(v) = extract_meta_exit_code(&parsed)
    {
        return Some(v);
    }
    let pattern = CODE
        .get_or_init(|| Regex::new(r"^(?:Process exited with code:?|Exit code:)\s*(-?\d+)\b").ok())
        .as_ref()?;
    content.lines().take(6).find_map(|line| {
        pattern
            .captures(line.trim_start())?
            .get(1)?
            .as_str()
            .parse()
            .ok()
    })
}

fn parse_tool_output_item(
    payload: &Map<String, Value>,
    seq: usize,
    ts: String,
    call_spans: &BTreeMap<String, String>,
) -> RawAdapterEvent {
    let call_id = payload.get("call_id").and_then(Value::as_str).unwrap_or("");
    let out_val = payload.get("output");
    let content = stringify_field(out_val);
    let exit_code = payload
        .get("exit_code")
        .and_then(numeric_exit_code)
        .or_else(|| parse_exit_code(out_val, &content));
    let event_type = if exit_code.is_some_and(|c| c != 0) {
        EventType::Error
    } else {
        EventType::ToolResult
    };
    let out_suffix = if call_id.is_empty() {
        seq.to_string()
    } else {
        call_id.to_owned()
    };
    RawAdapterEvent {
        span_id: format!("codex:out:{out_suffix}"),
        parent_span_id: call_spans.get(call_id).cloned(),
        ts,
        source: "codex".to_owned(),
        actor: Actor::Tool,
        event_type,
        tool_name: None,
        exit_code,
        tokens: None,
        duration_ms: None,
        raw_content: content,
        reasoning: None,
    }
}

fn parse_response_item(
    rec: &Map<String, Value>,
    payload: &Map<String, Value>,
    seq: usize,
    call_spans: &mut BTreeMap<String, String>,
) -> Option<RawAdapterEvent> {
    let ptype = payload.get("type").and_then(Value::as_str).unwrap_or("");
    let ts = rec
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let item_id = payload
        .get("id")
        .or_else(|| payload.get("call_id"))
        .and_then(Value::as_str)
        .map_or_else(
            || {
                let ord = rec
                    .get("ordinal")
                    .and_then(Value::as_u64)
                    .map_or_else(|| seq.to_string(), |v| v.to_string());
                format!("ord_{ord}")
            },
            str::to_owned,
        );
    let span_id = format!("codex:{item_id}");

    match ptype {
        "message" => {
            let role = payload
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("assistant");
            let actor = match role {
                "user" => Actor::User,
                "assistant" => Actor::Assistant,
                "system" | "developer" => Actor::System,
                _ => return None,
            };
            let text = extract_message_text(payload.get("content"));
            if text.is_empty() {
                return None;
            }
            Some(RawAdapterEvent {
                span_id,
                parent_span_id: None,
                ts,
                source: "codex".to_owned(),
                actor,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                tokens: None,
                duration_ms: None,
                raw_content: text,
                reasoning: None,
            })
        }
        "custom_tool_call" | "function_call" => {
            let call_id = payload
                .get("call_id")
                .and_then(Value::as_str)
                .unwrap_or(&item_id)
                .to_owned();
            call_spans.insert(call_id, span_id.clone());
            let raw_in = if ptype == "custom_tool_call" {
                payload.get("input")
            } else {
                payload.get("arguments")
            };
            let tool_name = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(ptype)
                .to_owned();
            Some(RawAdapterEvent {
                span_id,
                parent_span_id: None,
                ts,
                source: "codex".to_owned(),
                actor: Actor::Assistant,
                event_type: EventType::ToolCall,
                tool_name: Some(tool_name),
                exit_code: None,
                tokens: None,
                duration_ms: None,
                raw_content: stringify_field(raw_in),
                reasoning: None,
            })
        }
        "custom_tool_call_output" | "function_call_output" => {
            Some(parse_tool_output_item(payload, seq, ts, call_spans))
        }
        _ => None,
    }
}
