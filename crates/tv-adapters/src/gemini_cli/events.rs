use std::collections::BTreeSet;

use serde_json::Value;
use tv_spec::{Actor, EventType};

use super::{SOURCE, non_blank, replay::Conversation};
use crate::RawAdapterEvent;

fn field<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object.get(key).and_then(non_blank)
}

fn part_text(part: &Value) -> Option<String> {
    if let Some(text) = part.as_str().or_else(|| part.get("text")?.as_str()) {
        return Some(text.to_owned());
    }
    let response = part.get("functionResponse")?;
    let payload = response.get("response").unwrap_or(response);
    Some(
        payload
            .as_str()
            .or_else(|| field(payload, "output"))
            .or_else(|| field(payload, "error"))
            .map_or_else(|| payload.to_string(), str::to_owned),
    )
}

fn parts(value: &Value) -> Option<String> {
    let text = match value {
        Value::Array(list) => list.iter().filter_map(part_text).collect(),
        _ => part_text(value)?,
    };
    (!text.trim().is_empty()).then_some(text)
}

pub(super) fn message_text(message: &Value) -> Option<String> {
    message
        .get("content")
        .and_then(parts)
        .or_else(|| message.get("displayContent").and_then(parts))
}

fn event(
    span_id: String,
    timestamp: &str,
    actor: Actor,
    event_type: EventType,
    raw_content: String,
) -> RawAdapterEvent {
    RawAdapterEvent {
        span_id,
        parent_span_id: None,
        ts: timestamp.to_owned(),
        source: SOURCE.to_owned(),
        actor,
        event_type,
        tool_name: None,
        exit_code: None,
        tokens: None,
        duration_ms: None,
        raw_content,
        reasoning: None,
    }
}

fn thoughts(message: &Value, id: &str, timestamp: &str, events: &mut Vec<RawAdapterEvent>) {
    let Some(list) = message.get("thoughts").and_then(Value::as_array) else {
        return;
    };
    for (index, thought) in list.iter().enumerate() {
        let reasoning = [field(thought, "subject"), field(thought, "description")]
            .into_iter()
            .flatten()
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("\n");
        if reasoning.is_empty() {
            continue;
        }
        let mut item = event(
            format!("{SOURCE}:thought:{id}:{index}"),
            field(thought, "timestamp").unwrap_or(timestamp),
            Actor::Assistant,
            EventType::Message,
            String::new(),
        );
        item.reasoning = Some(reasoning);
        events.push(item);
    }
}

fn result_text(value: &Value) -> Option<String> {
    if value.is_null() || value.as_array().is_some_and(Vec::is_empty) {
        return None;
    }
    parts(value).or_else(|| (!value.is_string()).then(|| value.to_string()))
}

fn tool(call: &Value, timestamp: &str, events: &mut Vec<RawAdapterEvent>) {
    let Some(id) = field(call, "id") else {
        return;
    };
    let name = field(call, "name")
        .or_else(|| field(call, "displayName"))
        .unwrap_or("tool");
    let timestamp = field(call, "timestamp").unwrap_or(timestamp);
    let span = format!("{SOURCE}:tool:{id}");
    let mut request = event(
        span.clone(),
        timestamp,
        Actor::Assistant,
        EventType::ToolCall,
        call.get("args").map_or_else(String::new, Value::to_string),
    );
    request.tool_name = Some(name.to_owned());
    events.push(request);

    let (kind, code) = match field(call, "status") {
        Some("error" | "failed" | "cancelled") => (EventType::Error, Some(1)),
        Some("success" | "completed") => (EventType::ToolResult, Some(0)),
        _ => (EventType::ToolResult, None),
    };
    let result = call.get("result").filter(|v| !v.is_null());
    let display = call.get("resultDisplay").filter(|v| !v.is_null());
    if result.is_none() && display.is_none() && kind != EventType::Error {
        return;
    }
    let content = result
        .and_then(result_text)
        .or_else(|| display.and_then(result_text));
    let mut response = event(
        format!("{SOURCE}:res:{id}"),
        timestamp,
        Actor::Tool,
        kind,
        content.unwrap_or_default(),
    );
    response.parent_span_id = Some(span);
    response.tool_name = Some(name.to_owned());
    response.exit_code = code;
    events.push(response);
}

fn gemini_turn(message: &Value, id: &str, timestamp: &str, events: &mut Vec<RawAdapterEvent>) {
    let first = events.len();
    thoughts(message, id, timestamp, events);
    let tokens = message.pointer("/tokens/total").and_then(Value::as_u64);
    let content = message_text(message);
    let token_index = if content.is_some() {
        events.len()
    } else {
        first
    };
    if let Some(text) = content {
        events.push(event(
            format!("{SOURCE}:{id}"),
            timestamp,
            Actor::Assistant,
            EventType::Message,
            text,
        ));
    }
    if let Some(calls) = message.get("toolCalls").and_then(Value::as_array) {
        for call in calls {
            tool(call, timestamp, events);
        }
    }
    if events.len() == first && tokens.is_some() {
        events.push(event(
            format!("{SOURCE}:{id}"),
            timestamp,
            Actor::Assistant,
            EventType::Message,
            String::new(),
        ));
    }
    if let Some(item) = events.get_mut(token_index) {
        item.tokens = tokens;
    }
}

pub(super) fn collect(record: &Conversation) -> (Vec<RawAdapterEvent>, Vec<String>) {
    let mut events = Vec::new();
    let mut models = Vec::new();
    let mut seen = BTreeSet::new();
    for message in record.messages() {
        let id = field(message, "id").unwrap_or_default();
        let timestamp = field(message, "timestamp").unwrap_or_default();
        let (actor, kind) = match field(message, "type") {
            Some("gemini") => {
                if let Some(model) = field(message, "model")
                    && seen.insert(model)
                {
                    models.push(model.to_owned());
                }
                gemini_turn(message, id, timestamp, &mut events);
                continue;
            }
            Some("user") => (Actor::User, EventType::Message),
            Some("error") => (Actor::System, EventType::Error),
            Some("info" | "warning") => (Actor::System, EventType::Message),
            _ => continue,
        };
        events.push(event(
            format!("{SOURCE}:{id}"),
            timestamp,
            actor,
            kind,
            message_text(message).unwrap_or_default(),
        ));
    }
    if let Some(model) = record
        .metadata
        .get("subagentMetadata")
        .and_then(|m| field(m, "model"))
        && seen.insert(model)
    {
        models.push(model.to_owned());
    }
    (events, models)
}
