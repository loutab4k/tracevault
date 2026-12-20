use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::Value;
use tv_spec::{Actor, EventType};

use super::{malformed, nonempty};
use crate::{AdapterError, RawAdapterEvent};

const REDACTED: &str = "[redacted_thinking]";

#[derive(Deserialize)]
enum Message {
    User {
        id: Option<Value>,
        content: Vec<UserPart>,
    },
    Agent {
        content: Vec<AgentPart>,
        #[serde(default)]
        tool_results: BTreeMap<String, ToolResult>,
    },
    Resume,
    Compaction(Compaction),
}

#[derive(Deserialize)]
enum Compaction {
    Summary(String),
    ProviderNative(IgnoredAny),
}

#[derive(Deserialize)]
enum UserPart {
    Text(String),
    Mention { content: String },
    Image(IgnoredAny),
}

#[derive(Deserialize)]
enum AgentPart {
    Text(String),
    Thinking { text: String },
    RedactedThinking(IgnoredAny),
    ToolUse(ToolUse),
}

#[derive(Deserialize)]
struct LegacyMessage {
    role: String,
    text: Option<String>,
    context: Option<String>,
    #[serde(default)]
    segments: Vec<Segment>,
    #[serde(default)]
    tool_uses: Vec<ToolUse>,
    #[serde(default)]
    tool_results: Vec<ToolResult>,
}

#[derive(Deserialize)]
#[serde(tag = "type")]
enum Segment {
    #[serde(rename = "text")]
    Text {
        text: String,
    },
    #[serde(rename = "thinking")]
    Thinking {
        text: String,
    },
    RedactedThinking,
}

#[derive(Deserialize)]
struct ToolUse {
    id: String,
    name: String,
    raw_input: Option<String>,
    #[serde(default, deserialize_with = "present_input")]
    input: Option<Value>,
}

fn present_input<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct ToolResult {
    tool_use_id: Option<String>,
    tool_name: Option<String>,
    is_error: bool,
    content: Option<Value>,
    output: Option<Value>,
}

fn display(value: Value) -> String {
    match value {
        Value::String(text) => text,
        Value::Null => String::new(),
        value => value.to_string(),
    }
}

fn result_part(value: Value) -> String {
    if let Some(text) = value.get("Text").and_then(Value::as_str) {
        return text.to_owned();
    }
    display(value)
}

fn result_content(content: Option<Value>, output: Option<Value>) -> String {
    let text = match content {
        Some(Value::Array(parts)) => parts
            .into_iter()
            .map(result_part)
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        Some(value) => result_part(value),
        None => String::new(),
    };
    if text.is_empty() {
        output.map(display).unwrap_or_default()
    } else {
        text
    }
}

fn total_tokens(usage: Option<&Value>) -> Result<Option<u64>, AdapterError> {
    let Some(usage) = usage.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let mut total = None;
    for field in [
        "input_tokens",
        "output_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
    ] {
        if let Some(value) = usage.get(field) {
            let count = value
                .as_u64()
                .ok_or_else(|| malformed("invalid token count"))?;
            total = Some(
                count
                    .checked_add(total.unwrap_or_default())
                    .ok_or_else(|| malformed("token count overflow"))?,
            );
        }
    }
    Ok(total)
}

struct Transcript<'a> {
    timestamp: &'a str,
    events: Vec<RawAdapterEvent>,
    calls: BTreeMap<String, usize>,
}

impl Transcript<'_> {
    fn event(&self, actor: Actor, event_type: EventType, raw_content: String) -> RawAdapterEvent {
        RawAdapterEvent {
            span_id: format!("zed:message:{}", self.events.len()),
            parent_span_id: None,
            ts: self.timestamp.to_owned(),
            source: "zed".to_owned(),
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

    fn text(&mut self, actor: Actor, text: String) {
        if !text.is_empty() {
            self.events
                .push(self.event(actor, EventType::Message, text));
        }
    }

    fn thinking(&mut self, actor: Actor, text: String) {
        let mut event = self.event(actor, EventType::Message, String::new());
        event.reasoning = Some(text);
        self.events.push(event);
    }

    fn call(&mut self, tool: ToolUse) -> Result<(), AdapterError> {
        if tool.id.is_empty() || tool.name.is_empty() {
            return Err(malformed("missing tool id or name"));
        }
        let input = tool
            .raw_input
            .filter(|s| !s.is_empty())
            .or_else(|| tool.input.map(|value| value.to_string()))
            .unwrap_or_default();
        let mut event = self.event(Actor::Assistant, EventType::ToolCall, input);
        event.span_id = format!("zed:tool:{}", tool.id);
        event.tool_name = Some(tool.name);
        self.calls.insert(tool.id, self.events.len());
        self.events.push(event);
        Ok(())
    }

    fn results(
        &mut self,
        results: impl IntoIterator<Item = ToolResult>,
    ) -> Result<(), AdapterError> {
        let mut ordered = Vec::new();
        for mut result in results {
            let id = result
                .tool_use_id
                .take()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| malformed("missing tool result id"))?;
            let position = self.calls.remove(&id).unwrap_or(usize::MAX);
            ordered.push((position, id, result));
        }
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (position, id, result) in ordered {
            let kind = if result.is_error {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            let mut event = self.event(
                Actor::Tool,
                kind,
                result_content(result.content, result.output),
            );
            event.span_id = format!("zed:result:{id}");
            event.parent_span_id = Some(format!("zed:tool:{id}"));
            event.tool_name = result
                .tool_name
                .filter(|s| !s.is_empty())
                .or_else(|| self.events.get(position)?.tool_name.clone());
            event.exit_code = Some(i32::from(result.is_error));
            self.events.push(event);
        }
        Ok(())
    }

    fn current(&mut self, message: Message, usage: Option<&Value>) -> Result<(), AdapterError> {
        match message {
            Message::User { id, content } => {
                let text = content
                    .into_iter()
                    .filter_map(|part| match part {
                        UserPart::Text(text) | UserPart::Mention { content: text } => Some(text),
                        UserPart::Image(_) => None,
                    })
                    .filter(|s| nonempty(s).is_some())
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut event = self.event(Actor::User, EventType::Message, text);
                let key = id.map(display);
                event.tokens = total_tokens(key.as_deref().and_then(|id| usage?.get(id)))?;
                self.events.push(event);
            }
            Message::Agent {
                content,
                tool_results,
            } => {
                for part in content {
                    match part {
                        AgentPart::Text(text) => self.text(Actor::Assistant, text),
                        AgentPart::Thinking { text } => self.thinking(Actor::Assistant, text),
                        AgentPart::RedactedThinking(_) => {
                            self.thinking(Actor::Assistant, REDACTED.to_owned());
                        }
                        AgentPart::ToolUse(tool) => self.call(tool)?,
                    }
                }
                self.results(tool_results.into_iter().map(|(key, mut result)| {
                    result.tool_use_id.get_or_insert(key);
                    result
                }))?;
            }
            Message::Compaction(Compaction::Summary(text)) => self.text(Actor::System, text),
            Message::Resume | Message::Compaction(Compaction::ProviderNative(_)) => {}
        }
        Ok(())
    }

    fn legacy(
        &mut self,
        msg: LegacyMessage,
        versionless: bool,
        usage: Option<&Value>,
    ) -> Result<(), AdapterError> {
        let actor = match msg.role.as_str() {
            "user" | "User" => Actor::User,
            "assistant" | "Assistant" => Actor::Assistant,
            "system" | "System" => Actor::System,
            _ => return Err(malformed("invalid message role")),
        };
        let first = self.events.len();
        if versionless {
            self.text(
                actor,
                msg.text
                    .ok_or_else(|| malformed("missing legacy message text"))?,
            );
        } else if msg.segments.is_empty() && actor == Actor::User {
            self.text(actor, msg.context.unwrap_or_default());
        } else {
            for segment in msg.segments {
                match segment {
                    Segment::Text { text } => self.text(actor, text),
                    Segment::Thinking { text } => self.thinking(actor, text),
                    Segment::RedactedThinking => self.thinking(actor, REDACTED.to_owned()),
                }
            }
        }
        for tool in msg.tool_uses {
            self.call(tool)?;
        }
        if actor == Actor::Assistant
            && let Some(event) = self.events.get_mut(first)
        {
            event.tokens = total_tokens(usage)?;
        }
        self.results(msg.tool_results)
    }
}

pub(super) fn parse(thread: &Value, timestamp: &str) -> Result<Vec<RawAdapterEvent>, AdapterError> {
    let messages = thread
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("missing or invalid messages"))?;
    let version = match thread.get("version") {
        None => None,
        Some(value) => match value.as_str() {
            Some(version @ ("0.3.0" | "0.2.0" | "0.1.0")) => Some(version),
            _ => return Err(malformed("unsupported thread version")),
        },
    };
    let usage = thread.get("request_token_usage");
    let mut transcript = Transcript {
        timestamp,
        events: Vec::new(),
        calls: BTreeMap::new(),
    };
    for (index, value) in messages.iter().enumerate() {
        let invalid = |_| malformed(&format!("invalid message at index {index}"));
        if version == Some("0.3.0") {
            transcript.current(Message::deserialize(value).map_err(invalid)?, usage)?;
        } else {
            transcript.legacy(
                LegacyMessage::deserialize(value).map_err(invalid)?,
                version.is_none(),
                usage.and_then(|u| u.get(index)),
            )?;
        }
    }
    if transcript.events.iter().all(|e| e.tokens.is_none())
        && let Some(event) = transcript
            .events
            .iter_mut()
            .rfind(|e| e.actor == Actor::Assistant)
    {
        event.tokens = total_tokens(thread.get("cumulative_token_usage"))?;
    }
    Ok(transcript.events)
}
