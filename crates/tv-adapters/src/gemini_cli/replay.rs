use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::non_blank;

#[derive(Default)]
pub(super) struct Conversation {
    pub(super) metadata: Map<String, Value>,
    order: Vec<String>,
    messages: BTreeMap<String, Value>,
}

impl Conversation {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let mut state = Self::default();
        for line in bytes.split(|byte| *byte == b'\n') {
            if !line.iter().all(u8::is_ascii_whitespace)
                && let Ok(Value::Object(record)) = serde_json::from_slice(line)
            {
                state.apply(record);
            }
        }
        if state.field("sessionId").is_none() {
            let Value::Object(legacy) = serde_json::from_slice(bytes).ok()? else {
                return None;
            };
            legacy.get("sessionId").and_then(non_blank)?;
            state = Self::default();
            state.merge(legacy, true);
        }
        Some(state)
    }

    pub(super) fn field(&self, key: &str) -> Option<&str> {
        self.metadata.get(key).and_then(non_blank)
    }

    pub(super) fn messages(&self) -> impl DoubleEndedIterator<Item = &Value> {
        self.order.iter().filter_map(|id| self.messages.get(id))
    }

    fn apply(&mut self, mut record: Map<String, Value>) {
        if let Some(id) = record.get("$rewindTo").and_then(Value::as_str) {
            let start = self
                .order
                .iter()
                .position(|key| key == id)
                .unwrap_or_default();
            for key in self.order.drain(start..) {
                self.messages.remove(&key);
            }
        } else if let Some(Value::Object(patch)) = record.get_mut("$patch") {
            self.patch(patch);
        } else if record.get("id").is_some_and(Value::is_string) && !record.contains_key("$patch") {
            self.upsert(Value::Object(record));
        } else if let Some(Value::Object(update)) = record.remove("$set") {
            self.merge(update, true);
        } else if record.get("sessionId").is_some_and(Value::is_string)
            && record.get("projectHash").is_some_and(Value::is_string)
        {
            self.merge(record, false);
        }
    }

    fn merge(&mut self, mut fields: Map<String, Value>, replace: bool) {
        if let Some(Value::Array(messages)) = fields.remove("messages") {
            if replace {
                self.messages.clear();
                self.order.clear();
            }
            for message in messages {
                self.upsert(message);
            }
        }
        self.metadata.extend(fields);
    }

    fn upsert(&mut self, message: Value) {
        let Some(id) = message.get("id").and_then(Value::as_str) else {
            return;
        };
        if message.get("$patch").is_some() {
            return;
        }
        if !self.messages.contains_key(id) {
            self.order.push(id.to_owned());
        }
        self.messages.insert(id.to_owned(), message);
    }

    fn patch(&mut self, patch: &mut Map<String, Value>) {
        self.update(patch);
        if let Some(Value::Array(updates)) = patch.get_mut("updates") {
            for update in updates.iter_mut().filter_map(Value::as_object_mut) {
                self.update(update);
            }
        }
        if let Some(Value::Array(ids)) = patch.get("removeIds") {
            for id in ids.iter().filter_map(Value::as_str) {
                self.messages.remove(id);
            }
            self.order.retain(|id| self.messages.contains_key(id));
        }
        if let Some(Value::Array(ids)) = patch.get("orderIds") {
            let mut moved = BTreeSet::new();
            let tail: Vec<_> = ids
                .iter()
                .filter_map(Value::as_str)
                .filter(|&id| self.messages.contains_key(id) && moved.insert(id))
                .map(str::to_owned)
                .collect();
            self.order.retain(|id| !moved.contains(id.as_str()));
            self.order.extend(tail);
        }
    }

    fn update(&mut self, update: &mut Map<String, Value>) {
        let Some(message) = update
            .get("id")
            .and_then(Value::as_str)
            .and_then(|id| self.messages.get_mut(id))
            .and_then(Value::as_object_mut)
        else {
            return;
        };
        if let Some(content) = update.remove("content") {
            message.insert("content".to_owned(), content);
        }
        if message.get("type").and_then(Value::as_str) == Some("gemini")
            && let Some(Value::Array(calls)) = message.get_mut("toolCalls")
            && let Some(Value::Array(changes)) = update.get_mut("toolCalls")
        {
            patch_results(calls, changes);
        }
    }
}

fn patch_results(calls: &mut [Value], changes: &mut [Value]) {
    let mut results = BTreeMap::new();
    for change in changes.iter_mut().filter_map(Value::as_object_mut) {
        if let Some(result) = change.remove("result")
            && let Some(id) = change.get("id").and_then(Value::as_str)
        {
            results.insert(id, result);
        }
    }
    for call in calls.iter_mut().filter_map(Value::as_object_mut) {
        if let Some(id) = call.get("id").and_then(Value::as_str)
            && let Some(result) = results.remove(id)
        {
            call.insert("result".to_owned(), result);
        }
    }
}
