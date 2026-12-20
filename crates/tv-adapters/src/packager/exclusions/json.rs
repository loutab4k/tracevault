use std::fmt;
use std::path::Path;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use super::{ExcludedPaths, MAX_PATH_DEPTH};

#[derive(Clone, Copy)]
enum Field {
    Path,
    Command,
    Other,
}

#[derive(Clone, Copy)]
struct Probe<'a> {
    rules: &'a ExcludedPaths,
    cwd: Option<&'a Path>,
    depth: u8,
    field: Field,
}

pub(super) fn matches(
    rules: &ExcludedPaths,
    text: &str,
    cwd: Option<&Path>,
    depth: u8,
) -> serde_json::Result<bool> {
    let mut decoder = serde_json::Deserializer::from_str(text);
    let probe = Probe {
        rules,
        cwd,
        depth,
        field: Field::Other,
    };
    loop {
        if probe.deserialize(&mut decoder)? {
            return Ok(true);
        }
        if decoder.end().is_ok() {
            return Ok(false);
        }
    }
}

impl<'de> DeserializeSeed<'de> for Probe<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<bool, D::Error> {
        if self.depth >= MAX_PATH_DEPTH {
            return Err(serde::de::Error::custom(
                "tool payload nesting limit exceeded",
            ));
        }
        decoder.deserialize_any(Self {
            depth: self.depth + 1,
            ..self
        })
    }
}

impl<'de> Visitor<'de> for Probe<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("tool arguments or result")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut found = false;
        while let Some(key) = map.next_key::<String>()? {
            let field = match key.as_str() {
                "path" | "paths" | "file_path" | "filePath" | "file" | "files" | "target"
                | "filename" | "fileName" | "old_path" | "new_path" => Field::Path,
                "cmd" | "command" | "argv" | "args" | "arguments" | "input" => Field::Command,
                _ => Field::Other,
            };
            found |= map.next_value_seed(Self { field, ..self })?;
        }
        Ok(found)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        let mut found = false;
        while let Some(hit) = seq.next_element_seed(self)? {
            found |= hit;
        }
        Ok(found)
    }

    fn visit_str<E>(self, text: &str) -> Result<bool, E> {
        let matched = match self.field {
            Field::Path => self.rules.path_matches(text, self.cwd),
            Field::Command => self.rules.command_matches(text, self.cwd),
            Field::Other => false,
        };
        Ok(matched || self.rules.content_matches(text, self.cwd, self.depth))
    }

    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }
}
