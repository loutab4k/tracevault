use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;

use regex::Regex;

use crate::entropy::{is_placeholder, placeholder_len};
use crate::replacement::replace_all_counted;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Context {
    Environment,
    Json,
    Header,
    Option,
    CurlUser,
}

impl Context {
    pub(super) fn redact<'a>(
        self,
        text: &'a str,
        prefix: &Regex,
        counts: &mut BTreeMap<String, usize>,
    ) -> Cow<'a, str> {
        let label = match self {
            Self::Environment => "ENV_SECRET",
            Self::Json => "JSON_SECRET",
            Self::Header => "AUTH_HEADER",
            Self::Option | Self::CurlUser => "CLI_SECRET",
        };
        let mut through = 0;
        let mut curl = CurlScope::default();
        let matches = prefix.find_iter(text).filter_map(|m| {
            if m.start() < through {
                return None;
            }
            if self == Self::CurlUser && !curl.is_user_option(text, m) {
                return None;
            }
            if matches!(self, Self::Option | Self::CurlUser)
                && (!option_boundary(&text[..m.start()]) || text[m.end()..].starts_with("--"))
            {
                return None;
            }
            let range = self.value_range(text, m.end())?;
            let value = &text[range.clone()];
            through = range.end;
            if value.is_empty() || is_placeholder(value) {
                return None;
            }
            if self == Self::Option && is_reference(value) {
                return None;
            }
            if self == Self::CurlUser {
                let (_, password) = value.split_once(':')?;
                if password.is_empty() {
                    return None;
                }
            }
            Some(range)
        });
        replace_all_counted(text, matches, label, counts)
    }

    fn value_range(self, text: &str, start: usize) -> Option<Range<usize>> {
        let tail = &text[start..];
        if let Some((contents, _)) = quoted_value(text, start) {
            return Some(contents);
        }
        if self == Self::Json {
            return None;
        }
        let mut length = placeholder_len(tail).unwrap_or_default();
        length += tail[length..]
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '\\' | ';' | '|' | '&')
                    || (self == Self::Environment && matches!(c, '#' | '}' | ')' | ']'))
            })
            .unwrap_or(tail.len() - length);
        let mut end = start + length;
        if self == Self::CurlUser
            && text[start..end].ends_with(':')
            && let Some((_, closing)) = quoted_value(text, end)
        {
            end = closing;
        }
        Some(start..end)
    }
}

#[derive(Default)]
struct CurlScope {
    active: bool,
    quoted_until: usize,
}

impl CurlScope {
    fn is_user_option(&mut self, text: &str, item: regex::Match<'_>) -> bool {
        let token = item.as_str();
        if token.starts_with('-') {
            return self.active;
        }
        let before = &text[..item.start()];
        if token.eq_ignore_ascii_case("curl") {
            self.active |= option_boundary(before) || before.ends_with('/');
        } else if self.active && item.start() >= self.quoted_until {
            if token.ends_with(['"', '\'']) {
                if (option_boundary(before) || before.ends_with('='))
                    && let Some((_, end)) = quoted_value(text, item.start())
                {
                    self.quoted_until = end;
                }
            } else {
                self.active = false;
            }
        }
        false
    }
}

fn quoted_value(text: &str, start: usize) -> Option<(Range<usize>, usize)> {
    let opening_slashes = text[start..].bytes().take_while(|&b| b == b'\\').count();
    let quote = *text.as_bytes().get(start + opening_slashes)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let from = start + opening_slashes + 1;
    let mut slashes = 0;
    for (offset, byte) in text[from..].bytes().enumerate() {
        if byte == b'\\' {
            slashes += 1;
            continue;
        }
        if byte == quote
            && slashes >= opening_slashes
            && (slashes - opening_slashes).is_multiple_of(2 * (opening_slashes + 1))
        {
            let closing = from + offset;
            return Some((from..closing - opening_slashes, closing + 1));
        }
        if matches!(byte, b'\r' | b'\n') {
            return Some((from..from + offset, from + offset));
        }
        slashes = 0;
    }
    Some((from..text.len(), text.len()))
}

fn option_boundary(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    matches!(
        bytes,
        [] | [
            ..,
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'"' | b'\'' | b'(' | b'['
        ] | [.., b'\\', b'n' | b'r' | b't']
    )
}

fn is_reference(value: &str) -> bool {
    let reference = value
        .strip_prefix('$')
        .map(|name| {
            name.strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .unwrap_or(name)
        })
        .or_else(|| value.strip_prefix('<').and_then(|s| s.strip_suffix('>')));
    reference.is_some_and(|name| {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}
