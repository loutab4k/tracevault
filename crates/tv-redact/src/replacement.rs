use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;

pub(crate) fn apply(text: &mut Cow<'_, str>, rule: impl FnOnce(&str) -> Cow<'_, str>) -> bool {
    if let Cow::Owned(next) = rule(text) {
        *text = Cow::Owned(next);
        true
    } else {
        false
    }
}

pub(crate) fn replace_all_counted<'a>(
    text: &'a str,
    mut matches: impl Iterator<Item = Range<usize>>,
    label: &str,
    counts: &mut BTreeMap<String, usize>,
) -> Cow<'a, str> {
    let Some(first) = matches.next() else {
        return Cow::Borrowed(text);
    };
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut hits = 0;
    for range in std::iter::once(first).chain(matches) {
        output.push_str(&text[cursor..range.start]);
        output.push_str("[REDACTED:");
        output.push_str(label);
        output.push(']');
        cursor = range.end;
        hits += 1;
    }
    output.push_str(&text[cursor..]);
    let category = match label {
        "PRIVATE_KEY_UNCLOSED" => "PRIVATE_KEY",
        other => other,
    };
    *counts.entry(category.to_owned()).or_default() += hits;
    Cow::Owned(output)
}
