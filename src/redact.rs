//! Redaction of nested JSON, shared by every adapter.
use crate::rules::{scan, Level};
use crate::state::Allowlist;
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub fn marker(name: &str) -> String {
    format!("[REDACTED by clipboard-guard: {name}]")
}

/// Any guard marker. `$` excludes source code that builds the marker from a template.
pub fn has_marker(text: &str) -> bool {
    static MARKER: OnceLock<Regex> = OnceLock::new();
    MARKER
        .get_or_init(|| Regex::new(r"\[REDACTED by clipboard-guard: [A-Za-z][^\]$\n]*\]").expect("built-in pattern"))
        .is_match(text)
}

#[derive(Default)]
pub struct Found {
    pub high: BTreeSet<&'static str>,
    pub medium: BTreeSet<&'static str>,
}

pub fn text(input: &str, allow: &Allowlist, found: &mut Found) -> String {
    let mut out = String::with_capacity(input.len());
    let mut done = 0;
    for finding in scan(input, allow) {
        if finding.level == Level::Medium {
            found.medium.insert(finding.name);
            continue;
        }
        found.high.insert(finding.name);
        out.push_str(&input[done..finding.start]);
        out.push_str(&marker(finding.name));
        done = finding.end;
    }
    out.push_str(&input[done..]);
    out
}

/// Replaces high findings in every nested string value.
pub fn value(input: &mut Value, allow: &Allowlist, found: &mut Found) {
    match input {
        Value::String(s) => *s = text(s, allow, found),
        Value::Array(items) => items.iter_mut().for_each(|item| value(item, allow, found)),
        Value::Object(map) => {
            // Image data is base64; a chance match would corrupt it.
            if map.get("type").and_then(Value::as_str) != Some("image") {
                map.values_mut().for_each(|item| value(item, allow, found));
            }
        }
        _ => {}
    }
}
