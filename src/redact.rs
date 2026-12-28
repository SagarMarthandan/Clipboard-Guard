//! Redaction of nested JSON, shared by every adapter.
use crate::rules::{scan, Level};
use crate::state::Allowlist;
use crate::views;
use regex::Regex;
use serde_json::{Map, Value};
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

/// One long unbroken run of base64, such as an image. Scanning it would corrupt it on a
/// chance match. Anything with line breaks is scanned, so lists of values are not skipped.
fn is_binary(s: &str) -> bool {
    let body = match s.strip_prefix("data:").and_then(|url| url.split_once(";base64,")) {
        // A short media type with nothing detected in it, so the header cannot hide a value.
        Some((kind, body))
            if kind.len() < 64
                && ["image/", "audio/", "video/", "font/", "application/"].iter().any(|k| kind.starts_with(k))
                && scan(kind, &Allowlist::default()).is_empty() =>
        {
            body
        }
        _ => s,
    };
    body.len() >= 256
        && body.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        // Encoded text, such as a whole .env file, is scanned.
        && views::decoded(body).is_none()
}

/// Some secrets are only recognisable next to their name, as in {"SecretAccessKey": "..."} or
/// the arguments "--token", "...". Scans `name`, `separator` and `value` as one text.
fn named(name: &str, separator: char, value: &str, allow: &Allowlist, found: &mut Found) -> Option<String> {
    let joined = format!("{name}{separator}{value}");
    let offset = name.len() + separator.len_utf8();
    let mut out = value.to_string();
    let mut changed = false;
    // Back to front, so earlier offsets stay valid.
    for finding in scan(&joined, allow).into_iter().rev() {
        if finding.level == Level::High && finding.start >= offset {
            found.high.insert(finding.name);
            // Here the whole string is the value, so ";" or a space does not end a password.
            let whole = finding.start == offset && ["secret-value", "cli-secret"].contains(&finding.rule);
            let end = if whole { joined.len() } else { finding.end };
            out.replace_range(finding.start - offset..end - offset, &marker(finding.name));
            changed = true;
        }
    }
    changed.then_some(out)
}

/// Replaces high findings in every nested key, string and number.
pub fn value(input: &mut Value, allow: &Allowlist, found: &mut Found) {
    match input {
        Value::String(s) if !is_binary(s) => *s = text(s, allow, found),
        Value::Number(n) => {
            let digits = n.to_string();
            let redacted = text(&digits, allow, found);
            if redacted != digits {
                *input = Value::String(redacted);
            }
        }
        Value::Array(items) => {
            let mut flag: Option<String> = None;
            for item in items {
                // The flag is kept as written: it is not the secret.
                let next = item.as_str().filter(|s| s.starts_with("--") && s.len() < 40).map(str::to_string);
                if let (Some(flag), Value::String(s)) = (&flag, &mut *item) {
                    if let Some(redacted) = (!is_binary(s)).then(|| named(flag, ' ', s, allow, found)).flatten() {
                        *s = redacted;
                    }
                }
                value(item, allow, found);
                flag = next;
            }
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, mut item) in std::mem::take(map) {
                value(&mut item, allow, found);
                // A header such as Set-Cookie can be a list of values.
                let strings: Vec<&mut Value> = match &mut item {
                    Value::Array(items) => items.iter_mut().collect(),
                    other => vec![other],
                };
                for entry in strings {
                    if let Value::String(s) = entry {
                        if let Some(redacted) = (!is_binary(s)).then(|| named(&key, '=', s, allow, found)).flatten() {
                            *s = redacted;
                        }
                    }
                }
                let name = text(&key, allow, found);
                let mut unique = name.clone();
                let mut n = 2;
                while out.contains_key(&unique) {
                    unique = format!("{name} {n}");
                    n += 1;
                }
                out.insert(unique, item);
            }
            *map = out;
        }
        _ => {}
    }
}
