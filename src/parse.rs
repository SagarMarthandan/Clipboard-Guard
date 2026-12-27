//! Reads hook JSON. A payload that fails to parse would reach the model unredacted, so this
//! accepts what `serde_json` refuses by default: lone surrogates and deep nesting.
use serde_json::{Deserializer, Value};

/// Deeper than any real tool result, and safe on the worker thread's stack.
const MAX_DEPTH: usize = 2000;

pub fn json(bytes: &[u8]) -> Option<Value> {
    let text = fix_surrogates(&String::from_utf8_lossy(bytes));
    if depth(&text) > MAX_DEPTH {
        return None;
    }
    let mut reader = Deserializer::from_str(&text);
    reader.disable_recursion_limit();
    let mut values = reader.into_iter::<Value>();
    let value = values.next()?.ok()?;
    values.next().is_none().then_some(value)
}

fn code_unit(bytes: &[u8], at: usize) -> Option<u16> {
    let escape = bytes.get(at..at + 6)?;
    if &escape[..2] != b"\\u" {
        return None;
    }
    u16::from_str_radix(std::str::from_utf8(&escape[2..]).ok()?, 16).ok()
}

/// Replaces unpaired `\uD8xx` escapes, left behind when output is cut inside a character.
fn fix_surrogates(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut done, mut at) = (0, 0);
    while at < bytes.len() {
        if bytes[at] != b'\\' {
            at += 1;
            continue;
        }
        match code_unit(bytes, at) {
            Some(0xD800..=0xDBFF) if matches!(code_unit(bytes, at + 6), Some(0xDC00..=0xDFFF)) => at += 12,
            Some(0xD800..=0xDFFF) => {
                out.push_str(&text[done..at]);
                out.push_str("\\ufffd");
                at += 6;
                done = at;
            }
            // Skip the escaped character, so that "\\\\ud800" stays as it is.
            _ => at += 2,
        }
    }
    out.push_str(&text[done..]);
    out
}

fn depth(text: &str) -> usize {
    let (mut depth, mut deepest) = (0usize, 0);
    let (mut quoted, mut escaped) = (false, false);
    for b in text.bytes() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'{' | b'[' if !quoted => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b'}' | b']' if !quoted => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_lone_surrogates_and_deep_nesting() {
        assert_eq!(json(br#"["a\ud83d", "\ud83d\ude00", "\\ud800"]"#).unwrap(), serde_json::json!(["a\u{fffd}", "😀", "\\ud800"]));
        let deep = format!("{}{}", "[".repeat(500), "]".repeat(500));
        assert!(json(deep.as_bytes()).is_some());
        assert!(json("[".repeat(1_000_000).as_bytes()).is_none());
        assert!(json(b"{} {}").is_none());
    }
}
