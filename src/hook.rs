//! Command hooks in the Claude Code format, which Codex and DeepSeek Harness also use.
use crate::redact::{self, has_marker, Found};
use crate::state::Allowlist;
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq)]
pub enum Dialect {
    /// Can replace tool output in place.
    Claude,
    /// Can only replace tool output with a block message (Codex, DeepSeek Harness).
    Feedback,
}

fn list(names: &BTreeSet<&str>) -> String {
    names.iter().copied().collect::<Vec<_>>().join(", ")
}

fn findings(text: &str, allow: &Allowlist) -> Found {
    let mut found = Found::default();
    redact::text(text, allow, &mut found);
    found
}

/// Text a tool call is about to add to a file.
fn written(tool_input: &Value) -> Vec<String> {
    let mut out: Vec<String> = ["content", "new_string"].iter().filter_map(|k| tool_input[*k].as_str().map(Into::into)).collect();
    out.extend(tool_input["edits"].as_array().into_iter().flatten().filter_map(|e| e["new_string"].as_str().map(Into::into)));
    // Codex edits files with apply_patch: only added lines count.
    if let Some(patch) = tool_input["command"].as_str().filter(|c| c.contains("*** Begin Patch")) {
        out.extend(patch.lines().filter(|l| l.starts_with('+')).map(Into::into));
    }
    out
}

/// The hook's JSON reply, or None to stay out of the way.
pub fn reply(input: &Value, dialect: Dialect, allow: &Allowlist) -> Option<Value> {
    match input["hook_event_name"].as_str()? {
        "UserPromptSubmit" => {
            let found = findings(input["prompt"].as_str().unwrap_or_default(), allow);
            if !found.high.is_empty() {
                let mut out = json!({"decision": "block", "reason": format!("Not sent, message contains: {}", list(&found.high))});
                if dialect == Dialect::Claude {
                    out["hookSpecificOutput"] = json!({"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true});
                }
                Some(out)
            } else if !found.medium.is_empty() {
                Some(json!({"systemMessage": format!("Sent, but the message contains: {}", list(&found.medium))}))
            } else {
                None
            }
        }
        "PostToolUse" => {
            let mut response = input.get("tool_response")?.clone();
            let mut found = Found::default();
            redact::value(&mut response, allow, &mut found);
            if found.high.is_empty() {
                return None;
            }
            let notice = format!("Redacted from tool result: {}", list(&found.high));
            Some(match dialect {
                Dialect::Claude => json!({
                    "systemMessage": notice,
                    "hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": response},
                }),
                Dialect::Feedback => {
                    let body = match &response {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    json!({"systemMessage": notice, "decision": "block",
                           "reason": format!("The tool ran. clipboard-guard redacted its output:\n{body}")})
                }
            })
        }
        "PostToolUseFailure" => {
            // Claude Code can't replace the output of a failed tool call, so all we can do is say so.
            let found = findings(input["error"].as_str().unwrap_or_default(), allow);
            (!found.high.is_empty()).then(|| {
                json!({"systemMessage": format!("A failed tool call showed the model: {}. Consider replacing it.", list(&found.high))})
            })
        }
        "PreToolUse" => written(&input["tool_input"]).iter().any(|t| has_marker(t)).then(|| {
            // The model only sees the marker, so writing it back would destroy the real secret.
            json!({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "This would write a redaction marker over a real secret. \
                    Edit only the lines around the secret, or ask the user to make this change.",
            }})
        }),
        _ => None,
    }
}
