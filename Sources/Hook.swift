import Foundation

// Claude Code hooks: blocks prompts, redacts tool output and protects redacted secrets.

private func marker(_ name: String) -> String { "[REDACTED by clipguard: \(name)]" }

private func names(_ findings: [Finding], _ level: Level) -> String {
    Set(findings.filter { $0.level == level }.map(\.name)).sorted().joined(separator: ", ")
}

/// Copy of `value` with high findings in any nested string replaced; adds what it found to `found`.
private func redact(_ value: Any, _ allow: Allowlist, _ found: inout Set<String>) -> Any {
    if let text = value as? String {
        let result = NSMutableString(string: text)
        // Back to front, so earlier offsets stay valid.
        for finding in scan(text, allow: allow).reversed() where finding.level == .high {
            found.insert(finding.name)
            result.replaceCharacters(in: NSRange(location: finding.start, length: finding.end - finding.start),
                                     with: marker(finding.name))
        }
        return result as String
    }
    if let array = value as? [Any] { return array.map { redact($0, allow, &found) } }
    if let object = value as? [String: Any] {
        // Image data is base64; a chance match would corrupt it.
        if object["type"] as? String == "image" { return object }
        return object.mapValues { redact($0, allow, &found) }
    }
    return value
}

/// The hook's JSON reply, or nil to stay out of the way.
func hookReply(_ input: [String: Any], allow: Allowlist) -> [String: Any]? {
    switch input["hook_event_name"] as? String {
    case "UserPromptSubmit":
        let findings = scan(input["prompt"] as? String ?? "", allow: allow)
        let high = names(findings, .high)
        if !high.isEmpty {
            return [
                "decision": "block",
                "reason": "Not sent, message contains: \(high)",
                "hookSpecificOutput": ["hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true],
            ]
        }
        let medium = names(findings, .medium)
        return medium.isEmpty ? nil : ["systemMessage": "Sent, but the message contains: \(medium)"]

    case "PostToolUse":
        guard let response = input["tool_response"] else { return nil }
        var found: Set<String> = []
        let redacted = redact(response, allow, &found)
        if found.isEmpty { return nil }
        return [
            "systemMessage": "Redacted from tool result: \(found.sorted().joined(separator: ", "))",
            "hookSpecificOutput": ["hookEventName": "PostToolUse", "updatedToolOutput": redacted],
        ]

    case "PostToolUseFailure":
        // Claude Code can't replace the output of a failed tool call, so all we can do is say so.
        let high = names(scan(input["error"] as? String ?? "", allow: allow), .high)
        return high.isEmpty ? nil : ["systemMessage": "A failed tool call showed the model: \(high). Consider replacing it."]

    case "PreToolUse":
        // The model only sees the marker, so writing it back would destroy the real secret.
        let tool = input["tool_input"] as? [String: Any] ?? [:]
        let edits = tool["edits"] as? [[String: Any]] ?? []
        let written = [tool["content"], tool["new_string"]] + edits.map { $0["new_string"] }
        let pattern = #"\[REDACTED by (?:clipguard|paste-guard): [A-Za-z][^\]$\n]*\]"#
        guard written.contains(where: { ($0 as? String)?.range(of: pattern, options: .regularExpression) != nil }) else {
            return nil
        }
        return ["hookSpecificOutput": [
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "This would write a redaction marker over a real secret. "
                + "Edit only the lines around the secret, or ask the user to make this change.",
        ]]

    default:
        return nil
    }
}
