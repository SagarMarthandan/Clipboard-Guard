# Clipboard Guard: plan

Status: phases 0–4 built (2026-12-27). Phase 5 (a week of use) is open. macOS 27 allowed clipboard reads from the LaunchAgent without a prompt.

## Goal

Warn me when the clipboard holds a secret or personal data, before I paste it into an AI harness. Inside harnesses that support hooks, block it.

- Local only: no network calls, no LLM.
- Deterministic: same text and same rules give the same verdict.
- Clipboard content is never written to disk or logs.

Not a goal: catching everything. Names, addresses and secrets with no recognisable format will get through.

## What already exists

| Piece | Covers | Gap |
|---|---|---|
| `~/.pi/agent/extensions/paste-guard.ts` | Blocks pi input and redacts tool results: JWT, Apple tokens and user ID, private keys, AWS access key IDs | No GitHub/Slack/Stripe/etc., no AWS secret keys, no PII |
| `~/.pi/agent/extensions/aws-secret-guard.ts` | Blocks direct Secrets Manager reads | Separate concern, leave alone |
| Claude Code hooks | Many hooks configured | Not checked whether any scans for secrets |
| OS clipboard | Nothing | Main thing to build |

So pi needs its existing guard extended, not a new one.

## Design

One Swift binary, `clipguard`, holds the only copy of the rules.

```
                    clipguard (rules + checksums)
                   /             |               \
        clipguard watch    clipguard scan     clipguard scan
        LaunchAgent        pi paste-guard     Claude Code hook
        warns              blocks/redacts     blocks
```

Why Swift instead of the Python I first suggested: it has direct clipboard and window access, needs no runtime or packages, and idles cheaply. Swift 6.4 is already installed and a test read of the clipboard change counter worked.

### Watcher

1. Check `NSPasteboard.general.changeCount` every 0.4 s. Read the content only when it changes.
2. Scan text up to 1 MB. For larger text, scan the first 1 MB and say the scan was partial.
3. Show a small floating panel: finding type, masked preview (`AKIA…7Q`), and **Clear clipboard** / **Keep**.
4. Before clearing, confirm the change counter is the same, so a newer copy is never wiped.
5. If a risky clipboard is still there when I switch to Ghostty, VS Code or Claude, warn again. This is the moment that matters most. App-switch events need no Accessibility permission.

Own panel instead of system notifications: an unbundled command-line binary can't post those properly, and Focus mode would hide them.

Items that password managers mark as concealed (`org.nspasteboard.ConcealedType`) are treated as a password without reading them.

### Rules

| Level | Detects | Behaviour |
|---|---|---|
| **High** | Private keys, JWTs, AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google and Apple tokens; URLs containing a password; card numbers (Luhn); IBANs (mod 97); concealed items | Warn on copy and on switching to a harness. Harness hooks block. |
| **Medium** | `password=` / `secret:` / `token=` assignments, AWS secret keys near a keyword, bcrypt/argon2 hashes, emails, phone numbers, German tax ID (checksum) | Warn only on switching to a harness. Hooks warn, don't block. |
| **Off by default** | Plain MD5/SHA hex, high-entropy strings | Git SHAs, UUIDs and lockfiles would trigger these constantly |

An allowlist holds my own email and phone, stored as salted hashes. Placeholders such as `password=changeme` or `${TOKEN}` are ignored.

### Command line

- `clipguard scan`: text on stdin, JSON out with rule, level and position. Never outputs the matched value.
- `clipguard watch`: the background agent.
- `clipguard pause 10m`: for deliberate copying.
- `clipguard allow`: add a value to the allowlist from a hidden prompt.

## Phases

### 0. Prove the risky parts
- Tiny watcher run from a LaunchAgent, not the terminal, because permissions differ.
- Find out how macOS 27 clipboard privacy treats it, and whether an ad-hoc signed binary keeps permission after a rebuild. There is no signing certificate on this Mac.
- **Done when:** it reads copies made in another app and shows a panel without taking keyboard focus.
- **If it fails:** try a minimal `.app` bundle before building further.

### 1. Rules and `scan`
- **Done when:** every rule has cases that must match and near-misses that must not, and a 1 MB scan takes under 100 ms.
- Test secrets are fake and assembled at runtime, so the repo has no token-shaped strings and paste-guard doesn't redact its own tests.

### 2. Watcher
- Panel, clear button, app-switch warning, pause, LaunchAgent, install and uninstall scripts.
- **Done when:** it warns within 1 s, survives logout and login, averages under 1% CPU, and a search of its logs for test secrets finds nothing.

### 3. pi
- `paste-guard.ts` calls `clipguard scan` for input and tool results.
- Keep the current built-in patterns as a fallback if the binary is missing or slow, so protection never drops below today's.
- Keep its marker-overwrite protection and codemode handling unchanged.
- Back up the file first.
- **Done when:** existing behaviour still passes and a fake GitHub token is blocked in input and redacted in tool output.

### 4. Claude Code
- Add a `UserPromptSubmit` hook that blocks High findings, next to the existing hooks.
- Check whether the installed version can redact tool output. If not, record that as a gap.
- **Done when:** a fake token is blocked and the existing hooks still run.

### 5. One week of real use
- Count alerts by rule (counts only) and tune or disable noisy ones. An alert I learn to ignore is worthless.

Phases 0 to 2 are useful on their own.

## Known gaps

- Pasting within about 0.4 s of copying can beat the warning.
- The watcher warns but doesn't stop a paste. Only the pi and Claude Code hooks block.
- The Claude desktop app and browser chats get the clipboard warning only.
- Screenshots and copied files are not scanned. Local OCR could be added later.
- Clipboard history apps and Universal Clipboard may already have a copy after clearing.

## Decisions (defaults used unless changed)

1. **Clearing:** ask with a button, never automatic.
2. **Emails and phone numbers:** warn only when switching to a harness.
3. **Harness apps:** Ghostty, VS Code, Claude. Browsers are left out because they would be noisy.
4. **Claude Code hook:** included, but kept separate from pi.
