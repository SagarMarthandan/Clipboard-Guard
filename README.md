# Clipboard Guard

A small macOS tool that warns you when the clipboard holds a secret or personal data, before you paste it into an AI coding tool. In Claude Code it also blocks and redacts.

Everything runs locally: no network calls, no LLM. The same text and rules always give the same verdict, and clipboard content is never written to disk or logs.

## What it detects

| Level | Examples | Behaviour |
|---|---|---|
| High | Private keys, JWTs, AWS / GitHub / GitLab / Slack / Stripe / OpenAI / Anthropic / Google / Apple tokens, URLs with passwords, card numbers, IBANs, password-manager items | Warns on copy and on switching to a harness app; hooks block or redact |
| Medium | `password=` assignments, AWS secret keys, password hashes, emails, phone numbers, German tax IDs | Warns on switching to a harness app; hooks only warn |

Harness apps are Ghostty, VS Code and Claude. The list is in `Sources/Watcher.swift`.

## Install

Needs macOS and a Swift toolchain (built with Swift 6.4 on macOS 27, Apple silicon).

```sh
./install.sh      # build, install to ~/.local/bin, start at login
./uninstall.sh
```

## Commands

`~/.local/bin` must be on your `PATH`.

| Command | Does |
|---|---|
| `clipguard pause 10m` | Silence the watcher (`0` resumes) |
| `clipguard allow` | Stop flagging your own email or phone number (stored as a salted hash) |
| `clipguard counts` | Alerts shown, by rule |
| `clipguard scan < file` | Show what the rules find, without the values |

## Claude Code

`install.sh` doesn't edit your Claude Code settings. Add this to `~/.claude/settings.json`, merging it with any hooks you already have. `onFailure` needs Claude Code 2.1.295 or later, and the `env` setting needs 2.1.299 or later.

```json
{
  "env": { "CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1" },
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [{ "type": "command", "command": "$HOME/.local/bin/clipguard hook", "timeout": 10, "onFailure": "block" }] }
    ],
    "PreToolUse": [
      { "matcher": "Write|Edit|MultiEdit", "hooks": [{ "type": "command", "command": "$HOME/.local/bin/clipguard hook", "timeout": 10, "onFailure": "block" }] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "$HOME/.local/bin/clipguard hook", "timeout": 10 }] }
    ],
    "PostToolUseFailure": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "$HOME/.local/bin/clipguard hook", "timeout": 10 }] }
    ]
  }
}
```

This blocks prompts containing high-level findings, redacts them from the output of successful tool calls, and stops the redaction marker being written over a real secret.

- **`@file` mentions** insert file contents without any hook seeing them. The `env` setting turns that off, so Claude reads the file with a tool and the output is redacted.
- **Failed tool calls** cannot be redacted by a hook. If one prints a secret, the model sees it and you get a warning.
- A blocked prompt can still be saved in Claude Code's local history.
- Commands you run yourself with `!` have not been tested.

## pi

I also use it from a `paste-guard.ts` extension for [pi](https://github.com/badlogic/pi-mono), which calls `clipguard scan --batch`. That extension is not part of this repo.

## Tests

```sh
./build.sh
python3 tests/test_scan.py
node tests/test_paste_guard.mjs   # only with the pi extension installed
```

## Limits

- This is a guard against accidents. Anything running as your user can pause the watcher or add to the allowlist.
- It will not catch everything, especially names, addresses and secrets with no recognisable format.
- The clipboard watcher warns but cannot stop a paste, and a very fast paste can beat it.
- Only the first 1 MB of the clipboard is scanned; you are told when it is larger.
- Screenshots and copied files are not scanned.
- Clipboard history apps may already hold a copy after you clear it.

Design notes are in [`PLAN.md`](PLAN.md).

## License

[MIT](LICENSE)
