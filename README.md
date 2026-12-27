# Clipboard Guard

Keeps secrets and personal data out of AI coding harnesses on macOS and Linux. It blocks or redacts them inside the harness, and on macOS it also warns you when the clipboard holds them.

Everything runs locally: no network calls, no LLM. The same text and rules always give the same verdict, and clipboard content is never written to disk or logs.

## Install

Pick one:

```sh
# Script (prebuilt binary, checksum verified, into ~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/SagarMarthandan/Clipboard-Guard/main/install.sh | sh

# Cargo
cargo install --git https://github.com/SagarMarthandan/Clipboard-Guard

# Homebrew (builds from source)
brew tap SagarMarthandan/clipboard-guard https://github.com/SagarMarthandan/Clipboard-Guard
brew install --HEAD clipboard-guard

# npm
npm install -g clipboard-guard
```

Then set up your harnesses:

```sh
clipboard-guard install            # everything found on this machine
clipboard-guard install claude pi  # or only what you name
clipboard-guard status
```

It backs up any settings file before changing it.

> **Run `clipboard-guard uninstall` before removing the program.** The Claude Code hooks block your prompt if the program is missing.

## What each harness gets

| Harness | Your prompt | Tool output | `@file` | Notes |
|---|---|---|---|---|
| Claude Code (2.1.299+) | Blocked | Redacted | Turned into a tool read, then redacted | **Output of a failed command reaches the model;** you get a warning |
| Codex | Blocked | Redacted | Read by a tool, then redacted | Trust the hooks once with `/hooks`, or they do not run |
| pi | Blocked | Redacted | Redacted | |
| omp | Blocked | Redacted | Redacted | With `omp -p` the prompt is redacted, not blocked |
| Hermes *(experimental)* | **Not covered** in the terminal; skipped on messaging platforms | Redacted | Not tested | Run `hermes plugins enable clipboard-guard` |
| DeepSeek Harness *(experimental)* | Blocked | Redacted | Not tested | Add the printed snippet to its config. It continues if a hook fails |

Claude Code, Codex, pi and omp were tested with a real model. **Hermes and DeepSeek Harness have never been run against the real programs**; their adapters follow the documentation.

In Claude Code, Codex and the others, a secret you type can still be saved in local history even when it is blocked. Shell commands you run yourself with `!` are only covered in pi and omp.

## What it detects

| Level | Examples | Behaviour |
|---|---|---|
| High | Private keys, JWTs, AWS / GitHub / GitLab / Slack / Stripe / OpenAI / Anthropic / Google / Apple tokens, URLs with passwords, card numbers, IBANs, password-manager items | Blocked or redacted; clipboard warns on copy and on switching apps |
| Medium | `password=` assignments, AWS secret keys, password hashes, emails, phone numbers, German tax IDs | Never blocked; you get a warning |

## Clipboard warning (macOS)

`clipboard-guard install watcher` starts it at login. A small panel appears when you copy something high-level, and again when you switch to a terminal, VS Code, Cursor, Zed, Claude or Codex. The list is in `src/watch.rs`.

Linux has no clipboard warning yet.

## Commands

| Command | Does |
|---|---|
| `clipboard-guard pause 10m` | Silence the clipboard warning (`0` resumes). Harness blocking stays on |
| `clipboard-guard allow` | Stop flagging your own email or phone number (stored as a salted hash) |
| `clipboard-guard counts` | Clipboard alerts shown, by rule |
| `clipboard-guard scan < file` | Show what the rules find, without the values |
| `clipboard-guard uninstall` | Remove all harness settings and the watcher |

## Limits

- This guards against accidents. Anything running as your user can change its settings.
- It will not catch everything, especially names, addresses and secrets with no recognisable format.
- The clipboard warning cannot stop a paste, and a very fast paste can beat it.
- Only the first 1 MB of the clipboard is scanned; you are told when it is larger.
- Images, screenshots and copied files are not scanned.

## Development

```sh
cargo build --release
cargo test --release
python3 tests/test_scan.py
node tests/test_adapters.mjs
```

## License

[MIT](LICENSE)
