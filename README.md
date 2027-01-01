# <img src="assets/icon.svg" width="48" alt=""> Clipboard Guard

Keeps secrets and personal data out of AI coding harnesses on macOS and Linux. It blocks or redacts them inside the harness, and on macOS it also warns you when the clipboard holds them.

Scanning is local: no LLM, no network. The same text and rules always give the same verdict, and clipboard content is never written to disk or logs. The only thing that goes online is the [update check](#updates).

**[Install](#install)** · [What it detects](#what-it-detects) · [Menu](#menu-bar-and-tray-icon) · [Updates](#updates) · [Security](#security) · [Changelog](CHANGELOG.md)

## New in 2.3

- OpenCode support, for both 1.x and 2.x.
- A [plugin-only install](#plugin-only-hooks-no-icon) with no icon and no clipboard warning.

Everything else, version by version, is in the [changelog](CHANGELOG.md).

## Install

### Plugin only (hooks, no icon)

For just the protection inside your AI tools, with no menu bar or tray icon and no clipboard warning:

```sh
npx clipboard-guard@latest install          # every tool found on this machine
npx clipboard-guard@latest install opencode # or only what you name

# or without Node
curl -fsSL https://raw.githubusercontent.com/SagarMarthandan/Clipboard-Guard/main/install.sh | sh -s -- hooks
```

Both put the program in `~/.local/bin`, which the hooks then run. Remove everything with `npx clipboard-guard@latest uninstall`, or `~/.local/bin/clipboard-guard uninstall`.

The same setup covers the terminal and the desktop apps that read the same settings: the Code tab of Claude Desktop (local sessions), the Codex app and OpenCode Desktop. The desktop apps have **not been tested** yet. Claude's ordinary chat, cloud sessions and SSH sessions on other machines are not covered.

### macOS app

1. Download **Clipboard-Guard.dmg** from the [latest release](https://github.com/SagarMarthandan/Clipboard-Guard/releases/latest), open it and drag **Clipboard Guard** onto **Applications**.
2. Open it from Applications. The app is **not notarized by Apple** (that needs a paid developer account), so macOS refuses the first time. Go to **System Settings > Privacy & Security**, scroll down and click **Open Anyway**.
3. The icon appears in the menu bar. It asks before it changes the settings of any AI tool.

Opening the app again brings the icon back after **Quit**. To remove it, choose **Uninstall…** in the menu **before** moving the app to the Bin.

### Linux

```sh
curl -fsSL https://raw.githubusercontent.com/SagarMarthandan/Clipboard-Guard/main/install.sh | sh
```

This adds **Clipboard Guard** to your application menu, with its icon, and starts the tray icon. Set up your AI tools from the tray menu, or with `clipboard-guard install`.

### Command line (macOS and Linux)

Pick one:

```sh
# Script (prebuilt binary, checksum verified, into ~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/SagarMarthandan/Clipboard-Guard/main/install.sh | sh

# Cargo
cargo install --locked --git https://github.com/SagarMarthandan/Clipboard-Guard

# Homebrew (builds from source)
brew tap SagarMarthandan/clipboard-guard https://github.com/SagarMarthandan/Clipboard-Guard
brew install --HEAD clipboard-guard
```

Then set up your harnesses:

```sh
clipboard-guard install            # everything found on this machine
clipboard-guard install claude pi  # or only what you name
clipboard-guard install --hooks-only  # no menu bar or tray icon
clipboard-guard status
```

It backs up any settings file before changing it (`*.bak-clipboard-guard-*`, readable only by you). Those copies can contain tokens from your settings, so delete them once you are happy.

> **Run `clipboard-guard uninstall`, or choose Uninstall… in the menu, before removing the program.** The Claude Code hooks block your prompt if the program is missing.

### Upgrading from 0.1.x

- **Command line:** `clipboard-guard update`, or **Update now** in the panel. On Linux, then run `clipboard-guard install watcher` once.
- **Moving to the macOS app:** install it as above and open it. Accept the offer to set up the tools that still use your old copy, or choose **Set Up AI Tools…** in the menu. Remove the old program only after that, and **do not run `clipboard-guard uninstall`** for it: that would remove the app's setup too. Delete only the old program (`rm ~/.local/bin/clipboard-guard`, `cargo uninstall clipboard-guard` or `brew uninstall clipboard-guard`).

Restart open harness sessions afterwards. If you are told that the Codex hooks changed, run `/hooks` in Codex.

## What each harness gets

| Harness | Your prompt | Tool output | `@file` | Notes |
|---|---|---|---|---|
| Claude Code (2.1.299+) | Blocked | Redacted | Turned into a tool read, then redacted | **Output of a failed command reaches the model;** you get a warning |
| Codex | Blocked | Redacted | Read by a tool, then redacted | Trust the hooks once with `/hooks`, or they do not run. It continues if a hook fails |
| pi | Blocked | Redacted | Redacted | |
| omp | Blocked | Redacted | Redacted | With `omp -p` the prompt is redacted, not blocked |
| opencode (1.18.29+ and 2.x) | Redacted, not blocked | Redacted | Redacted | On 1.x, opencode's own database can keep a running command's output |
| Hermes *(experimental)* | **Not covered** in the terminal; skipped on messaging platforms | Redacted | Not tested | Run `hermes plugins enable clipboard-guard` |
| DeepSeek Harness *(experimental)* | Blocked | Redacted | Not tested | Add the printed snippet to its config. It continues if a hook fails |

Claude Code, Codex, pi and omp were tested with a real model. opencode 1.19.6 and 2.7.0 were tested against a stand-in model server, in the terminal. opencode keeps the full output of shell commands in its own data folder, which no plugin can change. **Hermes and DeepSeek Harness have never been run against the real programs**; their adapters follow the documentation.

In Claude Code, Codex and the others, a secret you type can still be saved in local history even when it is blocked. Shell commands you run yourself with `!` are only covered in pi and omp.

## What it detects

| Level | Examples | Behaviour |
|---|---|---|
| High | Private keys, JWTs; keys and tokens from AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google, Apple, Azure, npm, PyPI, Hugging Face, SendGrid, Shopify, DigitalOcean, Perplexity, Figma, Atlassian, Docker, Vault, Terraform and others; `Authorization` headers; random-looking values after `--password` or `--token`, in `curl -u` and in session cookies; Docker and npm registry logins; random-looking values after names such as `password=` or `API_KEY:`; URLs with passwords, card numbers, IBANs; password-manager items (clipboard only) | Blocked or redacted; clipboard warns on copy and on switching apps |
| Medium | Other `password=` assignments, password hashes, emails, phone numbers, German tax IDs | Never blocked or redacted. You are warned about your own prompts and the clipboard, not about tool output |

On command lines and in cookies, only random-looking values count, so `--password $PASSWORD` passes, and so does a weak password such as `Summer2024!`. `mysql -p` and `.netrc` files are not recognised.

High-level secrets are also found when they are Base64-encoded, or split with invisible characters or written with look-alike or full-width letters.

A value is **random-looking** when it has at least 16 characters with letters and digits, high entropy, and does not read as words, a path, a UUID or a placeholder. In a value with spaces, one of its words has to qualify by itself. Expect an occasional false block, for example on a made-up key in test data. Turning a value into a placeholder such as `<key>` or `your-key` avoids it.

Most key formats are checked against [gitleaks](https://github.com/gitleaks/gitleaks) and [TruffleHog](https://github.com/trufflesecurity/trufflehog). Some choices, such as looking for look-alike and invisible characters, were prompted by published work: [a comparison of scanners](https://arxiv.org/abs/2307.00714), [SecretSifter](https://arxiv.org/abs/2611.28168) and [Polaris-Mist](https://arxiv.org/abs/2612.00074). `python3 tests/corpus.py` measures the rules on generated fake secrets and harmless look-alikes.

## Menu bar and tray icon

The macOS app, the Linux install script and `clipboard-guard install watcher` add the icon and start it at login.

| Menu | macOS (menu bar) | Linux (tray) |
|---|---|---|
| Set up your AI tools | Yes | Yes |
| **Protect AI Tools**: switch blocking and redaction off and on | Yes | Yes |
| Uninstall | Yes | `clipboard-guard uninstall` |
| Pause or resume clipboard warnings (10 minutes, 1 hour, 8 hours, until resumed) | Yes | No clipboard warning on Linux |
| Alert counts | Yes | No clipboard warning on Linux |
| Which harnesses are set up | | Yes |
| Check for updates, and switch the daily check on or off | Yes | Yes |
| Quit | Yes | Yes |

The icon is dimmed while warnings are paused. Pausing never switches off blocking or redaction in your harnesses.

**Protect AI Tools** does that, and only that: clipboard warnings carry on. It takes effect at once, without restarting sessions. While it is off, **secrets you type or a tool reads go to the model**, and the menu bar shows **Off** next to the icon. It only counts while the icon is running: if the icon quits, is removed or is killed, protection is on again, and it starts on at your next login. Secrets that got through while it was off stay in that conversation, so start a new session. Writing a redaction marker over a real secret stays blocked. Anything running as your user, an AI agent included, could change the switch's file. After **Quit**, the icon comes back at your next login, or right away with `clipboard-guard install watcher`.

On Linux the icon needs a desktop with StatusNotifierItem support, such as KDE Plasma. GNOME needs the [AppIndicator extension](https://extensions.gnome.org/extension/615/appindicator-support/). It has been tested against a stand-in tray host on a real D-Bus session, **not yet on a real desktop**. If you already had Clipboard Guard on Linux, run `clipboard-guard install watcher` once to add the icon and the application menu entry.

## Clipboard warning (macOS)

It comes with the menu bar icon. A panel appears in the middle of the screen when you copy something high-level, and again when you switch to a terminal, VS Code, Cursor, Zed, Claude or Codex. The list is in `src/watch.rs`.

Press **Escape** to close it. The panel never takes keyboard focus, so your typing and pasting go where they did before. While it is open, Escape closes the panel instead of reaching your app.

Linux has no clipboard warning yet.

## Updates

On macOS the watcher, and on Linux the tray icon, asks GitHub for the latest version number shortly after it starts and then once a day. If there is a newer one, macOS shows a panel with **Update now** or **Later**, and on Linux the tray menu offers **Update to …**. Nothing is installed until you choose. **Check for Updates** in the menu looks right away.

```sh
clipboard-guard update          # install the latest release
clipboard-guard update --check  # only look
clipboard-guard update off      # stop the daily check (`on` resumes)
```

An update downloads the release over HTTPS, verifies its checksum, replaces the program in one step (the whole app, if you installed the app) and rewrites the hooks and adapters you already have set up. Restart open harness sessions afterwards. If an update changes the Codex hooks, you are told to trust them again with `/hooks`. Homebrew and npm installs are left to those tools, and you are told which command to run. `v0.1.2` is the first version that can update itself.

## Resource use

Measured on macOS 27, Apple silicon.

| | |
|---|---|
| Clipboard watcher memory | About 11 MB after starting and about 20 MB after using the menu or showing warnings, as shown in Activity Monitor |
| Clipboard watcher CPU | 0% when idle; about 1 second of CPU time per hour |
| One harness check | About 11 MB for about 10 ms, then the process exits |
| Scanning 1 MB of text | About 30 ms |
| Program on disk | About 2 MB (about 4 MB for the macOS app, which holds both processor types, and about 4 MB on Linux) |

The watcher checks every 0.4 seconds whether the clipboard changed, and reads it only when it did. `ps` shows a larger number (about 70 MB) because it counts system libraries shared with other apps.

## Security

A tool that reads your clipboard in the background should be easy to check.

| Claim | How to check it |
|---|---|
| Scanning and harness hooks use no network. The program contains no internet code (the Linux tray talks to your desktop over the local D-Bus); the update check runs `/usr/bin/curl`, only against this repository's releases | `src/update.rs`. Turn it off with `clipboard-guard update off` |
| The update check sends nothing about you or your clipboard | It requests one GitHub address. GitHub sees your IP address, as for any download |
| Starts only `launchctl`, `curl`, `tar`, itself, and `osascript` for the app's start-up error dialog | Search `src/` for `Command::new` |
| Runs as your user. No administrator rights, no Accessibility permission | `src/install.rs` |
| Clipboard text is never saved or logged. Stored: alert counts, the pause time, two marker files (first-launch question asked, and a Claude setting that was added), the update and protection switches, the icon's process number, and salted hashes of values you allow | Look in `~/.config/clipboard-guard` and `~/Library/Logs/clipboard-guard.log` |
| Small dependency set, locked to exact versions (the Linux tray adds a D-Bus library and its dependencies) | `Cargo.toml`, `Cargo.lock` |

The panel shows the first four and last two characters of most findings, so you can tell which one it is. Passwords and private keys show nothing.

**Reviews so far.** The code was reviewed with Claude Code's `/security-review` and a second adversarial audit, also by Claude. The audit found no backdoor or network code, and it found ways a secret could slip past redaction. Those found have been fixed and are covered by tests; expect that others remain. The locked dependencies had no known advisories in the [OSV database](https://osv.dev) at the time. **No independent human audit has been done.**

**What it does not protect against**

- Software already running as you can change its settings, pause it, or replace the program.
- **Updates are not signature-checked.** The checksum comes from the same release as the download, so someone who took over this GitHub account could ship a malicious update to anyone who accepts it. If that matters to you, turn the check off and build from source.
- A model or a person who deliberately disguises a secret (encoded, split up, spaced out) will get it through.
- In Claude Code, the output of a failed command cannot be redacted. You get a warning.
- Codex and DeepSeek Harness carry on if a hook crashes or times out, and so does Claude Code for tool output.
- The allowlist hashes are not strong protection for a phone number if someone can read your files.

**The macOS app** has an ad-hoc signature and is not notarized, so Apple has not checked it and macOS cannot tell you who built it. Verify the download with `gh attestation verify Clipboard-Guard.dmg --repo SagarMarthandan/Clipboard-Guard`.

**Downloads.** Use `v0.1.2` or later; `v0.1.0` was built before the fixes above.

The install script checks a checksum that comes from the same release, which catches a damaged download but not a compromised account. To avoid trusting prebuilt files, build from source. Releases after v0.1.0 also carry a signed build record:

```sh
gh attestation verify clipboard-guard-<target>.tar.gz --repo SagarMarthandan/Clipboard-Guard
```

Found a problem? Please open an issue, without real secrets in it.

## Commands

| Command | Does |
|---|---|
| `clipboard-guard pause 10m` | Silence the clipboard warning (`0` resumes). Harness blocking stays on |
| `clipboard-guard allow` | Stop flagging your own email or phone number (stored as a salted hash) |
| `clipboard-guard watch` | Run the menu bar or tray icon in this terminal |
| `clipboard-guard counts` | Clipboard alerts shown, by rule |
| `clipboard-guard scan < file` | Show what the rules find, without the values |
| `clipboard-guard uninstall` | Remove the harness settings and the icon (for DeepSeek, also remove the snippet you added by hand) |

## Limits

- This guards against accidents. Anything running as your user can change its settings.
- It will not catch everything, especially names, addresses and secrets with no recognisable format.
- The clipboard warning cannot stop a paste, and a very fast paste can beat it.
- Only the first 1 MB of the clipboard is scanned; you are told when it is larger.
- Images, screenshots and copied files are not scanned, and only the plain-text form of the clipboard is read.

## Development

```sh
cargo build --release
# macOS app and .dmg: packaging/macos-app.sh <version> <arm64 binary> <x86_64 binary> <out dir>
cargo test --release
python3 tests/corpus.py
python3 tests/test_scan.py
node tests/test_adapters.mjs
```

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for every version since 0.1.0.

## License

[MIT](LICENSE)
