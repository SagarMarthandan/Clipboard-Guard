# Changelog

All notable changes to Clipboard Guard, newest first. Versions follow [semantic versioning](https://semver.org).

## [2.3.0] - 2027-01-01

### Added

- opencode support, for both 1.x and 2.x: `clipboard-guard install opencode`.
- Plugin-only install: `npx clipboard-guard install`, `install.sh` with `hooks`, or `clipboard-guard install --hooks-only`. No icon and no clipboard warning.

### Fixed

- Linux tray: updated the D-Bus library (zbus 6.12.0) for RUSTSEC-2026-0740 and RUSTSEC-2026-0752.

## [2.2.0] - 2026-12-28

### Read before upgrading

- **More is blocked**, see below.
- Installed with Homebrew or npm? Run `clipboard-guard install` after upgrading, then restart open sessions.

### Added

- Keys and tokens from Perplexity, Tavily, AWS Bedrock, Figma, Airtable, Atlassian, Docker, Vault, Terraform, Pulumi, PlanetScale, Netlify, age, Sentry, New Relic, Resend, Square, Mailgun and Mailchimp, Slack app tokens and Google refresh tokens.
- Secrets given without `=` or `:`: random-looking values after `--password`, `--token` and similar flags, in `curl -u` and in session cookies, and Docker and npm registry logins.

### Fixed

- macOS: the menu bar icon disappeared after an update from inside the app.

## [2.1.1] - 2026-12-27

Fixes review findings that were meant to be part of 2.1.0 but were left out of it. **Update from 2.1.0.**

### Fixed

- Protection could stay switched off after the icon was uninstalled, killed or logged out. "Off" now counts only while an icon is running.
- An older installed pi or omp adapter could keep a secret it saw while protection was off. Such adapters now ignore the switch.
- `status` shows when protection is off.
- Linux: two clicks on the switch while the tray was busy could turn protection off again.

Installed with Homebrew or npm? Run `clipboard-guard install` after upgrading, then restart open sessions, so that pi, omp and Hermes follow the switch.

## [2.1.0] - 2026-12-27

### Added

- **Protect AI Tools** in the macOS and Linux menus switches blocking and redaction in your AI tools off and on. It is back on whenever the icon starts.

## [2.0.0] - 2026-12-27

### Read before upgrading

- **More is blocked.** A random-looking value after a name such as `password=` or `API_KEY:` was only warned about. It is now blocked or redacted. Expect an occasional false block on made-up keys in test data.
- **The macOS app is not notarized**, so macOS asks you to allow it the first time.
- **Linux:** run `clipboard-guard install watcher` once to add the application menu entry.

### Added

- **macOS app** for Intel and Apple silicon, installed from `Clipboard-Guard.dmg`.
- On first launch the app lists the AI tools it found and asks before changing their settings. It also offers to take over tools that still run an older copy.
- **Set Up AI Tools…** and **Uninstall…** in the macOS menu; **Set up** in the Linux tray.
- Linux: an application menu entry with an icon, added by the install script.
- Keys and tokens from npm, PyPI, Hugging Face, SendGrid, Shopify, DigitalOcean, Groq, Linear, Supabase, Databricks, Replicate, xAI, Notion, Grafana, Postman, Twilio, Telegram, Discord webhooks, Azure and OpenRouter.
- `Authorization` headers with a random-looking credential.
- Secrets that are Base64-encoded, split by invisible characters, or written with look-alike or full-width letters.
- `tests/corpus.py`, a set of generated fake secrets and harmless look-alikes that runs in CI.

### Changed

- Secret names now include `access_key`, `private_key`, `auth_key` and `credential`.
- A quoted value is redacted up to its closing quote, including spaces, commas, semicolons and escaped quotes.
- Updating an installed app replaces the whole app.
- The install script also starts the tray icon on Linux.

### Fixed

- A key could be left visible in a URL query string, or a password after `token=undefined&`.
- Part of a password could stay visible in a URL when the password held `@`.
- Base64 text without line breaks, such as an encoded `.env` file, was treated as binary and not scanned.
- Only one menu bar icon can run at a time.

## [0.1.3] - 2026-12-27

### Added

- macOS menu bar icon: status, pause and resume, alert counts, check for updates, daily-check switch and Quit. It is dimmed while warnings are paused.
- Linux tray icon: version, tools set up, check for and install updates, daily-check switch and Quit.

### Changed

- Linux: the daily update check now runs from the tray icon.

### Fixed

- A watcher started from a terminal quit after an update instead of restarting.

## [0.1.2] - 2026-12-27

### Added

- Self-update: `clipboard-guard update`, a daily check in the macOS watcher that asks before installing, and `update on|off`.
- A new app icon.
- **Escape** closes the warning panel.

### Changed

- The warning panel appears in the middle of the screen without taking keyboard focus.
- A release is published only if the tests pass on its tag.

### Fixed

- Fewer false card numbers, for example in coordinate lists and SVG paths.

## [0.1.1] - 2026-12-27

Security release. **Do not use 0.1.0.**

### Security

- Closed ways a secret could get past redaction: escaped JSON strings, secrets named by their JSON key, keys and numbers in JSON, data URL headers, and repeated keys (Hermes).
- AWS secret keys are now blocked; they were only warned about.
- An environment variable can no longer swap the scanner used by the pi, omp and Hermes adapters.
- A hook that cannot read a tool result or a prompt withholds or blocks it instead of letting it through.
- Settings backups are readable only by you, and settings files are replaced in one step.
- Hardened the release workflow.

## [0.1.0] - 2026-12-27

First release.

### Added

- Blocks or redacts secrets in Claude Code, Codex, pi and omp, with experimental adapters for Hermes and DeepSeek Harness.
- macOS clipboard warning on copy and when switching to a terminal or editor.
- Rules for private keys, tokens, URLs with passwords, card numbers, IBANs, and personal data such as email addresses and phone numbers.
- `install`, `uninstall`, `status`, `pause`, `allow`, `counts` and `scan` commands.
- Install script, Cargo and Homebrew installation on macOS and Linux.

[2.3.0]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v2.3.0
[2.2.0]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v2.2.0
[2.1.1]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v2.1.1
[2.1.0]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v2.1.0
[2.0.0]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v2.0.0
[0.1.3]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v0.1.3
[0.1.2]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v0.1.2
[0.1.1]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v0.1.1
[0.1.0]: https://github.com/SagarMarthandan/Clipboard-Guard/releases/tag/v0.1.0
