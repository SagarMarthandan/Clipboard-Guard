mod hook;
mod install;
mod parse;
mod redact;
mod rules;
mod state;
mod update;
mod views;
#[cfg(target_os = "linux")]
mod tray;
#[cfg(target_os = "macos")]
mod app;
#[cfg(target_os = "macos")]
mod hotkey;
#[cfg(target_os = "macos")]
mod menubar;
#[cfg(target_os = "macos")]
mod watch;

use serde_json::{json, Value};
use std::io::{Read, Write};

const USAGE: &str = "usage: clipboard-guard <command>

  install [name...]     set up harnesses: claude codex pi omp opencode hermes deepseek watcher
                        (no names: every harness found on this machine)
  install --hooks-only  the same, without the menu bar or tray icon
  uninstall [name...]   remove them again (no names: everything)
  status                show what is set up
  update [--check]      install the latest release (--check: only look)
  update on|off         turn the watcher's daily update check on or off
  pause 10m             silence the clipboard warning (s, m, h; 0 resumes)
  allow                 stop flagging your own email or phone number
  counts                clipboard alerts shown, by rule
  scan                  list findings in stdin, without the values
  redact                redact JSON from stdin (used by the adapters)
  hook claude|codex|deepseek   command hook (used by the harnesses)
  watch                 menu bar icon and clipboard warning (macOS), tray icon (Linux)";

fn fail(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(2);
}

fn stdin() -> Vec<u8> {
    let mut buffer = Vec::new();
    if std::io::stdin().read_to_end(&mut buffer).is_err() {
        fail("could not read stdin");
    }
    buffer
}

fn emit(value: &Value) {
    if std::io::stdout().write_all(value.to_string().as_bytes()).is_err() {
        fail("could not write output");
    }
}

/// Room for deeply nested JSON, which is handled recursively.
fn on_big_stack(work: impl FnOnce() + Send + 'static) {
    let worker = std::thread::Builder::new().stack_size(64 << 20).spawn(work);
    if !worker.is_ok_and(|w| w.join().is_ok()) {
        fail("clipboard-guard could not scan this");
    }
}

fn run_hook(dialect: hook::Dialect) {
    let input = stdin();
    let on = state::protection_on();
    match parse::json(&input) {
        // Switched off, only the check that stops a marker overwriting a real secret stays.
        Some(value) if !on && value["hook_event_name"] != "PreToolUse" => {}
        Some(value) => {
            if let Some(reply) = hook::reply(&value, dialect, &state::Allowlist::load()) {
                emit(&reply);
            }
        }
        // The tool has already run, so failing quietly would show its output to the model.
        None if hook::is_tool_result(&input) => emit(&hook::unscanned_result(dialect)),
        None => fail("clipboard-guard could not read the hook input"),
    }
}

fn read_hidden(prompt: &str) -> String {
    eprint!("{prompt}");
    // SAFETY: plain termios calls on stdin with a zeroed struct that tcgetattr fills.
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    let tty = unsafe { libc::tcgetattr(0, &mut term) } == 0;
    if tty {
        let mut quiet = term;
        quiet.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &quiet) };
    }
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    if tty {
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &term) };
        eprintln!();
    }
    if read.is_err() {
        fail("no input");
    }
    line.trim().to_string()
}

fn run_update(option: Option<&str>) {
    if let Some(switch @ ("on" | "off")) = option {
        state::set_update_checks(switch == "on").unwrap_or_else(|e| fail(&format!("could not save: {e}")));
        println!("daily update check {switch}");
        return;
    }
    if !matches!(option, None | Some("--check")) {
        fail(USAGE);
    }
    let version = update::available().unwrap_or_else(|e| fail(&e));
    let Some(version) = version else {
        println!("clipboard-guard {} is up to date", update::CURRENT);
        return;
    };
    if option.is_some() {
        println!("clipboard-guard {version} is available; you have {}", update::CURRENT);
        return;
    }
    let exe = update::download(&version).unwrap_or_else(|e| fail(&e));
    println!("updated to {version}. Restart open pi, omp and Claude Code sessions.");
    match update::refresh(&exe, true) {
        Ok(true) => println!("{}", update::CODEX_NOTE),
        Ok(false) => {}
        Err(e) => fail(&format!("setup failed: {e}\nThen run `clipboard-guard install <name>` for what failed.")),
    }
}

fn main() {
    // A panic message can quote the text being scanned, and the watcher's output goes to a log.
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
        eprintln!("clipboard-guard: internal error{place}");
    }));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    let allow = state::Allowlist::load;
    // Finder opens an app with no arguments (old systems add a process serial number).
    #[cfg(target_os = "macos")]
    if args.first().is_none_or(|a| a.starts_with("-psn_")) && app::bundle().is_some() {
        app::open();
        return;
    }
    match args.first().map(String::as_str) {
        Some("scan") => {
            let text = String::from_utf8_lossy(&stdin()).into_owned();
            // Offsets are in characters.
            let findings: Vec<Value> = rules::scan(&text, &allow())
                .iter()
                .map(|f| {
                    json!({"rule": f.rule, "name": f.name, "level": f.level.as_str(),
                           "start": text[..f.start].chars().count(), "end": text[..f.end].chars().count()})
                })
                .collect();
            emit(&Value::Array(findings));
        }
        Some("redact") => {
            // Older adapters would remember unchecked text as clean, so the switch is not for them.
            let knows_switch = rest.first() == Some(&"--switch");
            on_big_stack(move || {
            let Some(mut value) = parse::json(&stdin()) else { fail("expected JSON on stdin") };
            let mut found = redact::Found::default();
            let on = !knows_switch || state::protection_on();
            if on {
                redact::value(&mut value, &state::Allowlist::load(), &mut found);
            }
            // "off" tells the adapters not to remember this as clean.
            emit(&json!({"value": value, "high": found.high, "medium": found.medium, "off": !on}));
            })
        }
        Some("hook") => {
            let dialect = match rest.first() {
                Some(&"claude") => hook::Dialect::Claude,
                Some(&("codex" | "deepseek")) => hook::Dialect::Feedback,
                _ => fail(USAGE),
            };
            on_big_stack(move || run_hook(dialect));
        }
        Some("install") => install::run(&rest, true),
        Some("uninstall") => install::run(&rest, false),
        Some("status") => install::status(),
        Some("update") => run_update(rest.first().copied()),
        Some("pause") => {
            let Some(text) = rest.first() else { fail(USAGE) };
            let (number, unit) = match text.chars().last() {
                Some('s') => (&text[..text.len() - 1], 1.0),
                Some('m') => (&text[..text.len() - 1], 60.0),
                Some('h') => (&text[..text.len() - 1], 3600.0),
                _ => (*text, 60.0),
            };
            let number: f64 = number.parse().ok().filter(|n| *n >= 0.0).unwrap_or_else(|| fail(USAGE));
            state::pause(number * unit).unwrap_or_else(|e| fail(&format!("could not save: {e}")));
            println!("{}", if number == 0.0 { "resumed".into() } else { format!("paused for {text}") });
        }
        Some("allow") => {
            // Hidden prompt: the value stays out of shell history.
            let value = read_hidden("Email or phone number to allow: ");
            if value.is_empty() {
                fail("nothing entered");
            }
            allow().add(&value).unwrap_or_else(|e| fail(&format!("could not save: {e}")));
            println!("added");
        }
        Some("counts") => {
            let mut counts: Vec<_> = state::counts().into_iter().collect();
            counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            counts.iter().for_each(|(rule, n)| println!("{n}\t{rule}"));
        }
        #[cfg(target_os = "macos")]
        Some("watch") => watch::run(),
        #[cfg(target_os = "linux")]
        Some("watch") => tray::run().unwrap_or_else(|e| fail(&e)),
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        Some("watch") => fail("there is no icon or clipboard warning for this system"),
        Some("--version" | "-V") => println!("clipboard-guard {}", env!("CARGO_PKG_VERSION")),
        Some("help" | "--help" | "-h") => println!("{USAGE}"),
        _ => fail(USAGE),
    }
}
