//! Linux tray icon (StatusNotifierItem): what is set up, updates and Quit. There is no clipboard
//! warning on Linux, so there is nothing to pause or count.
use crate::state::{holder, protection_on, set_protection, set_update_checks, single_instance, update_checks_enabled};
use crate::{install, update};
use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};
use std::io;
use std::os::unix::process::CommandExt;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// 48x48, one byte of opacity per pixel.
const ALPHA: &[u8] = include_bytes!("../assets/menubar.alpha");
const DAY: Duration = Duration::from_secs(86_400);
const LOCK: &str = "tray.lock";

enum Command {
    Check,
    Install,
    ToggleDaily,
    ToggleProtection,
    SetUp,
    Quit,
}

struct Tray {
    commands: Sender<Command>,
    harnesses: String,
    /// The result of the last check or update.
    note: Option<String>,
    offer: Option<String>,
    /// Something the user still has to do after an update. Stays until clicked.
    todo: Option<String>,
    daily: bool,
    /// The "Protect AI Tools" switch.
    protect: bool,
    busy: bool,
    /// Harnesses found on this machine but not set up yet.
    missing: String,
}

/// A single underscore marks a shortcut letter.
fn escape(label: impl Into<String>) -> String {
    label.into().replace('_', "__")
}

fn text(label: impl Into<String>) -> MenuItem<Tray> {
    StandardItem { label: escape(label), enabled: false, ..Default::default() }.into()
}

fn action(label: impl Into<String>, enabled: bool, command: fn() -> Command) -> MenuItem<Tray> {
    let activate = Box::new(move |tray: &mut Tray, _| {
        let _ = tray.commands.send(command());
    });
    StandardItem { label: escape(label), enabled, activate, ..Default::default() }.into()
}

impl ksni::Tray for Tray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "clipboard-guard".into()
    }

    fn title(&self) -> String {
        "Clipboard Guard".into()
    }

    fn status(&self) -> ksni::Status {
        if self.todo.is_some() || !self.protect { ksni::Status::NeedsAttention } else { ksni::Status::Active }
    }

    fn attention_icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icon_pixmap()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        // Light grey, because most panels are dark. The format is ARGB.
        let data = ALPHA.iter().flat_map(|&a| [a, 0xdd, 0xdd, 0xdd]).collect();
        vec![ksni::Icon { width: 48, height: 48, data }]
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items = vec![text(format!("Clipboard Guard {}", update::CURRENT)), text(self.harnesses.clone())];
        items.extend(self.note.clone().map(text));
        if let Some(todo) = &self.todo {
            let activate = Box::new(|tray: &mut Self, _| tray.todo = None);
            let label = escape(format!("⚠ {todo} (click when done)"));
            items.push(StandardItem { label, activate, ..Default::default() }.into());
        }
        items.push(MenuItem::Separator);
        items.push(
            CheckmarkItem {
                label: "Protect AI Tools".into(),
                checked: self.protect,
                activate: Box::new(|tray: &mut Self, _| {
                    let _ = tray.commands.send(Command::ToggleProtection);
                }),
                ..Default::default()
            }
            .into(),
        );
        if !self.protect {
            items.push(text("Secrets can reach your AI tools"));
        }
        if !self.missing.is_empty() {
            items.push(action(format!("Set up: {}", self.missing), !self.busy, || Command::SetUp));
        }
        items.push(match &self.offer {
            Some(version) => action(format!("Update to {version}"), !self.busy, || Command::Install),
            None => action("Check for Updates", !self.busy, || Command::Check),
        });
        items.push(
            CheckmarkItem {
                label: "Check Daily".into(),
                checked: self.daily,
                activate: Box::new(|tray: &mut Self, _| {
                    let _ = tray.commands.send(Command::ToggleDaily);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);
        items.push(action("Quit Clipboard Guard", true, || Command::Quit));
        items
    }

    /// Keep running: the panel may start later or restart.
    fn tray_unavailable(&self, _reason: ksni::Error) -> bool {
        true
    }
}

fn harnesses() -> String {
    match install::configured_names(false).join(", ") {
        names if names.is_empty() => "No harness set up".into(),
        names => format!("Guarding: {names}"),
    }
}

/// True if this process number still belongs to our program. The file can briefly hold the
/// number of a tray that has exited.
fn is_tray(pid: libc::pid_t) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|name| name.trim() == "clipboard-guard")
}

/// Stops a running tray, if there is one.
pub fn stop() {
    let Some(pid) = holder(LOCK).filter(|pid| is_tray(*pid)) else { return };
    // SAFETY: a plain signal to our own tray.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    for _ in 0..50 {
        if holder(LOCK).is_none() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn run() -> Result<(), String> {
    let failed = |e: io::Error| format!("could not start the tray icon: {e}");
    let Some(_held) = single_instance(LOCK).map_err(failed)? else {
        println!("the tray icon is already running");
        return Ok(());
    };

    // Switching off lasts only as long as the icon that shows it.
    set_protection(true).map_err(failed)?;
    let (commands, received) = channel();
    let todo = std::env::var("CLIPBOARD_GUARD_TODO").ok().filter(|n| !n.is_empty());
    let note = std::env::var_os("CLIPBOARD_GUARD_UPDATED").map(|_| "Updated. Restart open harness sessions.".to_string());
    let tray = Tray { commands, harnesses: harnesses(), note, offer: None, todo, daily: update_checks_enabled(), protect: true, busy: false,
        missing: install::missing().join(", ") };
    // At login the panel may not be ready yet.
    let handle = tray.assume_sni_available(true).spawn().map_err(|e| format!("could not start the tray icon: {e}"))?;
    // Read once: after a replacement Linux reports this as "path (deleted)".
    let exe = std::env::current_exe().map_err(failed)?;
    let mut next_check = Instant::now() + Duration::from_secs(30);
    loop {
        let wait = next_check.saturating_duration_since(Instant::now()).min(Duration::from_secs(60));
        match received.recv_timeout(wait) {
            Ok(Command::Quit) | Err(RecvTimeoutError::Disconnected) => {
                let _ = set_protection(true);
                return Ok(());
            }
            Ok(Command::ToggleProtection) => {
                if let Err(error) = set_protection(!protection_on()) {
                    handle.update(|t| t.note = Some(format!("Could not save: {error}")));
                }
            }
            Ok(Command::ToggleDaily) => {
                if let Err(error) = set_update_checks(!update_checks_enabled()) {
                    handle.update(|t| t.note = Some(format!("Could not save: {error}")));
                }
            }
            Ok(Command::SetUp) => {
                let exe = exe.clone();
                handle.update(|t| (t.busy, t.note) = (true, Some("Setting up…".into())));
                let result = install::set_up(&exe, install::missing());
                handle.update(|t| {
                    t.busy = false;
                    match result {
                        Ok(codex) => {
                            t.note = Some("Set up. Restart open harness sessions.".into());
                            if codex {
                                t.todo = Some(update::CODEX_NOTE.into());
                            }
                        }
                        Err(error) => t.todo = Some(format!("Setup failed: {error}")),
                    }
                });
            }
            Ok(Command::Check) => {
                handle.update(|t| (t.busy, t.note) = (true, Some("Checking…".into())));
                let result = update::available();
                handle.update(|t| {
                    t.busy = false;
                    (t.offer, t.note) = match result {
                        Ok(Some(version)) => (Some(version), None),
                        Ok(None) => (None, Some("Up to date".into())),
                        Err(error) => (None, Some(format!("Could not check: {error}"))),
                    };
                });
            }
            Ok(Command::Install) => {
                let Some(version) = handle.update(|t| t.offer.clone()).flatten() else { continue };
                handle.update(|t| (t.busy, t.note) = (true, Some(format!("Downloading {version}…"))));
                match update::download(&version) {
                    Ok(new) => {
                        let todo = match update::refresh(&new, false) {
                            Ok(false) => String::new(),
                            Ok(true) => update::CODEX_NOTE.into(),
                            Err(error) => format!("Updated, but setup failed: {error}"),
                        };
                        // Carry the message over to the new program, which starts below.
                        handle.shutdown().wait();
                        return Err(restart(&new, true, &todo));
                    }
                    Err(error) => {
                        handle.update(|t| (t.busy, t.note) = (false, Some(format!("Update failed: {error}"))));
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if Instant::now() >= next_check {
            next_check = Instant::now() + DAY;
            if update::replaced_on_disk(&exe) {
                let todo = handle.update(|t| t.todo.clone()).flatten().unwrap_or_default();
                handle.shutdown().wait();
                return Err(restart(&exe, false, &todo));
            }
            if update_checks_enabled() {
                match update::available() {
                    Ok(Some(version)) => {
                        handle.update(|t| t.offer = Some(version));
                    }
                    Ok(None) => {}
                    Err(_) => next_check = Instant::now() + Duration::from_secs(3600),
                }
            }
        }
        // A tray left over from an ended session would stop the next login's from starting, and
        // ksni does not notice that the bus is gone.
        if handle.is_stopped() || !bus_is_there() {
            return Ok(());
        }
        // Picks up changes made from the command line.
        let (names, daily, missing) = (harnesses(), update_checks_enabled(), install::missing().join(", "));
        let protect = protection_on();
        handle.update(|t| (t.harnesses, t.daily, t.missing, t.protect) = (names, daily, missing, protect));
    }
}

/// False once nothing listens on the session bus socket. Address forms other than a Unix
/// socket are taken to be alive.
fn bus_is_there() -> bool {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_else(|_| {
        format!("unix:path={}/bus", std::env::var("XDG_RUNTIME_DIR").unwrap_or_default())
    });
    let Some(options) = address.split(';').next().and_then(|first| first.strip_prefix("unix:")) else { return true };
    options.split(',').find_map(|option| match option.split_once('=')? {
        ("path", path) => Some(UnixStream::connect(path).is_ok()),
        ("abstract", name) => Some(
            SocketAddr::from_abstract_name(name).and_then(|a| UnixStream::connect_addr(&a)).is_ok(),
        ),
        _ => None,
    }).unwrap_or(true)
}

/// Becomes the program now on disk. Returns only if that fails.
fn restart(exe: &std::path::Path, updated: bool, todo: &str) -> String {
    let mut command = std::process::Command::new(exe);
    command.arg("watch").env("CLIPBOARD_GUARD_TODO", todo).env_remove("CLIPBOARD_GUARD_UPDATED");
    if updated {
        command.env("CLIPBOARD_GUARD_UPDATED", "1");
    }
    // The lock is released by exec, so the new program can take it.
    format!("could not restart: {}", command.exec())
}
