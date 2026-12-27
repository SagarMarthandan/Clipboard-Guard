//! Linux tray icon (StatusNotifierItem): what is set up, updates and Quit. There is no clipboard
//! warning on Linux, so there is nothing to pause or count.
use crate::state::{directory, set_update_checks, update_checks_enabled};
use crate::{install, update};
use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// 48x48, one byte of opacity per pixel.
const ALPHA: &[u8] = include_bytes!("../assets/menubar.alpha");
const DAY: Duration = Duration::from_secs(86_400);

enum Command {
    Check,
    Install,
    ToggleDaily,
    Quit,
}

struct Tray {
    commands: Sender<Command>,
    harnesses: String,
    /// The result of the last check or update.
    note: Option<String>,
    offer: Option<String>,
    daily: bool,
    busy: bool,
}

fn text(label: impl Into<String>) -> MenuItem<Tray> {
    StandardItem { label: label.into(), enabled: false, ..Default::default() }.into()
}

fn action(label: impl Into<String>, enabled: bool, command: fn() -> Command) -> MenuItem<Tray> {
    let activate = Box::new(move |tray: &mut Tray| {
        let _ = tray.commands.send(command());
    });
    // A single underscore marks a shortcut letter.
    StandardItem { label: label.into().replace('_', "__"), enabled, activate, ..Default::default() }.into()
}

impl ksni::Tray for Tray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "clipboard-guard".into()
    }

    fn title(&self) -> String {
        "Clipboard Guard".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        // Light grey, because most panels are dark. The format is ARGB.
        let data = ALPHA.iter().flat_map(|&a| [a, 0xdd, 0xdd, 0xdd]).collect();
        vec![ksni::Icon { width: 48, height: 48, data }]
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items = vec![text(format!("Clipboard Guard {}", update::CURRENT)), text(self.harnesses.clone())];
        items.extend(self.note.clone().map(text));
        items.push(MenuItem::Separator);
        items.push(match &self.offer {
            Some(version) => action(format!("Update to {version}"), !self.busy, || Command::Install),
            None => action("Check for Updates", !self.busy, || Command::Check),
        });
        items.push(
            CheckmarkItem {
                label: "Check Daily".into(),
                checked: self.daily,
                activate: Box::new(|tray: &mut Self| {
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
    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        true
    }
}

fn harnesses() -> String {
    match install::configured_names(false).join(", ") {
        names if names.is_empty() => "No harness set up".into(),
        names => format!("Guarding: {names}"),
    }
}

fn lock_file() -> io::Result<File> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(directory())?;
    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600)
        .open(directory().join("tray.lock"))
}

/// False if another tray holds it. The lock goes away with the process, so it is never stale.
fn lock(file: &File) -> bool {
    // SAFETY: flock on a descriptor this function borrows.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Stops a running tray, if there is one.
pub fn stop() {
    let Ok(mut file) = lock_file() else { return };
    // Signal only while the lock is held, so a reused process number is never hit.
    if lock(&file) {
        return;
    }
    let mut text = String::new();
    let _ = file.read_to_string(&mut text);
    let Some(pid) = text.trim().parse::<libc::pid_t>().ok().filter(|p| *p > 1) else { return };
    // SAFETY: a plain signal to our own tray.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    for _ in 0..50 {
        if lock(&file) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn run() -> Result<(), String> {
    let failed = |e: io::Error| format!("could not start the tray icon: {e}");
    let mut held = lock_file().map_err(failed)?;
    if !lock(&held) {
        println!("the tray icon is already running");
        return Ok(());
    }
    held.set_len(0).and_then(|()| write!(held, "{}", std::process::id())).map_err(failed)?;

    let (commands, received) = channel();
    let note = std::env::var("CLIPBOARD_GUARD_NOTE").ok().filter(|n| !n.is_empty());
    let tray = Tray { commands, harnesses: harnesses(), note, offer: None, daily: update_checks_enabled(), busy: false };
    // At login the panel may not be ready yet.
    let handle = tray.assume_sni_available(true).spawn().map_err(|e| format!("could not start the tray icon: {e}"))?;
    // Read once: after a replacement Linux reports this as "path (deleted)".
    let exe = std::env::current_exe().map_err(failed)?;
    let mut next_check = Instant::now() + Duration::from_secs(30);
    loop {
        let wait = next_check.saturating_duration_since(Instant::now()).min(Duration::from_secs(60));
        match received.recv_timeout(wait) {
            Ok(Command::Quit) | Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Ok(Command::ToggleDaily) => {
                if let Err(error) = set_update_checks(!update_checks_enabled()) {
                    handle.update(|t| t.note = Some(format!("Could not save: {error}")));
                }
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
                        let note = match update::refresh(&new, false) {
                            Ok(false) => "Updated. Restart open harness sessions.".into(),
                            Ok(true) => update::CODEX_NOTE.into(),
                            Err(error) => format!("Updated, but setup failed: {error}"),
                        };
                        // Carry the message over to the new program, which starts below.
                        handle.shutdown().wait();
                        return Err(restart(&new, &note));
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
                handle.shutdown().wait();
                return Err(restart(&exe, ""));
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
        // Picks up changes made from the command line.
        let (names, daily) = (harnesses(), update_checks_enabled());
        handle.update(|t| (t.harnesses, t.daily) = (names, daily));
    }
}

/// Becomes the program now on disk. Returns only if that fails.
fn restart(exe: &std::path::Path, note: &str) -> String {
    let mut command = std::process::Command::new(exe);
    command.arg("watch").env("CLIPBOARD_GUARD_NOTE", note);
    // The lock is released by exec, so the new program can take it.
    format!("could not restart: {}", command.exec())
}
