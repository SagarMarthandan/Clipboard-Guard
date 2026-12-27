//! Clipboard Guard.app: what happens when the app itself is opened.
use crate::install;
use crate::update::bundle_of;
use std::path::PathBuf;
use std::process::Command;

pub const NAME: &str = "Clipboard Guard";

pub fn bundle() -> Option<PathBuf> {
    bundle_of(&std::env::current_exe().ok()?)
}

/// A dialog that works without a running app.
fn tell(message: &str) {
    let quoted = message.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("display dialog \"{quoted}\" with title \"{NAME}\" buttons {{\"OK\"}} default button 1");
    let _ = Command::new("/usr/bin/osascript").args(["-e", &script]).output();
}

/// Opening the app puts its icon in the menu bar, through the login item so that there is
/// only ever one copy and it comes back after a restart.
pub fn open() {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    // Hooks would point at a place that disappears.
    if exe.starts_with("/Volumes/") || exe.contains("/AppTranslocation/") {
        tell("Drag Clipboard Guard to the Applications folder first, then open it from there.");
        return;
    }
    if let Err(error) = install::start_watcher() {
        tell(&format!("Could not start: {error}"));
        std::process::exit(1);
    }
}
