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

fn read_only(path: &str) -> bool {
    let Ok(path) = std::ffi::CString::new(path) else { return false };
    // SAFETY: statvfs fills the zeroed struct from a NUL-terminated path.
    let mut info: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statvfs(path.as_ptr(), &mut info) == 0 && info.f_flag & libc::ST_RDONLY != 0 }
}

/// Opening the app puts its icon in the menu bar, through the login item so that there is
/// only ever one copy and it comes back after a restart.
pub fn open() {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    // Hooks would point at a place that disappears.
    // A disk image is read-only; an external drive is fine.
    if read_only(&exe) || exe.contains("/AppTranslocation/") {
        tell("Drag Clipboard Guard to the Applications folder first, then open it from there.");
        return;
    }
    if let Err(error) = install::start_watcher() {
        tell(&format!("Could not start: {error}"));
        std::process::exit(1);
    }
}
