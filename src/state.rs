//! Settings and counters. Nothing here ever holds clipboard content.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}

pub fn directory() -> PathBuf {
    std::env::var_os("CLIPBOARD_GUARD_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".config/clipboard-guard"))
}

fn write(name: &str, value: &Value) -> io::Result<()> {
    let dir = directory();
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let temporary = dir.join(format!("{name}.{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
    file.write_all(value.to_string().as_bytes())?;
    std::fs::rename(temporary, dir.join(name))
}

fn read(name: &str) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(directory().join(name)).ok()?).ok()
}

/// Your own email addresses and phone numbers, kept only as salted hashes.
#[derive(Default)]
pub struct Allowlist {
    salt: String,
    hashes: Vec<String>,
}

fn normalize(value: &str, rule: &str) -> String {
    if rule == "phone" {
        value.chars().filter(char::is_ascii_digit).collect()
    } else {
        value.to_lowercase()
    }
}

impl Allowlist {
    pub fn load() -> Allowlist {
        let Some(v) = read("allow.json") else { return Allowlist::default() };
        Allowlist {
            salt: v["salt"].as_str().unwrap_or_default().into(),
            hashes: v["hashes"].as_array().into_iter().flatten().filter_map(|h| h.as_str().map(Into::into)).collect(),
        }
    }

    fn hash(&self, value: &str) -> String {
        Sha256::digest(format!("{}{value}", self.salt)).iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn contains(&self, value: &str, rule: &str) -> bool {
        !self.hashes.is_empty() && self.hashes.contains(&self.hash(&normalize(value, rule)))
    }

    pub fn add(&mut self, value: &str) -> io::Result<()> {
        if self.salt.is_empty() {
            let mut random = [0u8; 16];
            std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
            self.salt = random.iter().map(|b| format!("{b:02x}")).collect();
        }
        let hash = self.hash(&normalize(value, if value.contains('@') { "email" } else { "phone" }));
        if !self.hashes.contains(&hash) {
            self.hashes.push(hash);
        }
        write("allow.json", &json!({"salt": self.salt, "hashes": self.hashes}))
    }
}

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// How long "until resumed" lasts. Infinity cannot be stored as JSON.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const PAUSE_FOREVER: f64 = 100.0 * 365.0 * 86_400.0;

/// What the menu says about the clipboard warning, `left` seconds before a pause ends.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn pause_status(left: f64) -> String {
    let minutes = (left / 60.0).ceil() as u64;
    match () {
        _ if left <= 0.0 => "Watching the clipboard".into(),
        _ if left > 86_400.0 => "Warnings paused".into(),
        _ if minutes < 60 => format!("Warnings paused for {minutes} min"),
        _ => format!("Warnings paused for {} h {} min", minutes / 60, minutes % 60),
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn paused_until() -> f64 {
    read("pause.json").and_then(|v| v.as_f64()).unwrap_or(0.0)
}

pub fn pause(seconds: f64) -> io::Result<()> {
    write("pause.json", &json!(now() + seconds))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn update_checks_enabled() -> bool {
    read("update.json").and_then(|v| v["check"].as_bool()).unwrap_or(true)
}

pub fn set_update_checks(enabled: bool) -> io::Result<()> {
    write("update.json", &json!({"check": enabled}))
}

fn lock_file(name: &str) -> io::Result<std::fs::File> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(directory())?;
    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600)
        .open(directory().join(name))
}

/// Takes the lock if nobody holds it. It goes away with the process, so it is never stale.
fn lock(file: &std::fs::File) -> bool {
    // SAFETY: flock on a descriptor this function borrows.
    unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(file), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Held by the one icon of a user. None if another copy is already running. The file holds the
/// process number.
pub fn single_instance(name: &str) -> io::Result<Option<std::fs::File>> {
    let mut file = lock_file(name)?;
    // A hook may be probing the lock at this very moment, so try a few times.
    let taken = (0..5).any(|attempt| {
        std::thread::sleep(std::time::Duration::from_millis(20 * attempt));
        lock(&file)
    });
    if !taken {
        return Ok(None);
    }
    file.set_len(0)?;
    write!(file, "{}", std::process::id())?;
    Ok(Some(file))
}

/// The process number last written into the lock file, whether or not it is still held.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn last_holder(name: &str) -> Option<u32> {
    std::fs::read_to_string(directory().join(name)).ok()?.trim().parse().ok()
}

/// The process holding the lock, if any. Only meaningful while it is held, so a reused process
/// number is never returned for a free lock.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn holder(name: &str) -> Option<i32> {
    let mut file = lock_file(name).ok()?;
    if lock(&file) {
        return None;
    }
    let mut text = String::new();
    file.read_to_string(&mut text).ok()?;
    text.trim().parse().ok().filter(|pid| *pid > 1)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn setup_asked() -> bool {
    directory().join("setup-asked").exists()
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn set_setup_asked() -> io::Result<()> {
    write("setup-asked", &json!(true))
}

/// The "Protect AI Tools" switch in the menu. Off only if it was switched off and an icon that
/// shows it is running: a file left behind by a killed or removed icon counts for nothing.
pub fn protection_on() -> bool {
    read("protection.json").and_then(|v| v["on"].as_bool()).unwrap_or(true) || !(running(WATCHER_LOCK) || running(TRAY_LOCK))
}

pub const WATCHER_LOCK: &str = "watcher.lock";
pub const TRAY_LOCK: &str = "tray.lock";

/// True if a process holds this lock. A shared probe, so that checks do not block each other.
fn running(name: &str) -> bool {
    let Ok(file) = std::fs::File::open(directory().join(name)) else { return false };
    // SAFETY: flock on a descriptor this function owns; closing it releases the lock.
    let taken = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), libc::LOCK_SH | libc::LOCK_NB) };
    taken != 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn set_protection(on: bool) -> io::Result<()> {
    write("protection.json", &json!({"on": on}))
}

/// Alert counts by rule, for tuning noisy rules.
pub fn counts() -> BTreeMap<String, u64> {
    read("counts.json")
        .and_then(|v| v.as_object().map(|o| o.iter().filter_map(|(k, v)| Some((k.clone(), v.as_u64()?))).collect()))
        .unwrap_or_default()
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn count_alert<'a>(rules: impl IntoIterator<Item = &'a str>) {
    let mut all = counts();
    for rule in rules {
        *all.entry(rule.to_string()).or_default() += 1;
    }
    let _ = write("counts.json", &json!(all));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_status_reads_well() {
        assert_eq!(pause_status(-5.0), "Watching the clipboard");
        assert_eq!(pause_status(599.0), "Warnings paused for 10 min");
        assert_eq!(pause_status(3600.0), "Warnings paused for 1 h 0 min");
        assert_eq!(pause_status(PAUSE_FOREVER), "Warnings paused");
    }
}
