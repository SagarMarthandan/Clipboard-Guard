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
