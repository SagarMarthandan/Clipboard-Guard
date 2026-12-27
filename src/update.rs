//! Finds and installs newer releases. This is the only code that uses the network, and only
//! through `/usr/bin/curl`. Scanning and harness hooks never do.
use crate::install;
use sha2::{Digest, Sha256};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const RELEASES: &str = "https://github.com/SagarMarthandan/Clipboard-Guard/releases";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

fn parse(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.').map(|p| p.parse().ok());
    let parsed = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(parsed)
}

/// Only strictly newer versions are offered, so an update can never downgrade.
fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((parse(candidate), parse(current)), (Some(a), Some(b)) if a > b)
}

/// The version in the address that `releases/latest` redirects to.
fn version_in(redirect: &str) -> Option<&str> {
    let version = redirect.trim().strip_prefix(RELEASES)?.strip_prefix("/tag/v")?;
    parse(version).map(|_| version)
}

fn run(program: &[&str], args: &[&str]) -> Result<String, String> {
    let path = program.iter().find(|p| Path::new(p).exists()).ok_or_else(|| format!("{} is missing", program[0]))?;
    let output = Command::new(path).args(args).output().map_err(|e| format!("could not run {path}: {e}"))?;
    if !output.status.success() {
        return Err(format!("{path} failed: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn curl(args: &[&str]) -> Result<String, String> {
    // -q must come first: a ~/.curlrc could otherwise switch off certificate checks.
    let mut all = vec!["-q", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "-fsS"];
    all.extend(["--max-time", "120", "--max-filesize", "50000000"]);
    all.extend(args);
    run(&["/usr/bin/curl"], &all)
}

/// The latest released version, if it is newer than this one.
pub fn available() -> Result<Option<String>, String> {
    let latest = format!("{RELEASES}/latest");
    let redirect = curl(&["-o", "/dev/null", "-w", "%{redirect_url}", &latest])?;
    let version = version_in(&redirect).ok_or("could not read the latest version from GitHub")?;
    Ok(is_newer(version, CURRENT).then(|| version.to_string()))
}

fn target() -> Result<&'static str, String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        _ => Err("there is no release for this system".into()),
    }
}

/// Copies owned by a package manager are left to it.
fn managed_by(path: &Path) -> Option<&'static str> {
    let path = path.to_string_lossy();
    if path.contains("/Cellar/") {
        Some("installed with Homebrew: run `brew upgrade --fetch-HEAD clipboard-guard`")
    } else if path.contains("/node_modules/") {
        Some("installed with npm: run `npm install -g clipboard-guard@latest`")
    } else {
        None
    }
}

/// `checksum` is a `shasum` line: the hex digest, then the file name.
fn matches_checksum(data: &[u8], checksum: &str) -> bool {
    let actual: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
    checksum.split_whitespace().next() == Some(actual.as_str())
}

fn stage_and_swap(version: &str, staging: &Path, exe: &Path) -> Result<(), String> {
    let name = format!("clipboard-guard-{}.tar.gz", target()?);
    let url = format!("{RELEASES}/download/v{version}/{name}");
    let archive = staging.join(&name);
    let path = archive.to_str().ok_or("unreadable install path")?;
    curl(&["-L", "-o", path, &url])?;
    let checksum = curl(&["-L", &format!("{url}.sha256")])?;
    let data = std::fs::read(&archive).map_err(|e| e.to_string())?;
    if !matches_checksum(&data, &checksum) {
        return Err("checksum mismatch, nothing was changed".into());
    }
    let folder = staging.to_str().ok_or("unreadable install path")?;
    run(&["/usr/bin/tar", "/bin/tar"], &["-xzf", path, "-C", folder, "clipboard-guard"])?;
    let new = staging.join("clipboard-guard");
    if !std::fs::symlink_metadata(&new).is_ok_and(|m| m.is_file()) {
        return Err("the archive does not hold the program".into());
    }
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let reported = run(&[new.to_str().ok_or("unreadable install path")?], &["--version"])?;
    if reported.trim() != format!("clipboard-guard {version}") {
        return Err("the downloaded program reports a different version".into());
    }
    // One step, so there is never a moment without a working program.
    std::fs::rename(&new, exe).map_err(|e| format!("could not replace {}: {e}", exe.display()))
}

/// Replaces this program with the release `version` and returns its path.
pub fn download(version: &str) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().and_then(|p| p.canonicalize()).map_err(|e| e.to_string())?;
    if let Some(advice) = managed_by(&exe) {
        return Err(advice.into());
    }
    let staging = exe.with_file_name(format!(".clipboard-guard-update-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| format!("cannot write next to {}: {e}", exe.display()))?;
    let result = stage_and_swap(version, &staging, &exe);
    let _ = std::fs::remove_dir_all(&staging);
    result.map(|()| exe)
}

/// True if the program on disk is no longer this version, for example after `brew upgrade`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn replaced_on_disk() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    let version = exe.to_str().map(|path| run(&[path], &["--version"]));
    // A missing file is not a reason to quit: there would be nothing to start again.
    matches!(version, Some(Ok(v)) if v.trim() != format!("clipboard-guard {CURRENT}"))
}

/// What the user still has to do after an update.
pub const CODEX_NOTE: &str = "Codex hooks changed: open codex and run /hooks to trust them again.";

/// Rewrites the adapters and hooks that are already set up, using the new program's versions.
/// The watcher leaves itself out: it restarts by exiting. Returns true if Codex's hooks changed,
/// because Codex skips changed hooks until they are trusted.
pub fn refresh(exe: &Path, include_watcher: bool) -> Result<bool, String> {
    let names = install::configured_names(include_watcher);
    // `install` with no names would set up every harness.
    if names.is_empty() {
        return Ok(false);
    }
    let mut args = vec!["install"];
    args.extend(names);
    let codex = install::codex_hooks();
    let result = run(&[exe.to_str().ok_or("unreadable install path")?], &args);
    // Compared even after a failure: the other harnesses were still set up.
    let changed = codex != install::codex_hooks();
    match result {
        Ok(_) => Ok(changed),
        Err(error) if changed => Err(format!("{error}\n{CODEX_NOTE}")),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_newer_versions_are_offered() {
        assert!(is_newer("0.1.10", "0.1.9"));
        assert!(is_newer("1.0.0", "0.9.9"));
        for old in ["0.1.2", "0.1.1", "nonsense", "1.0", "1.0.0.0", "1.0.0-beta"] {
            assert!(!is_newer(old, "0.1.2"), "{old}");
        }
    }

    #[test]
    fn version_comes_only_from_our_release_page() {
        assert_eq!(version_in(&format!("{RELEASES}/tag/v1.2.3\n")), Some("1.2.3"));
        for bad in ["", "https://evil.example/releases/tag/v9.9.9", &format!("{RELEASES}/tag/v1.2.3/../x")] {
            assert_eq!(version_in(bad), None, "{bad}");
        }
    }

    #[test]
    fn checksum_must_match() {
        let line = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  file.tar.gz\n";
        assert!(matches_checksum(b"hello", line));
        assert!(!matches_checksum(b"hellO", line));
        assert!(!matches_checksum(b"hello", ""));
    }

    #[test]
    fn package_managers_keep_their_copies() {
        assert!(managed_by(Path::new("/opt/homebrew/Cellar/clipboard-guard/1/bin/clipboard-guard")).is_some());
        assert!(managed_by(Path::new("/usr/lib/node_modules/x/bin/clipboard-guard")).is_some());
        assert!(managed_by(Path::new("/home/a/.local/bin/clipboard-guard")).is_none());
    }
}
