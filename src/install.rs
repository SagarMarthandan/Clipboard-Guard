//! Writes and removes each harness's configuration. Existing files are backed up first.
use crate::state::{directory, home, now};
use serde_json::{json, Map, Value};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const HARNESSES: [&str; 7] = ["claude", "codex", "pi", "omp", "opencode", "hermes", "deepseek"];
const PI_ADAPTER: &str = include_str!("../adapters/pi.ts");
const OPENCODE_PLUGIN: &str = include_str!("../adapters/opencode.js");
const HERMES_PLUGIN: &str = include_str!("../adapters/hermes_plugin.py");
pub const LABEL: &str = "io.github.sagarmarthandan.clipboard-guard";
/// Marks our hook entries, so install is repeatable and uninstall removes only our own.
const TAG: &str = "clipboard-guard";

fn env_dir(variable: &str, fallback: &str) -> PathBuf {
    std::env::var_os(variable).map(PathBuf::from).unwrap_or_else(|| home().join(fallback))
}

fn xdg_config() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home().join(".config"))
}

fn config_dir(name: &str) -> PathBuf {
    match name {
        "claude" => env_dir("CLAUDE_CONFIG_DIR", ".claude"),
        "codex" => env_dir("CODEX_HOME", ".codex"),
        "pi" => env_dir("PI_CODING_AGENT_DIR", ".pi/agent"),
        "omp" => home().join(".omp/agent"),
        "opencode" => xdg_config().join("opencode"),
        "hermes" => env_dir("HERMES_HOME", ".hermes"),
        _ => home().join(".deepseek"),
    }
}

/// Path written into configs. A PATH entry is preferred because it survives upgrades (Homebrew).
fn binary() -> io::Result<String> {
    let current = std::env::current_exe()?;
    let real = current.canonicalize()?;
    let on_path = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(TAG))
            .find(|candidate| candidate.is_absolute() && candidate.canonicalize().is_ok_and(|c| c == real))
    });
    let chosen = on_path.unwrap_or(current).to_string_lossy().into_owned();
    if from_npx(&chosen) {
        return keep_copy(&real);
    }
    Ok(chosen)
}

/// npx runs programs from a cache folder that can disappear at any time.
fn from_npx(path: &str) -> bool {
    path.contains("/_npx/")
}

/// Where the copy that hooks run is kept, the same place as with the install script.
fn kept_path() -> PathBuf {
    // Hooks run from other folders, so a relative path would break them.
    let custom = std::env::var_os("CLIPBOARD_GUARD_BIN_DIR").map(PathBuf::from).filter(|p| p.is_absolute());
    custom.unwrap_or_else(|| home().join(".local/bin")).join(TAG)
}

/// Copies this program somewhere permanent, unless a newer one is already there.
fn keep_copy(source: &Path) -> io::Result<String> {
    let target = kept_path();
    let installed = std::process::Command::new(&target).arg("--version").output().ok();
    let installed = installed.as_ref().map(|o| String::from_utf8_lossy(&o.stdout));
    let newer = installed
        .as_ref()
        .and_then(|text| text.trim().strip_prefix("clipboard-guard "))
        .is_some_and(|version| crate::update::is_newer(version, crate::update::CURRENT));
    let data = std::fs::read(source)?;
    if !newer && std::fs::read(&target).ok().as_ref() != Some(&data) {
        std::fs::create_dir_all(target.parent().expect("parent"))?;
        let temporary = target.with_file_name(format!(".{TAG}-{}", std::process::id()));
        let written = std::fs::write(&temporary, &data)
            .and_then(|()| std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o755)))
            .and_then(|()| std::fs::rename(&temporary, &target));
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
    }
    Ok(target.to_string_lossy().into_owned())
}

fn shell_quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', r"'\''"))
}

fn backup(path: &Path) -> io::Result<()> {
    if path.exists() {
        let data = std::fs::read(path)?;
        let stamp = now() as u64;
        // Settings can hold tokens: owner-only, and never overwrite an earlier backup.
        for n in 0.. {
            let mut copy = path.as_os_str().to_owned();
            copy.push(format!(".bak-clipboard-guard-{stamp}-{n}"));
            match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(copy) {
                Ok(mut file) => return file.write_all(&data),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn read_json(path: &Path) -> io::Result<Value> {
    match std::fs::read(path) {
        // Never overwrite a file we cannot parse.
        Ok(data) => serde_json::from_slice(&data)
            .map_err(|e| io::Error::other(format!("{} is not valid JSON ({e}); left unchanged", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e),
    }
}

fn save_json(path: &Path, before: &Value, after: &Value) -> io::Result<()> {
    if before == after {
        return Ok(());
    }
    backup(path)?;
    std::fs::create_dir_all(path.parent().expect("parent"))?;
    write_atomic(path, &(serde_json::to_string_pretty(after)? + "\n"))
}

/// Replaces a file in one step, keeping symlinked dotfiles and permissions.
fn write_atomic(path: &Path, content: &str) -> io::Result<()> {
    let target = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let mode = std::fs::metadata(&target).map_or(0o600, |m| m.permissions().mode());
    let mut name = target.as_os_str().to_owned();
    name.push(format!(".clipboard-guard-{}", std::process::id()));
    let temporary = PathBuf::from(name);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temporary)
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .and_then(|()| std::fs::rename(&temporary, &target));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// Our own commands look like `'/path/clipboard-guard' hook claude`.
fn is_ours(command: &str) -> bool {
    command.contains("clipboard-guard' hook ")
}

/// Removes our entries from a `hooks` object, leaving everyone else's alone.
fn strip(hooks: &mut Map<String, Value>) {
    for groups in hooks.values_mut().filter_map(Value::as_array_mut) {
        groups.retain_mut(|group| match group.get_mut("hooks").and_then(Value::as_array_mut) {
            Some(list) => {
                let before = list.len();
                list.retain(|h| !h["command"].as_str().is_some_and(is_ours));
                !(list.is_empty() && before > 0)
            }
            None => true,
        });
    }
    hooks.retain(|_, groups| !groups.as_array().is_some_and(Vec::is_empty));
}

/// (event, matcher, block the action if the hook fails)
type Events = &'static [(&'static str, Option<&'static str>, bool)];
const CLAUDE_EVENTS: Events = &[
    ("UserPromptSubmit", None, true),
    ("PreToolUse", Some("Write|Edit|MultiEdit|NotebookEdit"), true),
    ("PostToolUse", Some("*"), false),
    ("PostToolUseFailure", Some("*"), false),
];
const CODEX_EVENTS: Events =
    &[("UserPromptSubmit", None, false), ("PreToolUse", Some("Write|Edit|apply_patch"), false), ("PostToolUse", Some(".*"), false)];

fn edit_hooks(root: &mut Value, events: Events, command: Option<&str>) -> io::Result<()> {
    let invalid = || io::Error::other("unexpected shape of the hooks settings; left unchanged");
    let object = root.as_object_mut().ok_or_else(invalid)?;
    let hooks = object.entry("hooks").or_insert_with(|| json!({})).as_object_mut().ok_or_else(invalid)?;
    strip(hooks);
    if let Some(command) = command {
        for (event, matcher, block) in events {
            let mut handler = json!({"type": "command", "command": command, "timeout": 10});
            if *block {
                handler["onFailure"] = json!("block");
            }
            let mut group = json!({"hooks": [handler]});
            if let Some(matcher) = matcher {
                group["matcher"] = json!(matcher);
            }
            hooks.entry(*event).or_insert_with(|| json!([])).as_array_mut().ok_or_else(invalid)?.push(group);
        }
    }
    if hooks.is_empty() {
        object.remove("hooks");
    }
    Ok(())
}

fn claude(install: bool) -> io::Result<String> {
    let path = config_dir("claude").join("settings.json");
    let before = read_json(&path)?;
    let mut after = before.clone();
    let command = if install { Some(format!("{} hook claude", shell_quote(&binary()?))) } else { None };
    edit_hooks(&mut after, CLAUDE_EVENTS, command.as_deref())?;
    // @file mentions put file contents in the prompt without any hook seeing them.
    let ours = directory().join("claude-env-added");
    if install {
        let env = after.as_object_mut().expect("object").entry("env").or_insert_with(|| json!({}));
        if let Some(env) = env.as_object_mut() {
            if !env.contains_key("CLAUDE_CODE_DISABLE_FILE_MENTIONS") {
                env.insert("CLAUDE_CODE_DISABLE_FILE_MENTIONS".into(), json!("1"));
                std::fs::create_dir_all(directory())?;
                std::fs::write(&ours, "")?;
            }
        }
    } else if ours.exists() {
        if let Some(env) = after.get_mut("env").and_then(Value::as_object_mut) {
            env.remove("CLAUDE_CODE_DISABLE_FILE_MENTIONS");
            if env.is_empty() {
                after.as_object_mut().expect("object").remove("env");
            }
        }
    }
    save_json(&path, &before, &after)?;
    // Only after a successful save, so that a failed uninstall can be retried.
    if !install && ours.exists() {
        std::fs::remove_file(&ours)?;
    }
    Ok(if install {
        format!("{}\n  Restart open sessions. Needs Claude Code 2.1.299 or later.", path.display())
    } else {
        path.display().to_string()
    })
}

fn codex(install: bool) -> io::Result<String> {
    let path = config_dir("codex").join("hooks.json");
    let before = read_json(&path)?;
    let mut after = before.clone();
    let command = if install { Some(format!("{} hook codex", shell_quote(&binary()?))) } else { None };
    edit_hooks(&mut after, CODEX_EVENTS, command.as_deref())?;
    save_json(&path, &before, &after)?;
    Ok(if install {
        format!("{}\n  Codex skips new hooks until you trust them: open codex and run /hooks.", path.display())
    } else {
        path.display().to_string()
    })
}

fn file(path: &Path, content: Option<String>) -> io::Result<()> {
    match content {
        Some(content) => {
            std::fs::create_dir_all(path.parent().expect("parent"))?;
            std::fs::write(path, content)
        }
        None => match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

/// The template holds the path inside a double-quoted string literal.
fn template(source: &str) -> io::Result<String> {
    let escaped = serde_json::to_string(&binary()?)?;
    Ok(source.replace("__CLIPBOARD_GUARD_BIN__", &escaped[1..escaped.len() - 1]))
}

fn extension(name: &str, install: bool) -> io::Result<String> {
    let path = plugin_file(name);
    file(&path, if install { Some(template(PI_ADAPTER)?) } else { None })?;
    Ok(path.display().to_string())
}

/// The file that loads us into pi, omp or opencode.
fn plugin_file(name: &str) -> PathBuf {
    let file = if name == "opencode" { "plugins/clipboard-guard.js" } else { "extensions/clipboard-guard.ts" };
    config_dir(name).join(file)
}

fn opencode(install: bool) -> io::Result<String> {
    let path = plugin_file("opencode");
    file(&path, if install { Some(template(OPENCODE_PLUGIN)?) } else { None })?;
    Ok(if install {
        format!("{}\n  Restart opencode. Needs 1.18.29 or later, or any 2.x.", path.display())
    } else {
        path.display().to_string()
    })
}

fn hermes(install: bool) -> io::Result<String> {
    let dir = config_dir("hermes").join("plugins/clipboard-guard");
    let manifest = "name: clipboard-guard\nversion: \"0.1\"\ndescription: Keeps secrets out of the model context\n\
        provides_hooks:\n  - transform_tool_result\n  - transform_terminal_output\n  - pre_tool_call\n  - pre_gateway_dispatch\n";
    file(&dir.join("plugin.yaml"), install.then(|| manifest.to_string()))?;
    file(&dir.join("__init__.py"), if install { Some(template(HERMES_PLUGIN)?) } else { None })?;
    if !install {
        let _ = std::fs::remove_dir_all(dir.join("__pycache__"));
        let _ = std::fs::remove_dir(&dir);
        return Ok(dir.display().to_string());
    }
    Ok(format!("{}\n  EXPERIMENTAL. Enable it: hermes plugins enable clipboard-guard\n  \
        Hermes cannot block prompts you type in the terminal; only tool output is redacted.", dir.display()))
}

fn deepseek(install: bool) -> io::Result<String> {
    let path = directory().join("deepseek-hooks.json");
    if !install {
        file(&path, None)?;
        return Ok(format!("{}\n  Also remove the dsh-hooks-claude-code entry from your DeepSeek Harness config.", path.display()));
    }
    let mut root = json!({});
    edit_hooks(&mut root, CODEX_EVENTS, Some(&format!("{} hook deepseek", shell_quote(&binary()?))))?;
    file(&path, Some(serde_json::to_string_pretty(&root)? + "\n"))?;
    Ok(format!(
        "{}\n  EXPERIMENTAL. Add this to your DeepSeek Harness config:\n\n  - name: '@deepseek-ai/dsh-hooks-claude-code'\n    config:\n      configPath: {}",
        path.display(),
        json!(path.to_string_lossy())
    ))
}

/// Where the watcher (macOS) or the tray icon (Linux) is set to start at login.
fn login_item() -> PathBuf {
    if cfg!(target_os = "linux") {
        xdg_config().join("autostart/clipboard-guard.desktop")
    } else {
        home().join(format!("Library/LaunchAgents/{LABEL}.plist"))
    }
}

/// Custom config folders, which something started at login may not inherit from your shell.
fn config_variables() -> impl Iterator<Item = (&'static str, String)> {
    ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "PI_CODING_AGENT_DIR", "HERMES_HOME", "CLIPBOARD_GUARD_HOME", "XDG_CONFIG_HOME"]
        .into_iter()
        .filter_map(|name| Some((name, std::env::var(name).ok()?)))
}

/// The config folders written into a LaunchAgent.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn remembered_variables(plist: &str) -> Vec<(&'static str, String)> {
    ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "PI_CODING_AGENT_DIR", "HERMES_HOME", "CLIPBOARD_GUARD_HOME", "XDG_CONFIG_HOME"]
        .into_iter()
        .filter_map(|name| {
            let (_, after) = plist.split_once(&format!("<key>{name}</key><string>"))?;
            let value = after.split_once("</string>")?.0;
            Some((name, value.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")))
        })
        .collect()
}

/// One argument of a desktop entry's Exec line.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn exec_quote(value: &str) -> String {
    let mut quoted = String::from("\"");
    for c in value.chars() {
        match c {
            // The file's own escaping halves backslashes before Exec is read.
            '\\' => quoted.push_str("\\\\\\\\"),
            '"' | '`' | '$' => {
                quoted.push_str("\\\\");
                quoted.push(c);
            }
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

fn graphical_session() -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
}

/// The application menu entry and its icon.
#[cfg(target_os = "linux")]
fn menu_entry(program: Option<&str>) -> io::Result<()> {
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home().join(".local/share"));
    let entry = program.map(|program| {
        format!(
            "[Desktop Entry]\nType=Application\nName=Clipboard Guard\nComment=Keeps secrets out of AI coding tools\n\
             Exec={} watch\nIcon=clipboard-guard\nCategories=Utility;\nTerminal=false\n",
            exec_quote(program)
        )
    });
    file(&data.join("applications/clipboard-guard.desktop"), entry)?;
    let icon = include_str!("../assets/icon.svg");
    file(&data.join("icons/hicolor/scalable/apps/clipboard-guard.svg"), program.map(|_| icon.to_string()))
}

#[cfg(target_os = "linux")]
fn watcher(install: bool) -> io::Result<String> {
    use std::os::unix::process::CommandExt;
    let path = login_item();
    // Without a display (ssh) a new tray could not start, so leave the running one alone. It
    // notices the new program within a day.
    if !install || graphical_session() {
        crate::tray::stop();
    }
    if !install {
        file(&path, None)?;
        menu_entry(None)?;
        return Ok(path.display().to_string());
    }
    let program = binary()?;
    menu_entry(Some(&program))?;
    let variables: Vec<String> = config_variables().map(|(name, value)| exec_quote(&format!("{name}={value}"))).collect();
    let env = if variables.is_empty() { String::new() } else { format!("env {} ", variables.join(" ")) };
    file(&path, Some(format!(
        "[Desktop Entry]\nType=Application\nName=Clipboard Guard\nComment=Tray icon\n\
         Exec={env}{} watch\nTerminal=false\n", exec_quote(&program)
    )))?;
    if !graphical_session() {
        return Ok(format!("{}\n  The tray icon starts at your next desktop login.", path.display()));
    }
    // Its own process group, so closing this terminal does not stop it.
    let mut child = std::process::Command::new(&program)
        .arg("watch")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()?;
    std::thread::sleep(std::time::Duration::from_millis(500));
    if child.try_wait()?.is_some() {
        return Err(io::Error::other("the tray icon stopped at once; run `clipboard-guard watch` to see why"));
    }
    Ok(format!("{}\n  Tray icon started. GNOME needs the AppIndicator extension to show it.", path.display()))
}

/// Sets up the icon and starts it now.
#[cfg(target_os = "macos")]
pub fn start_watcher() -> io::Result<()> {
    let path = login_item();
    // A login item that already points here is only started: writing it again from Finder
    // would lose the config folders it remembers from your shell.
    let program = xml(&binary()?);
    if std::fs::read_to_string(&path).is_ok_and(|text| text.contains(&format!("<string>{program}</string>"))) {
        // SAFETY: getuid cannot fail.
        let domain = format!("gui/{}", unsafe { libc::getuid() });
        let launchctl = |args: &[&str]| std::process::Command::new("/bin/launchctl").args(args).output().map(|o| o.status);
        launchctl(&["bootstrap", &domain, &path.to_string_lossy()])?;
        if launchctl(&["kickstart", &format!("{domain}/{LABEL}")])?.success() {
            return Ok(());
        }
    }
    watcher(true).map(drop)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
/// The file that names the program a harness runs.
fn config_file(name: &str) -> PathBuf {
    match name {
        "claude" => config_dir(name).join("settings.json"),
        "codex" => config_dir(name).join("hooks.json"),
        "pi" | "omp" | "opencode" => plugin_file(name),
        "hermes" => config_dir(name).join("plugins/clipboard-guard/__init__.py"),
        _ => directory().join("deepseek-hooks.json"),
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
/// Harnesses that run another copy of this program, for example an older command-line install.
pub fn elsewhere() -> Vec<&'static str> {
    let Ok(program) = binary() else { return Vec::new() };
    configured_names(false)
        .into_iter()
        .filter(|n| std::fs::read_to_string(config_file(n)).is_ok_and(|text| !text.contains(&program)))
        .collect()
}

/// Harnesses present on this machine that are not set up.
pub fn missing() -> Vec<&'static str> {
    HARNESSES.into_iter().filter(|n| config_dir(n).is_dir() && !configured(n)).collect()
}

/// Sets up these harnesses with the program `exe`. True if Codex hooks were added or changed,
/// which the user has to trust.
pub fn set_up(exe: &Path, names: Vec<&str>) -> Result<bool, String> {
    if names.is_empty() {
        return Ok(false);
    }
    let codex = codex_hooks();
    let output = std::process::Command::new(exe).arg("install").args(&names).output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(codex != codex_hooks())
}

/// Removes the login item and stops the icon. For the menu's Uninstall, from inside the icon.
#[cfg(target_os = "macos")]
pub fn remove_watcher() {
    let _ = std::fs::remove_file(login_item());
    let _ = std::fs::remove_file(directory().join("setup-asked"));
    stop_watcher();
}

/// Stops the running watcher. It starts again at the next login, or with `install watcher`.
#[cfg(target_os = "macos")]
pub fn stop_watcher() {
    // SAFETY: getuid cannot fail.
    let service = format!("gui/{}/{LABEL}", unsafe { libc::getuid() });
    let _ = std::process::Command::new("/bin/launchctl").args(["bootout", &service]).output();
}

#[cfg(not(target_os = "linux"))]
fn watcher(install: bool) -> io::Result<String> {
    if !cfg!(target_os = "macos") {
        return Err(io::Error::other("there is no icon or clipboard warning for this system"));
    }
    let path = login_item();
    // Opened from Finder there is no shell to take them from: the old login item has them.
    for (name, value) in remembered_variables(&std::fs::read_to_string(&path).unwrap_or_default()) {
        if std::env::var_os(name).is_none() {
            std::env::set_var(name, value);
        }
    }
    // SAFETY: getuid cannot fail.
    let domain = format!("gui/{}", unsafe { libc::getuid() });
    let launchctl = |args: &[&str]| {
        std::process::Command::new("/bin/launchctl").args(args).output().map(|o| o.status.success())
    };
    launchctl(&["bootout", &format!("{domain}/{LABEL}")])?;
    if !install {
        file(&path, None)?;
        return Ok(path.display().to_string());
    }
    let log = xml(&home().join("Library/Logs/clipboard-guard.log").to_string_lossy());
    // launchd does not inherit your shell, so keep custom config folders for updates.
    let variables: String = config_variables()
        .map(|(name, value)| format!("<key>{name}</key><string>{}</string>", xml(&value)))
        .collect();
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array><string>{}</string><string>watch</string></array>
  <key>EnvironmentVariables</key><dict>{variables}</dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#,
        xml(&binary()?)
    );
    file(&path, Some(plist))?;
    let file_path = path.to_string_lossy().into_owned();
    // bootout returns before the old agent is gone, so bootstrap can need a second try.
    for attempt in 0..5 {
        std::thread::sleep(std::time::Duration::from_millis(500 * attempt));
        if launchctl(&["bootstrap", &domain, &file_path])? {
            return Ok(path.display().to_string());
        }
    }
    Err(io::Error::other("launchctl could not start the watcher"))
}

fn apply(name: &str, install: bool) -> io::Result<String> {
    match name {
        "claude" => claude(install),
        "codex" => codex(install),
        "pi" | "omp" => extension(name, install),
        "opencode" => opencode(install),
        "hermes" => hermes(install),
        "deepseek" => deepseek(install),
        "watcher" => watcher(install),
        _ => Err(io::Error::other("unknown name")),
    }
}

/// True if one of our hook commands is in this settings file. A mention elsewhere, such as in
/// a permission rule, does not count: an update must not add hooks that were never set up.
fn has_our_hooks(path: PathBuf) -> bool {
    let Ok(root) = read_json(&path) else {
        // Unreadable JSON: go by the text, so that uninstall and update report the problem.
        return std::fs::read_to_string(&path).is_ok_and(|text| is_ours(&text));
    };
    root["hooks"]
        .as_object()
        .into_iter()
        .flat_map(Map::values)
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|group| group["hooks"].as_array())
        .flatten()
        .any(|hook| hook["command"].as_str().is_some_and(is_ours))
}

pub fn codex_hooks() -> Option<String> {
    std::fs::read_to_string(config_dir("codex").join("hooks.json")).ok()
}

fn configured(name: &str) -> bool {
    match name {
        "claude" => has_our_hooks(config_dir(name).join("settings.json")),
        "codex" => has_our_hooks(config_dir(name).join("hooks.json")),
        "pi" | "omp" | "opencode" => plugin_file(name).exists(),
        "hermes" => config_dir(name).join("plugins/clipboard-guard/__init__.py").exists(),
        "deepseek" => directory().join("deepseek-hooks.json").exists(),
        _ => login_item().exists(),
    }
}

pub fn run(names: &[&str], install: bool) {
    let npx = std::env::current_exe().is_ok_and(|exe| from_npx(&exe.to_string_lossy()));
    // The npx command is the plugin: it adds hooks, and no icon unless "watcher" is named.
    let hooks_only = npx || names.contains(&"--hooks-only");
    let mut names: Vec<&str> = names.iter().copied().filter(|n| !["all", "--hooks-only"].contains(n)).collect();
    if names.is_empty() {
        names = HARNESSES
            .into_iter()
            .filter(|n| if install { config_dir(n).is_dir() } else { configured(n) })
            .collect();
        // A Linux server has nowhere to put an icon.
        let desktop = cfg!(target_os = "macos") || (cfg!(target_os = "linux") && graphical_session());
        if if install { desktop && !hooks_only } else { configured("watcher") } {
            names.push("watcher");
        }
    }
    if names.is_empty() {
        println!("nothing to do: no harness found");
    }
    let mut failed = false;
    for name in names {
        match apply(name, install) {
            Ok(detail) => println!("{} {name}: {detail}", if install { "installed" } else { "removed" }),
            Err(error) => {
                eprintln!("FAILED {name}: {error}");
                failed = true;
            }
        }
    }
    if install && npx && kept_path().exists() {
        let path = kept_path();
        println!("\nThe hooks run {}. Keep it until you have uninstalled them.", path.display());
    }
    if failed {
        std::process::exit(1);
    }
}

/// The names that are currently set up.
pub fn configured_names(include_watcher: bool) -> Vec<&'static str> {
    let mut names: Vec<&str> = HARNESSES.into_iter().filter(|n| configured(n)).collect();
    if include_watcher && configured("watcher") {
        names.push("watcher");
    }
    names
}

pub fn status() {
    for name in HARNESSES.into_iter().chain(["watcher"]) {
        let state = match (configured(name), name == "watcher" || config_dir(name).is_dir()) {
            (true, _) => "set up",
            (false, true) => "not set up",
            (false, false) => "not found",
        };
        println!("{name:10} {state}");
    }
    if !crate::state::protection_on() {
        println!("\nAI tool protection is OFF (switched off in the menu)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_are_added_once_and_removed_cleanly() {
        let original = json!({"model": "x", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other"}]}]}});
        let mut root = original.clone();
        edit_hooks(&mut root, CLAUDE_EVENTS, Some("'/bin/clipboard-guard' hook claude")).unwrap();
        let once = root.clone();
        edit_hooks(&mut root, CLAUDE_EVENTS, Some("'/bin/clipboard-guard' hook claude")).unwrap();
        assert_eq!(root, once);
        assert_eq!(root["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        edit_hooks(&mut root, CLAUDE_EVENTS, None).unwrap();
        assert_eq!(root, original);
    }

    #[test]
    fn config_folders_are_read_back_from_the_login_item() {
        let plist = "<dict><key>CODEX_HOME</key><string>/a &amp; b</string></dict>";
        assert_eq!(remembered_variables(plist), [("CODEX_HOME", "/a & b".to_string())]);
        assert!(remembered_variables("").is_empty());
    }

    #[test]
    fn exec_arguments_are_quoted() {
        assert_eq!(exec_quote("/a b/c"), r#""/a b/c""#);
        assert_eq!(exec_quote(r#"/$x/"y"/100%"#), r#""/\\$x/\\"y\\"/100%%""#);
    }

    #[test]
    fn other_entries_survive_untouched() {
        let original = json!({"hooks": {"Stop": [{"matcher": "x"}, "odd", {"hooks": [{"command": "/x/clipboard-guard/mine.sh"}]}]}});
        let mut root = original.clone();
        edit_hooks(&mut root, CLAUDE_EVENTS, None).unwrap();
        assert_eq!(root, original);
    }
}
