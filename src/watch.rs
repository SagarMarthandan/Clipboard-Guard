//! macOS clipboard warning: a panel in the middle of the screen on copy and on switching to a
//! harness app. It also offers updates and has the menu bar icon.
use crate::hotkey::EscapeKey;
use crate::install;
use crate::menubar::MenuBar;
use crate::rules::{scan, Level};
use crate::app;
use crate::state::{
    count_alert, now, pause, paused_until, protection_on, set_protection, set_setup_asked, set_update_checks, setup_asked, single_instance,
    update_checks_enabled, Allowlist, WATCHER_LOCK, last_holder,
};
use crate::update;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, Sel};
use objc2::{define_class, msg_send, sel, AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSButton, NSFloatingWindowLevel, NSFont,
    NSImage, NSImageView, NSLayoutAttribute, NSMenu, NSMenuDelegate, NSMenuItem, NSPanel, NSPasteboard, NSPasteboardTypeString, NSRunningApplication, NSScreen, NSStackView,
    NSTextField, NSUserInterfaceLayoutOrientation, NSView, NSWindowCollectionBehavior, NSWindowStyleMask,
    NSWorkspace, NSWorkspaceApplicationKey, NSWorkspaceDidActivateApplicationNotification,
};
use objc2_foundation::{
    NSArray, NSData, NSEdgeInsets, NSNotification, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString,
    NSTimer,
};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::mpsc::{channel, Receiver, Sender};

/// Terminals, editors and chat apps where a paste can reach a model.
const HARNESS_APPS: &[&str] = &[
    "com.mitchellh.ghostty", "com.apple.Terminal", "com.googlecode.iterm2", "net.kovidgoyal.kitty",
    "com.github.wez.wezterm", "org.alacritty", "dev.warp.Warp-Stable", "com.microsoft.VSCode",
    "com.todesktop.230313mzl4w4u92", "dev.zed.Zed", "com.anthropic.claudefordesktop", "com.openai.codex",
];
const ICON: &[u8] = include_bytes!("../assets/icon.svg");
const WIDTH: f64 = 440.0;
const DAY: f64 = 86_400.0;
const SCAN_LIMIT: usize = 1 << 20;
const CONCEALED: &str = "org.nspasteboard.ConcealedType";

#[derive(Clone)]
struct Alert {
    change_count: isize,
    lines: Vec<String>,
    rules: BTreeSet<&'static str>,
    high: bool,
    partial: bool,
}

#[derive(Clone, Copy, PartialEq, Default)]
enum Showing {
    #[default]
    Nothing,
    Warning,
    Offer,
    Notice,
    /// A question about setting up or removing, waiting for a click.
    Question,
}

/// Results from the background update thread.
enum Update {
    Available(Option<String>),
    CheckFailed,
    /// The answer to "Check for Updates" in the menu.
    Checked(Result<Option<String>, String>),
    /// Ok once the program was replaced; inside, whether setup worked and Codex's hooks changed.
    Installed(Result<Result<bool, String>, String>),
    /// Something else replaced the program on disk.
    Stale,
    /// Harness setup finished; inside, whether Codex hooks were added.
    SetUp(Result<bool, String>),
}

#[derive(Clone, Copy, Default)]
enum Restart {
    #[default]
    No,
    At(f64),
    /// The message asks the user to do something, so it stays until they close it.
    AfterNotice,
}

#[derive(Default)]
pub struct State {
    last_change: Option<isize>,
    alert: Option<Alert>,
    silenced: bool,
    panel: Option<Retained<NSPanel>>,
    showing: Showing,
    panel_from_switch: bool,
    escape: Option<EscapeKey>,
    updates: Option<(Sender<Update>, Receiver<Update>)>,
    next_check: f64,
    /// A newer version waiting for an answer.
    offer: Option<String>,
    installing: bool,
    /// Heading and text of the update result, kept until it is closed so a warning cannot lose it.
    notice: Option<(&'static str, String)>,
    notice_shown: bool,
    restart: Restart,
    escape_works: bool,
    menu_bar: Option<MenuBar>,
    /// The offer was asked for in the menu, so a pause does not hold it back.
    asked: bool,
}

/// "AKIA…7Q". Short values show nothing at all.
fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() < 12 {
        return "••••".into();
    }
    format!("{}…{}", chars[..4].iter().collect::<String>(), chars[chars.len() - 2..].iter().collect::<String>())
}

fn inspect(pasteboard: &NSPasteboard, change_count: isize) -> Option<Alert> {
    let concealed = NSString::from_str(CONCEALED);
    if pasteboard.types().is_some_and(|types| types.iter().any(|t| *t == *concealed)) {
        return Some(Alert {
            change_count,
            lines: vec!["concealed item from a password manager".into()],
            rules: BTreeSet::from(["concealed"]),
            high: true,
            partial: false,
        });
    }
    // SAFETY: reading an AppKit string constant.
    let text = pasteboard.stringForType(unsafe { NSPasteboardTypeString })?.to_string();
    let mut limit = text.len().min(SCAN_LIMIT);
    while !text.is_char_boundary(limit) {
        limit -= 1;
    }
    let partial = limit < text.len();
    let mut findings = scan(&text[..limit], &Allowlist::load());
    // A clean first part says nothing about the rest, so a partial scan is reported too.
    if findings.is_empty() && !partial {
        return None;
    }
    findings.sort_by_key(|f| f.level != Level::High);
    let mut lines: Vec<String> = findings
        .iter()
        .take(4)
        .map(|f| match f.rule {
            // No preview for passwords: even a few characters give too much away on a shared screen.
            "private-key" | "url-password" | "assignment" | "secret-value" | "encoded-secret" | "cli-secret"
            | "curl-password" | "docker-auth" | "session-cookie" => f.name.to_string(),
            _ => format!("{}: {}", f.name, mask(&text[f.start..f.end])),
        })
        .collect();
    if findings.len() > 4 {
        lines.push(format!("and {} more", findings.len() - 4));
    }
    Some(Alert {
        change_count,
        lines,
        rules: findings.iter().map(|f| f.rule).collect(),
        high: findings.iter().any(|f| f.level == Level::High),
        partial,
    })
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and Watcher has no Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "ClipboardGuardWatcher"]
    #[ivars = RefCell<State>]
    pub struct Watcher;

    unsafe impl NSObjectProtocol for Watcher {}

    unsafe impl NSMenuDelegate for Watcher {
        // Filled each time it opens, so the pause, counts and switches are current.
        #[unsafe(method(menuNeedsUpdate:))]
        fn menu_needs_update(&self, menu: &NSMenu) {
            crate::menubar::fill(menu, self);
        }
    }

    impl Watcher {
        #[unsafe(method(tick:))]
        fn tick(&self, _timer: &NSTimer) {
            self.check(true);
            self.poll_updates();
            if let Some(menu_bar) = &self.ivars().borrow().menu_bar {
                menu_bar.set_paused(now() < paused_until());
                menu_bar.set_unprotected(!protection_on());
            }
        }

        #[unsafe(method(appActivated:))]
        fn app_activated(&self, note: &NSNotification) {
            self.check(true);
            // SAFETY: reading an AppKit string constant.
            let key = unsafe { NSWorkspaceApplicationKey };
            let app = note.userInfo().and_then(|info| info.objectForKey(key));
            let id = app
                .and_then(|a| a.downcast::<NSRunningApplication>().ok())
                .and_then(|a| a.bundleIdentifier())
                .map(|s| s.to_string());
            if !id.is_some_and(|id| HARNESS_APPS.contains(&id.as_str())) {
                return;
            }
            let alert = {
                let state = self.ivars().borrow();
                state.alert.clone().filter(|_| !state.silenced)
            };
            if let Some(alert) = alert {
                self.show(&alert, true);
            }
        }

        #[unsafe(method(clear:))]
        fn clear(&self, _sender: &AnyObject) {
            let pasteboard = NSPasteboard::generalPasteboard();
            let shown = self.ivars().borrow().alert.as_ref().map(|a| a.change_count);
            // Never wipe a copy made after the warning was shown.
            if shown == Some(pasteboard.changeCount()) {
                pasteboard.clearContents();
            }
            self.check(true);
            self.close_panel();
        }

        #[unsafe(method(keep:))]
        fn keep(&self, _sender: &AnyObject) {
            self.dismiss();
        }

        #[unsafe(method(later:))]
        fn later(&self, _sender: &AnyObject) {
            self.dismiss();
        }

        /// The menu item's tag holds the seconds; 0 means until resumed.
        #[unsafe(method(pauseFor:))]
        fn pause_for(&self, sender: &NSMenuItem) {
            let seconds = match sender.tag() {
                0 => crate::state::PAUSE_FOREVER,
                tag => tag as f64,
            };
            if let Err(error) = pause(seconds) {
                self.notice("Could not pause", &error.to_string(), true);
            } else if self.ivars().borrow().showing == Showing::Warning {
                self.close_panel();
            }
        }

        #[unsafe(method(resume:))]
        fn resume(&self, _sender: &AnyObject) {
            if let Err(error) = pause(0.0) {
                self.notice("Could not resume", &error.to_string(), true);
            }
        }

        #[unsafe(method(toggleProtection:))]
        fn toggle_protection(&self, _sender: &AnyObject) {
            if let Err(error) = set_protection(!protection_on()) {
                self.notice("Could not save the setting", &error.to_string(), true);
            }
        }

        #[unsafe(method(checkForUpdates:))]
        fn check_for_updates(&self, _sender: &AnyObject) {
            let sender = {
                let state = self.ivars().borrow();
                let Some((sender, _)) = state.updates.as_ref().filter(|_| !state.installing) else { return };
                sender.clone()
            };
            std::thread::spawn(move || {
                let _ = sender.send(Update::Checked(update::available()));
            });
        }

        #[unsafe(method(toggleDailyCheck:))]
        fn toggle_daily_check(&self, _sender: &AnyObject) {
            if let Err(error) = set_update_checks(!update_checks_enabled()) {
                self.notice("Could not save the setting", &error.to_string(), true);
            }
        }

        #[unsafe(method(askSetUp:))]
        fn ask_set_up(&self, _sender: &AnyObject) {
            self.set_up_question();
        }

        #[unsafe(method(setUp:))]
        fn set_up(&self, _sender: &AnyObject) {
            self.close_panel();
            let sender = self.ivars().borrow().updates.as_ref().map(|(sender, _)| sender.clone());
            let (Some(sender), Ok(exe)) = (sender, std::env::current_exe()) else { return };
            std::thread::spawn(move || {
                let names = [install::missing(), install::elsewhere()].concat();
                let _ = sender.send(Update::SetUp(install::set_up(&exe, names)));
            });
        }

        #[unsafe(method(askUninstall:))]
        fn ask_uninstall(&self, _sender: &AnyObject) {
            self.ivars().borrow_mut().notice = None;
            self.present(
                Showing::Question,
                "Uninstall Clipboard Guard?",
                "This removes it from your AI tools and stops the icon. Then move the app to the Bin. \
                 Removing the app without this blocks prompts in Claude Code.",
                &[("Uninstall", sel!(uninstall:)), ("Cancel", sel!(keep:))],
            );
        }

        #[unsafe(method(uninstall:))]
        fn uninstall(&self, _sender: &AnyObject) {
            self.close_panel();
            let Ok(exe) = std::env::current_exe() else { return };
            // Everything but the icon, which would stop this process halfway.
            let names = install::configured_names(false);
            let result = (!names.is_empty())
                .then(|| std::process::Command::new(exe).arg("uninstall").args(&names).output())
                .transpose();
            match result {
                Ok(output) if output.as_ref().is_none_or(|o| o.status.success()) => {
                    install::remove_watcher();
                    std::process::exit(0);
                }
                _ => self.notice("Uninstall failed", "Run `clipboard-guard uninstall` to see why.", true),
            }
        }

        #[unsafe(method(quit:))]
        fn quit(&self, _sender: &AnyObject) {
            // Protection is never off without an icon that shows it.
            let _ = set_protection(true);
            // launchd would start it again after a plain exit.
            install::stop_watcher();
            std::process::exit(0);
        }

        #[unsafe(method(installUpdate:))]
        fn install_update(&self, _sender: &AnyObject) {
            let (version, sender) = {
                let mut state = self.ivars().borrow_mut();
                let Some(version) = state.offer.take() else { return };
                state.asked = false;
                let Some((sender, _)) = state.updates.as_ref() else { return };
                let sender = sender.clone();
                state.installing = true;
                (version, sender)
            };
            self.notice("Updating…", &format!("Downloading version {version}."), false);
            std::thread::spawn(move || {
                let result = update::download(&version).map(|exe| update::refresh(&exe, false));
                let _ = sender.send(Update::Installed(result));
            });
        }
    }
);

impl Watcher {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(RefCell::new(State::default()));
        // SAFETY: NSObject's init.
        unsafe { msg_send![super(this), init] }
    }

    fn check(&self, announce: bool) {
        let pasteboard = NSPasteboard::generalPasteboard();
        let count = pasteboard.changeCount();
        if self.ivars().borrow().last_change == Some(count) {
            return;
        }
        if self.ivars().borrow().showing == Showing::Warning {
            self.close_panel();
        }
        let alert = inspect(&pasteboard, count);
        {
            let mut state = self.ivars().borrow_mut();
            state.last_change = Some(count);
            state.silenced = false;
            state.alert = alert.clone();
        }
        if let Some(alert) = alert.filter(|a| announce && a.high) {
            self.show(&alert, false);
        }
    }

    fn close_panel(&self) {
        let panel = {
            let mut state = self.ivars().borrow_mut();
            state.escape = None;
            state.showing = Showing::Nothing;
            state.panel.take()
        };
        if let Some(panel) = panel {
            panel.close();
        }
    }

    /// The Escape key and the second button. Keep after a copy still warns at the next
    /// switch to a harness app; Keep after a switch ends it.
    pub fn dismiss(&self) {
        {
            let mut state = self.ivars().borrow_mut();
            match state.showing {
                Showing::Warning if state.panel_from_switch => state.silenced = true,
                Showing::Offer => {
                    state.offer = None;
                    state.asked = false;
                }
                Showing::Notice if state.notice_shown => state.notice = None,
                _ => {}
            }
        }
        self.close_panel();
    }

    fn set_up_question(&self) {
        // Asking again replaces whatever an earlier answer left behind.
        self.ivars().borrow_mut().notice = None;
        let (found, old) = (install::missing(), install::elsewhere());
        if found.is_empty() && old.is_empty() {
            let guarded = install::configured_names(false);
            let body = if guarded.is_empty() {
                "No supported AI tool was found on this Mac.".to_string()
            } else {
                format!("Already set up: {}.", guarded.join(", "))
            };
            self.notice("Set up AI tools", &body, true);
            return;
        }
        self.present(
            Showing::Question,
            "Set up Clipboard Guard",
            &format!(
                "{}{}Setting up changes their settings so secrets are blocked. Backups are kept.",
                if found.is_empty() { String::new() } else { format!("Found: {}.\n", found.join(", ")) },
                if old.is_empty() { String::new() } else { format!("Using another copy of Clipboard Guard: {}.\n", old.join(", ")) },
            ),
            &[("Set Up", sel!(setUp:)), ("Not Now", sel!(keep:))],
        );
    }

    fn poll_updates(&self) {
        let (due, message) = {
            let mut state = self.ivars().borrow_mut();
            let due = now() >= state.next_check && !state.installing;
            if due {
                state.next_check = now() + DAY;
            }
            let message = state.updates.as_ref().and_then(|(_, receiver)| receiver.try_recv().ok());
            (due, message)
        };
        if due {
            let sender = self.ivars().borrow().updates.as_ref().map(|(sender, _)| sender.clone());
            if let Some(sender) = sender {
                // Off the main thread, so a slow network never delays a warning.
                std::thread::spawn(move || {
                    let replaced = std::env::current_exe().is_ok_and(|exe| update::replaced_on_disk(&exe));
                    let result = if replaced {
                        Update::Stale
                    } else if update_checks_enabled() {
                        update::available().map_or(Update::CheckFailed, Update::Available)
                    } else {
                        return;
                    };
                    let _ = sender.send(result);
                });
            }
        }
        if let Some(message) = message {
            let mut state = self.ivars().borrow_mut();
            match message {
                Update::Available(version) => {
                    state.offer = version;
                    state.asked = false;
                }
                Update::CheckFailed => state.next_check = now() + 3600.0,
                Update::Checked(Ok(Some(version))) => {
                    state.offer = Some(version);
                    state.asked = true;
                }
                Update::Checked(result) => {
                    let (heading, text) = match result {
                        Ok(_) => ("Up to date", format!("Clipboard Guard {} is the latest version.", update::CURRENT)),
                        Err(error) => ("Could not check for updates", error),
                    };
                    state.notice = Some((heading, text));
                    state.notice_shown = false;
                }
                Update::Stale if matches!(state.restart, Restart::No) => state.restart = Restart::At(now()),
                Update::Stale => {}
                Update::SetUp(result) => {
                    let notice = match result {
                        Ok(false) => ("Set up", "Restart open pi, omp and Claude Code sessions.".to_string()),
                        Ok(true) => (
                            "Set up",
                            "Restart open pi, omp and Claude Code sessions.\nIn Codex, run /hooks to trust the new hooks.".to_string(),
                        ),
                        Err(error) => ("Setup failed", error),
                    };
                    state.notice = Some(notice);
                    state.notice_shown = false;
                }
                Update::Installed(result) => {
                    state.installing = false;
                    let (heading, text, restart) = match result {
                        Ok(Ok(false)) => {
                            let text = "Restart open pi, omp and Claude Code sessions.".to_string();
                            ("Updated", text, Restart::At(now() + 8.0))
                        }
                        Ok(Ok(true)) => {
                            let text = format!("Restart open pi, omp and Claude Code sessions.\n{}", update::CODEX_NOTE);
                            ("Updated", text, Restart::AfterNotice)
                        }
                        Ok(Err(error)) => {
                            let text = format!("{error}\nThen run `clipboard-guard install <name>` for what failed.");
                            ("Updated, but setup failed", text, Restart::AfterNotice)
                        }
                        Err(error) => ("Update failed", error, Restart::No),
                    };
                    state.notice = Some((heading, text));
                    state.notice_shown = false;
                    state.restart = restart;
                }
            }
        }
        // None of this may replace or cut short an open warning or question.
        if matches!(self.ivars().borrow().showing, Showing::Warning | Showing::Question) {
            return;
        }
        let notice = {
            let state = self.ivars().borrow();
            let visible = state.showing == Showing::Notice && state.notice_shown;
            state.notice.clone().filter(|_| !visible)
        };
        if let Some((heading, text)) = notice {
            self.notice(heading, &text, true);
            self.ivars().borrow_mut().notice_shown = true;
        }
        let (offer, restart) = {
            let state = self.ivars().borrow();
            let free = state.showing == Showing::Nothing && state.offer.is_some()
                && (state.asked || now() >= paused_until());
            let restart = match state.restart {
                Restart::No => false,
                Restart::At(at) => now() >= at,
                Restart::AfterNotice => state.notice.is_none(),
            };
            (state.offer.clone().filter(|_| free), restart)
        };
        if let Some(version) = offer {
            self.present(
                Showing::Offer,
                "Update available",
                &format!("Clipboard Guard {version} is ready. You have {}.", update::CURRENT),
                &[("Update now", sel!(installUpdate:)), ("Later", sel!(later:))],
            );
        }
        if restart {
            start_again();
        }
    }

    fn notice(&self, heading: &str, body: &str, button: bool) {
        let buttons: &[(&str, Sel)] = if button { &[("OK", sel!(keep:))] } else { &[] };
        self.present(Showing::Notice, heading, body, buttons);
    }

    fn show(&self, alert: &Alert, from_switch: bool) {
        if now() < paused_until() {
            return;
        }
        count_alert(alert.rules.iter().copied());
        let heading = if alert.high {
            "⚠️ Secret on the clipboard"
        } else if alert.rules.is_empty() {
            "Clipboard not fully checked"
        } else {
            "Personal data on the clipboard"
        };
        let mut lines = alert.lines.clone();
        if alert.partial {
            lines.push("Large clipboard: only the first 1 MB was scanned.".into());
        }
        self.present(
            Showing::Warning,
            heading,
            &lines.join("\n"),
            &[("Clear clipboard", sel!(clear:)), ("Keep", sel!(keep:))],
        );
        self.ivars().borrow_mut().panel_from_switch = from_switch;
    }

    /// Shows a panel in the middle of the screen without taking keyboard focus.
    fn present(&self, showing: Showing, heading: &str, body: &str, buttons: &[(&str, Sel)]) {
        self.close_panel();
        let mtm = self.mtm();
        let title = NSTextField::labelWithString(&NSString::from_str(heading), mtm);
        title.setFont(Some(&NSFont::boldSystemFontOfSize(16.0)));
        let text = NSTextField::wrappingLabelWithString(&NSString::from_str(body), mtm);
        text.setPreferredMaxLayoutWidth(WIDTH - 120.0);

        let target: &AnyObject = self;
        let buttons: Vec<Retained<NSButton>> = buttons
            .iter()
            // SAFETY: every selector passed in is defined on this object with one sender argument.
            .map(|(label, action)| unsafe {
                NSButton::buttonWithTitle_target_action(&NSString::from_str(label), Some(target), Some(*action), mtm)
            })
            .collect();
        let button_views: Vec<&NSView> = buttons.iter().map(|b| -> &NSView { b }).collect();
        let row = NSStackView::stackViewWithViews(&NSArray::from_slice(&button_views), mtm);

        let views: [&NSView; 3] = [&title, &text, &row];
        let column = NSStackView::stackViewWithViews(&NSArray::from_slice(&views), mtm);
        column.setOrientation(NSUserInterfaceLayoutOrientation::Vertical);
        column.setAlignment(NSLayoutAttribute::Leading);
        column.setSpacing(10.0);

        let icon = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(ICON)).map(|image| {
            image.setSize(NSSize::new(64.0, 64.0));
            NSImageView::imageViewWithImage(&image, mtm)
        });
        let mut parts: Vec<&NSView> = Vec::new();
        if let Some(icon) = &icon {
            parts.push(icon);
        }
        parts.push(&column);
        let across = NSStackView::stackViewWithViews(&NSArray::from_slice(&parts), mtm);
        across.setAlignment(NSLayoutAttribute::Top);
        across.setSpacing(16.0);
        // A vertical outer stack, so the top and bottom margins count towards the height.
        let framed: [&NSView; 1] = [&across];
        let stack = NSStackView::stackViewWithViews(&NSArray::from_slice(&framed), mtm);
        stack.setOrientation(NSUserInterfaceLayoutOrientation::Vertical);
        stack.setAlignment(NSLayoutAttribute::Leading);
        stack.setEdgeInsets(NSEdgeInsets { top: 18.0, left: 18.0, bottom: 18.0, right: 18.0 });
        stack.widthAnchor().constraintEqualToConstant(WIDTH).setActive(true);

        let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
            NSPanel::alloc(mtm),
            NSRect::ZERO,
            NSWindowStyleMask::Titled | NSWindowStyleMask::NonactivatingPanel,
            NSBackingStoreType::Buffered,
            false,
        );
        // SAFETY: Retained owns the panel, so closing must not release it too.
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setTitle(&NSString::from_str("Clipboard Guard  (esc to close)"));
        panel.setLevel(NSFloatingWindowLevel);
        panel.setHidesOnDeactivate(false);
        panel.setCollectionBehavior(
            NSWindowCollectionBehavior::CanJoinAllSpaces | NSWindowCollectionBehavior::FullScreenAuxiliary,
        );
        panel.setContentView(Some(&stack));
        panel.setContentSize(stack.fittingSize());
        // The main screen is the one you are typing on.
        if let Some(screen) = NSScreen::mainScreen(mtm) {
            let (area, size) = (screen.visibleFrame(), panel.frame().size);
            panel.setFrameOrigin(NSPoint::new(
                area.origin.x + (area.size.width - size.width) / 2.0,
                area.origin.y + (area.size.height - size.height) / 2.0,
            ));
        }
        panel.orderFrontRegardless();
        let escape = if self.ivars().borrow().escape_works { EscapeKey::register(self) } else { None };
        let mut state = self.ivars().borrow_mut();
        state.panel = Some(panel);
        state.showing = showing;
        state.escape = escape;
    }
}

/// Runs the program now on disk in a new process. Not with `exec`: macOS gives a process that
/// replaced itself no menu bar icon.
fn start_again() -> ! {
    // launchd starts it again after a failed exit, and would kill a child of this process.
    if std::env::var("XPC_SERVICE_NAME").is_ok_and(|name| name == install::LABEL) {
        std::process::exit(1);
    }
    let spawned = std::env::current_exe().and_then(|exe| std::process::Command::new(exe).arg("watch").spawn());
    if let Err(error) = spawned {
        eprintln!("could not restart: {error}");
        std::process::exit(1);
    }
    std::process::exit(0);
}

pub fn run() {
    // Versions up to 2.1.1 restart with `exec` after an update. The lock file then already holds
    // this process number.
    if last_holder(WATCHER_LOCK) == Some(std::process::id()) {
        start_again();
    }
    // Kept open for the life of the program; an exec for a restart releases it.
    let _instance = match single_instance(WATCHER_LOCK) {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => {
            println!("the menu bar icon is already running");
            return;
        }
        Err(error) => {
            eprintln!("could not take the lock: {error}");
            None
        }
    };
    // Switching off lasts only as long as the icon that shows it.
    let _ = set_protection(true);
    let mtm = MainThreadMarker::new().expect("watch runs on the main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let watcher = Watcher::new(mtm);
    {
        let mut state = watcher.ivars().borrow_mut();
        state.updates = Some(channel());
        // Shortly after start, then daily.
        state.next_check = now() + 30.0;
        state.menu_bar = MenuBar::new(&watcher);
    }
    let escape_works = crate::hotkey::handle_presses(&watcher);
    watcher.ivars().borrow_mut().escape_works = escape_works;
    watcher.check(false);
    // Asked once, when the app is first opened and nothing is set up yet.
    // Asked too when the harnesses still run an older copy, which would keep the old rules.
    if app::bundle().is_some() && !setup_asked() {
        let _ = set_setup_asked();
        if install::configured_names(false).is_empty() || !install::elsewhere().is_empty() {
            watcher.set_up_question();
        }
    }
    // SAFETY: the selectors exist on Watcher, which outlives the run loop.
    unsafe {
        NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(0.4, &watcher, sel!(tick:), None, true);
        NSWorkspace::sharedWorkspace().notificationCenter().addObserver_selector_name_object(
            &watcher,
            sel!(appActivated:),
            Some(NSWorkspaceDidActivateApplicationNotification),
            None,
        );
    }
    println!("clipboard-guard watching");
    app.run();
}
