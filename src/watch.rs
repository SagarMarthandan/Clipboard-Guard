//! macOS clipboard warning: a floating panel on copy and on switching to a harness app.
use crate::rules::{scan, Level};
use crate::state::{count_alert, now, paused_until, Allowlist};
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{define_class, msg_send, sel, DefinedClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSButton, NSFloatingWindowLevel, NSFont,
    NSLayoutAttribute, NSPanel, NSPasteboard, NSPasteboardTypeString, NSRunningApplication, NSScreen, NSStackView,
    NSTextField, NSUserInterfaceLayoutOrientation, NSView, NSWindowCollectionBehavior, NSWindowStyleMask,
    NSWorkspace, NSWorkspaceApplicationKey, NSWorkspaceDidActivateApplicationNotification,
};
use objc2_foundation::{
    NSArray, NSEdgeInsets, NSNotification, NSObject, NSObjectProtocol, NSPoint, NSRect, NSString, NSTimer,
};
use std::cell::RefCell;
use std::collections::BTreeSet;

/// Terminals, editors and chat apps where a paste can reach a model.
const HARNESS_APPS: &[&str] = &[
    "com.mitchellh.ghostty", "com.apple.Terminal", "com.googlecode.iterm2", "net.kovidgoyal.kitty",
    "com.github.wez.wezterm", "org.alacritty", "dev.warp.Warp-Stable", "com.microsoft.VSCode",
    "com.todesktop.230313mzl4w4u92", "dev.zed.Zed", "com.anthropic.claudefordesktop", "com.openai.codex",
];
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

#[derive(Default)]
struct State {
    last_change: Option<isize>,
    alert: Option<Alert>,
    silenced: bool,
    panel: Option<Retained<NSPanel>>,
    panel_from_switch: bool,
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
            "private-key" | "url-password" | "assignment" => f.name.to_string(),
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
    struct Watcher;

    unsafe impl NSObjectProtocol for Watcher {}

    impl Watcher {
        #[unsafe(method(tick:))]
        fn tick(&self, _timer: &NSTimer) {
            self.check(true);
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

        /// Keep after a copy still warns at the next switch; Keep after a switch ends it.
        #[unsafe(method(keep:))]
        fn keep(&self, _sender: &AnyObject) {
            {
                let mut state = self.ivars().borrow_mut();
                if state.panel_from_switch {
                    state.silenced = true;
                }
            }
            self.close_panel();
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
        self.close_panel();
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
        let panel = self.ivars().borrow_mut().panel.take();
        if let Some(panel) = panel {
            panel.close();
        }
    }

    fn show(&self, alert: &Alert, from_switch: bool) {
        if now() < paused_until() {
            return;
        }
        self.close_panel();
        count_alert(alert.rules.iter().copied());
        let mtm = self.mtm();

        let heading = if alert.high {
            "⚠️ Secret on the clipboard"
        } else if alert.rules.is_empty() {
            "Clipboard not fully checked"
        } else {
            "Personal data on the clipboard"
        };
        let title = NSTextField::labelWithString(&NSString::from_str(heading), mtm);
        title.setFont(Some(&NSFont::boldSystemFontOfSize(14.0)));
        let mut lines = alert.lines.clone();
        if alert.partial {
            lines.push("Large clipboard: only the first 1 MB was scanned.".into());
        }
        let body = NSTextField::wrappingLabelWithString(&NSString::from_str(&lines.join("\n")), mtm);
        body.setPreferredMaxLayoutWidth(320.0);

        let target: &AnyObject = self;
        // SAFETY: both selectors are defined on this object with one sender argument.
        let buttons = unsafe {
            [
                NSButton::buttonWithTitle_target_action(&NSString::from_str("Clear clipboard"), Some(target), Some(sel!(clear:)), mtm),
                NSButton::buttonWithTitle_target_action(&NSString::from_str("Keep"), Some(target), Some(sel!(keep:)), mtm),
            ]
        };
        let button_views: [&NSView; 2] = [&buttons[0], &buttons[1]];
        let row = NSStackView::stackViewWithViews(&NSArray::from_slice(&button_views), mtm);
        let views: [&NSView; 3] = [&title, &body, &row];
        let stack = NSStackView::stackViewWithViews(&NSArray::from_slice(&views), mtm);
        stack.setOrientation(NSUserInterfaceLayoutOrientation::Vertical);
        stack.setAlignment(NSLayoutAttribute::Leading);
        stack.setSpacing(10.0);
        stack.setEdgeInsets(NSEdgeInsets { top: 14.0, left: 16.0, bottom: 14.0, right: 16.0 });
        stack.widthAnchor().constraintEqualToConstant(352.0).setActive(true);

        let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
            NSPanel::alloc(mtm),
            NSRect::ZERO,
            NSWindowStyleMask::Titled | NSWindowStyleMask::NonactivatingPanel,
            NSBackingStoreType::Buffered,
            false,
        );
        // SAFETY: Retained owns the panel, so closing must not release it too.
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setTitle(&NSString::from_str("Clipboard Guard"));
        panel.setLevel(NSFloatingWindowLevel);
        panel.setHidesOnDeactivate(false);
        panel.setCollectionBehavior(
            NSWindowCollectionBehavior::CanJoinAllSpaces | NSWindowCollectionBehavior::FullScreenAuxiliary,
        );
        panel.setContentView(Some(&stack));
        panel.setContentSize(stack.fittingSize());
        if let Some(screen) = NSScreen::mainScreen(mtm) {
            let area = screen.visibleFrame();
            panel.setFrameTopLeftPoint(NSPoint::new(
                area.origin.x + area.size.width - panel.frame().size.width - 16.0,
                area.origin.y + area.size.height - 16.0,
            ));
        }
        panel.orderFrontRegardless();
        let mut state = self.ivars().borrow_mut();
        state.panel = Some(panel);
        state.panel_from_switch = from_switch;
    }
}

pub fn run() {
    let mtm = MainThreadMarker::new().expect("watch runs on the main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let watcher = Watcher::new(mtm);
    watcher.check(false);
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
