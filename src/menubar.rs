//! The menu bar icon and its menu. The actions are methods on the watcher.
use crate::state::{counts, now, pause_status, paused_until, protection_on, update_checks_enabled};
use crate::update;
use crate::watch::Watcher;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject, Sel};
use objc2::{sel, AnyThread, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSCellImagePosition, NSControlStateValueOn, NSImage, NSMenu, NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSData, NSSize, NSString};

const ICON: &[u8] = include_bytes!("../assets/menubar.png");

pub struct MenuBar {
    item: Retained<NSStatusItem>,
    mtm: MainThreadMarker,
}

impl MenuBar {
    pub fn new(watcher: &Watcher) -> Option<MenuBar> {
        let mtm = watcher.mtm();
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        let button = item.button(mtm)?;
        let image = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(ICON))?;
        image.setSize(NSSize::new(18.0, 18.0));
        // A template image is drawn in the menu bar's own colour, light or dark.
        image.setTemplate(true);
        button.setImage(Some(&image));
        button.setToolTip(Some(&NSString::from_str("Clipboard Guard")));
        let menu = NSMenu::new(mtm);
        menu.setDelegate(Some(ProtocolObject::from_ref(watcher)));
        item.setMenu(Some(&menu));
        Some(MenuBar { item, mtm })
    }

    /// The icon is dimmed while warnings are paused.
    pub fn set_paused(&self, paused: bool) {
        if let Some(button) = self.item.button(self.mtm) {
            if button.appearsDisabled() != paused {
                button.setAppearsDisabled(paused);
            }
        }
    }
}

impl MenuBar {
    /// "Off" next to the icon while the AI tools are not protected.
    pub fn set_unprotected(&self, unprotected: bool) {
        if let Some(button) = self.item.button(self.mtm) {
            let title = if unprotected { " Off" } else { "" };
            if button.title().to_string() != title {
                button.setTitle(&NSString::from_str(title));
                button.setImagePosition(if unprotected { NSCellImagePosition::ImageLeft } else { NSCellImagePosition::ImageOnly });
            }
        }
    }
}

/// An item with no action is a greyed-out line of text.
fn add(menu: &NSMenu, watcher: &Watcher, title: &str, action: Option<Sel>) -> Retained<NSMenuItem> {
    // SAFETY: every selector passed in is defined on the watcher with one sender argument, and
    // the watcher lives as long as the program.
    unsafe {
        let item = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(watcher.mtm()),
            &NSString::from_str(title),
            action,
            &NSString::from_str(""),
        );
        if action.is_some() {
            let target: &AnyObject = watcher;
            item.setTarget(Some(target));
        }
        menu.addItem(&item);
        item
    }
}

fn submenu(menu: &NSMenu, watcher: &Watcher, title: &str) -> Retained<NSMenu> {
    let inner = NSMenu::new(watcher.mtm());
    add(menu, watcher, title, None).setSubmenu(Some(&inner));
    inner
}

pub fn fill(menu: &NSMenu, watcher: &Watcher) {
    let separator = || menu.addItem(&NSMenuItem::separatorItem(watcher.mtm()));
    menu.removeAllItems();
    let left = paused_until() - now();
    add(menu, watcher, &format!("Clipboard Guard {}", update::CURRENT), None);
    add(menu, watcher, &pause_status(left), None);
    separator();

    let protected = protection_on();
    let protect = add(menu, watcher, "Protect AI Tools", Some(sel!(toggleProtection:)));
    if protected {
        protect.setState(NSControlStateValueOn);
    } else {
        add(menu, watcher, "Secrets can reach your AI tools", None);
    }
    separator();

    if left > 0.0 {
        add(menu, watcher, "Resume Warnings", Some(sel!(resume:)));
    } else {
        let pause = submenu(menu, watcher, "Pause Warnings");
        for (title, seconds) in [("For 10 Minutes", 600), ("For 1 Hour", 3600), ("For 8 Hours", 28_800), ("Until Resumed", 0)] {
            add(&pause, watcher, title, Some(sel!(pauseFor:))).setTag(seconds);
        }
    }
    let alerts = submenu(menu, watcher, "Alert Counts");
    let mut shown: Vec<_> = counts().into_iter().collect();
    shown.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for (rule, n) in &shown {
        add(&alerts, watcher, &format!("{rule}: {n}"), None);
    }
    if shown.is_empty() {
        add(&alerts, watcher, "No alerts yet", None);
    }
    separator();

    add(menu, watcher, "Set Up AI Tools…", Some(sel!(askSetUp:)));
    add(menu, watcher, "Check for Updates…", Some(sel!(checkForUpdates:)));
    let daily = add(menu, watcher, "Check Daily", Some(sel!(toggleDailyCheck:)));
    if update_checks_enabled() {
        daily.setState(NSControlStateValueOn);
    }
    separator();
    add(menu, watcher, "Uninstall…", Some(sel!(askUninstall:)));
    add(menu, watcher, "Quit Clipboard Guard", Some(sel!(quit:)));
}
