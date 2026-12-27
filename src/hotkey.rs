//! Escape closes the panel although the panel never has keyboard focus. A Carbon hot key does
//! that without the Accessibility permission, and it is registered only while a panel is shown,
//! so Escape reaches your apps as usual the rest of the time.
use crate::watch::Watcher;
use std::ffi::{c_ulong, c_void};
use std::ptr;

#[repr(C)]
struct EventType {
    class: u32,
    kind: u32,
}

#[repr(C)]
struct HotKeyId {
    signature: u32,
    id: u32,
}

type Handler = extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32;

#[link(name = "Carbon", kind = "framework")]
extern "C" {
    fn GetApplicationEventTarget() -> *mut c_void;
    fn InstallEventHandler(
        target: *mut c_void,
        handler: Handler,
        count: c_ulong,
        types: *const EventType,
        data: *mut c_void,
        reference: *mut *mut c_void,
    ) -> i32;
    fn RegisterEventHotKey(
        key: u32,
        modifiers: u32,
        id: HotKeyId,
        target: *mut c_void,
        options: u32,
        reference: *mut *mut c_void,
    ) -> i32;
    fn UnregisterEventHotKey(reference: *mut c_void) -> i32;
}

const KEYBOARD: u32 = u32::from_be_bytes(*b"keyb");
const HOT_KEY_PRESSED: u32 = 5;
const ESCAPE: u32 = 53;

extern "C" fn pressed(_next: *mut c_void, _event: *mut c_void, data: *mut c_void) -> i32 {
    // SAFETY: `data` is the watcher passed to `handle_presses`, which lives as long as the app,
    // and Carbon calls this on the main thread.
    let watcher = unsafe { &*data.cast::<Watcher>() };
    watcher.dismiss();
    0
}

/// Sends presses of the registered key to `watcher`. Call once, with a watcher that is never freed.
/// Returns false if that failed; the key must then not be registered, or it would do nothing.
pub fn handle_presses(watcher: &Watcher) -> bool {
    let kind = EventType { class: KEYBOARD, kind: HOT_KEY_PRESSED };
    // SAFETY: valid pointers for the duration of the call; see `pressed` for `data`.
    unsafe {
        let status = InstallEventHandler(
            GetApplicationEventTarget(),
            pressed,
            1,
            &kind,
            ptr::from_ref(watcher).cast_mut().cast(),
            ptr::null_mut(),
        );
        status == 0
    }
}

/// The Escape hot key, held while this value lives.
pub struct EscapeKey(*mut c_void);

impl EscapeKey {
    pub fn register(_on_main_thread: &Watcher) -> Option<EscapeKey> {
        let mut reference = ptr::null_mut();
        let id = HotKeyId { signature: u32::from_be_bytes(*b"clpg"), id: 1 };
        // SAFETY: `reference` is a valid out pointer.
        let status = unsafe { RegisterEventHotKey(ESCAPE, 0, id, GetApplicationEventTarget(), 0, &mut reference) };
        (status == 0).then_some(EscapeKey(reference))
    }
}

impl Drop for EscapeKey {
    fn drop(&mut self) {
        // SAFETY: the reference came from a successful registration and is dropped once.
        unsafe { UnregisterEventHotKey(self.0) };
    }
}
