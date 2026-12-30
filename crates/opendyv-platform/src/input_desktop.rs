//! Lets threads of a `LocalSystem` process work on the UAC secure desktop while it is shown.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::Foundation::{GENERIC_ALL, HANDLE};
use windows::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_UNLOCK, WTSFreeMemory, WTSINFOEXW,
    WTSQuerySessionInformationW, WTSSessionInfoEx,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, GetUserObjectInformationW, HDESK, OpenInputDesktop,
    SetThreadDesktop, UOI_NAME,
};

/// The desktop a process starts on, and the one every thread is on until it moves.
const OWN: &str = "Default";

static FOLLOW: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// The desktop this thread moved to, kept open for as long as the thread is on it.
    static CURRENT: RefCell<Option<(String, InputDesktop)>> = const { RefCell::new(None) };
}

/// Lets this process's capture and input follow the desktop that receives input. Only a process
/// that Windows lets open the secure desktop should ask for it.
pub fn follow_input_desktop() {
    FOLLOW.store(true, Ordering::Relaxed);
}

/// `None` unless this process follows the input desktop. Otherwise whether the desktop shown now
/// is the user's own or the UAC prompt, and not the lock screen.
pub fn followed_desktop_is_usable() -> Option<bool> {
    FOLLOW.load(Ordering::Relaxed).then(|| InputDesktop::open().is_some_and(|desktop| desktop.usable().is_some()))
}

struct InputDesktop(HDESK);

impl InputDesktop {
    fn open() -> Option<Self> {
        // SAFETY: takes no pointers. The handle is closed on drop.
        unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(GENERIC_ALL.0)) }.ok().map(Self)
    }

    fn name(&self) -> String {
        let mut name = [0u16; 64];
        let bytes = size_of_val(&name) as u32;
        // SAFETY: `name` is writable for the byte length passed.
        let read = unsafe {
            GetUserObjectInformationW(HANDLE(self.0.0), UOI_NAME, Some(name.as_mut_ptr().cast()), bytes, None)
        };
        let end = name.iter().position(|&unit| unit == 0).unwrap_or(0);
        read.map(|()| String::from_utf16_lossy(&name[..end])).unwrap_or_default()
    }

    /// The name of a desktop Skydive may use. The lock screen shares `Winlogon` with the UAC
    /// prompt, so that desktop needs a check of its own.
    fn usable(&self) -> Option<String> {
        let name = self.name();
        let usable = match name.as_str() {
            OWN => true,
            "Winlogon" => !session_is_locked(),
            _ => false,
        };
        usable.then_some(name)
    }
}

impl Drop for InputDesktop {
    fn drop(&mut self) {
        // SAFETY: the handle is this value's own.
        let _ = unsafe { CloseDesktop(self.0) };
    }
}

/// Reports a lock unless Windows says the session is unlocked.
fn session_is_locked() -> bool {
    let (mut info, mut bytes) = (windows::core::PWSTR::null(), 0);
    // SAFETY: Windows returns one `WTSINFOEXW`, read before it is freed.
    unsafe {
        let queried = WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut info,
            &mut bytes,
        );
        if queried.is_err() || info.is_null() {
            return true;
        }
        let known = bytes as usize >= size_of::<WTSINFOEXW>();
        let flags = known.then(|| (*info.0.cast::<WTSINFOEXW>()).Data.WTSInfoExLevel1.SessionFlags);
        WTSFreeMemory(info.0.cast());
        flags != Some(WTS_SESSIONSTATE_UNLOCK as i32)
    }
}

/// Moves the calling thread to the desktop that receives input, if the process follows it.
/// Windows refuses while the thread owns a window or a hook, which leaves it where it was.
pub(crate) fn attach_thread() {
    if !FOLLOW.load(Ordering::Relaxed) {
        return;
    }
    let Some(desktop) = InputDesktop::open() else { return };
    let Some(name) = desktop.usable() else { return };
    CURRENT.with_borrow_mut(|current| {
        let on = current.as_ref().map_or(OWN, |(name, _)| name);
        // SAFETY: the handle is open, and the one before is closed only after the move.
        if on != name && unsafe { SetThreadDesktop(desktop.0) }.is_ok() {
            *current = Some((name, desktop));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_users_desktop_is_usable_and_followed_only_on_request() {
        let desktop = InputDesktop::open().expect("run on an interactive desktop");
        assert_eq!(desktop.usable().as_deref(), Some(OWN));
        assert_eq!(followed_desktop_is_usable(), None);
        attach_thread();
        assert!(CURRENT.with_borrow(Option::is_none));
    }
}
