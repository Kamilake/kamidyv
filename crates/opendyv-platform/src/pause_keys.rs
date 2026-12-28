use tokio::sync::watch;

use crate::PlatformError;

/// Watches the local keyboard while it lives: Ctrl+C sets `paused`, and Ctrl+Alt+C clears it.
/// Keys this program injects are ignored.
pub struct PauseKeys {
    #[cfg(target_os = "windows")]
    _hook: windows_hook::Hook,
}

impl PauseKeys {
    #[cfg(target_os = "windows")]
    pub fn start(paused: watch::Sender<bool>) -> Result<Self, PlatformError> {
        Ok(Self { _hook: windows_hook::Hook::start(paused)? })
    }

    #[cfg(not(target_os = "windows"))]
    pub fn start(_paused: watch::Sender<bool>) -> Result<Self, PlatformError> {
        Err(PlatformError::Input("the Ctrl+C pause key requires Windows".into()))
    }
}

#[cfg(any(target_os = "windows", test))]
mod chord {
    pub const VK_C: u32 = 0x43;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Verdict {
        Pass,
        Swallow,
        Pause,
        Resume,
    }

    #[derive(Default)]
    pub struct Chord {
        ctrl: [bool; 2],
        alt: [bool; 2],
        swallowing: bool,
    }

    impl Chord {
        /// Drops modifiers whose release was never seen, as after Ctrl+Alt+Del.
        pub fn forget_released(&mut self, ctrl_down: bool, alt_down: bool) {
            if !ctrl_down {
                self.ctrl = [false; 2];
            }
            if !alt_down {
                self.alt = [false; 2];
            }
        }

        pub fn key(&mut self, vk: u32, down: bool, paused: bool) -> Verdict {
            match vk {
                0x11 | 0xA2 => self.ctrl[0] = down,
                0xA3 => self.ctrl[1] = down,
                0x12 | 0xA4 => self.alt[0] = down,
                0xA5 => self.alt[1] = down,
                VK_C if !down => {
                    if std::mem::take(&mut self.swallowing) {
                        return Verdict::Swallow;
                    }
                }
                VK_C if self.swallowing => return Verdict::Swallow,
                VK_C if self.ctrl.contains(&true) && (!paused || self.alt.contains(&true)) => {
                    self.swallowing = true;
                    return if paused { Verdict::Resume } else { Verdict::Pause };
                }
                _ => {}
            }
            Verdict::Pass
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_hook {
    use std::cell::RefCell;
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};

    use tokio::sync::watch;
    use tracing::warn;
    use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, GetMessageW, HC_ACTION, KBDLLHOOKSTRUCT, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW,
        SetWindowsHookExW, UnhookWindowsHookEx, WH_KEYBOARD_LL, WM_KEYDOWN, WM_QUIT, WM_SYSKEYDOWN,
    };

    use super::chord::{Chord, VK_C, Verdict};
    use crate::PlatformError;

    thread_local! {
        static STATE: RefCell<Option<(Chord, watch::Sender<bool>)>> = const { RefCell::new(None) };
    }

    pub struct Hook {
        thread_id: u32,
        thread: Option<JoinHandle<()>>,
    }

    impl Hook {
        pub fn start(paused: watch::Sender<bool>) -> Result<Self, PlatformError> {
            let failed = |err: String| PlatformError::Input(format!("cannot watch for the Ctrl+C pause key: {err}"));
            let (ready, started) = mpsc::sync_channel(1);
            let thread = thread::Builder::new()
                .name("opendyv-pause-keys".into())
                .spawn(move || {
                    STATE.set(Some((Chord::default(), paused)));
                    let mut message = MSG::default();
                    // SAFETY: Windows calls `on_key` on this thread, which pumps messages until it
                    // removes the hook. The peek creates the queue that `drop` posts to.
                    unsafe {
                        let _ = PeekMessageW(&mut message, None, 0, 0, PM_NOREMOVE);
                        let module = GetModuleHandleW(None).ok().map(Into::into);
                        let hook = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(on_key), module, 0) {
                            Ok(hook) => hook,
                            Err(err) => {
                                let _ = ready.send(Err(err.to_string()));
                                return;
                            }
                        };
                        let _ = ready.send(Ok(GetCurrentThreadId()));
                        while GetMessageW(&mut message, None, 0, 0).0 > 0 {}
                        if let Err(err) = UnhookWindowsHookEx(hook) {
                            warn!("Failed to remove the pause key hook: {err}");
                        }
                    }
                })
                .map_err(|err| failed(err.to_string()))?;
            let thread_id = started.recv().map_err(|err| failed(err.to_string()))?.map_err(failed)?;
            Ok(Self { thread_id, thread: Some(thread) })
        }
    }

    impl Drop for Hook {
        fn drop(&mut self) {
            // SAFETY: the thread runs until it gets this message, so its ID is still its own.
            let posted = unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0)) };
            if posted.is_ok()
                && let Some(thread) = self.thread.take()
            {
                let _ = thread.join();
            }
        }
    }

    fn is_down(vk: i32) -> bool {
        // SAFETY: takes any key code by value.
        unsafe { GetAsyncKeyState(vk) < 0 }
    }

    fn swallows(vk: u32, down: bool) -> bool {
        STATE.with_borrow_mut(|state| {
            let Some((chord, paused)) = state else { return false };
            let is_paused = *paused.borrow();
            // Only while paused: until then Skydive's own releases can clear a key the user holds.
            if is_paused && vk == VK_C && down {
                chord.forget_released(is_down(0x11), is_down(0x12));
            }
            match chord.key(vk, down, is_paused) {
                Verdict::Pass => return false,
                Verdict::Swallow => {}
                Verdict::Pause => drop(paused.send_replace(true)),
                Verdict::Resume => drop(paused.send_replace(false)),
            }
            true
        })
    }

    unsafe extern "system" fn on_key(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if code == HC_ACTION as i32 {
            // SAFETY: for `HC_ACTION`, `lparam` points to this struct for the length of the call.
            let event = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
            let down = matches!(wparam.0 as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
            // Not `LLKHF_INJECTED`: a person typing through Parsec or RDP can carry that flag too.
            if event.dwExtraInfo != enigo::EVENT_MARKER as usize && swallows(event.vkCode, down) {
                return LRESULT(1);
            }
        }
        // SAFETY: passes on the arguments Windows gave this hook.
        unsafe { CallNextHookEx(None, code, wparam, lparam) }
    }

    #[cfg(test)]
    mod tests {
        use std::time::{Duration, Instant};

        use windows::Win32::UI::Input::KeyboardAndMouse::{
            INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput, VIRTUAL_KEY,
        };

        use super::*;

        fn deliver(vk: u32, extra: usize) -> LRESULT {
            let event = KBDLLHOOKSTRUCT { vkCode: vk, dwExtraInfo: extra, ..Default::default() };
            // SAFETY: `event` outlives the call.
            unsafe { on_key(HC_ACTION as i32, WPARAM(WM_KEYDOWN as usize), LPARAM(&raw const event as isize)) }
        }

        #[test]
        fn injected_copies_never_pause_and_a_persons_ctrl_c_does() {
            let (paused, seen) = watch::channel(false);
            STATE.set(Some((Chord::default(), paused)));
            let marker = enigo::EVENT_MARKER as usize;
            deliver(0xA2, marker);
            deliver(VK_C, marker);
            assert!(!*seen.borrow());
            deliver(VK_C, 0);
            assert!(!*seen.borrow(), "Skydive's Ctrl must not combine with a person's C");
            deliver(0xA2, 0);
            assert_eq!(deliver(VK_C, 0), LRESULT(1));
            assert!(*seen.borrow());
            STATE.set(None);
        }

        #[test]
        #[ignore = "presses Ctrl+C on the real desktop"]
        fn live_hook_catches_ctrl_c() {
            let (paused, seen) = watch::channel(false);
            let hook = Hook::start(paused).unwrap();
            let key = |vk, flags| INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: VIRTUAL_KEY(vk), dwFlags: flags, ..Default::default() } },
            };
            let (down, up) = (KEYBD_EVENT_FLAGS(0), KEYEVENTF_KEYUP);
            let inputs = [key(0xA2, down), key(0x43, down), key(0x43, up), key(0xA2, up)];
            // SAFETY: every entry is an initialized keyboard event.
            let sent = unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) };
            assert_eq!(sent, 4);
            let deadline = Instant::now() + Duration::from_secs(2);
            while !*seen.borrow() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            assert!(*seen.borrow());
            drop(hook);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::chord::{Chord, VK_C, Verdict};

    const CTRL: u32 = 0xA2;
    const ALT: u32 = 0xA4;

    #[test]
    fn ctrl_c_pauses_once_and_plain_copies_pass_while_paused() {
        let mut chord = Chord::default();
        assert_eq!(chord.key(VK_C, true, false), Verdict::Pass);
        assert_eq!(chord.key(VK_C, false, false), Verdict::Pass);
        assert_eq!(chord.key(CTRL, true, false), Verdict::Pass);
        assert_eq!(chord.key(VK_C, true, false), Verdict::Pause);
        assert_eq!(chord.key(VK_C, true, true), Verdict::Swallow, "auto-repeat");
        assert_eq!(chord.key(VK_C, false, true), Verdict::Swallow);
        assert_eq!(chord.key(VK_C, true, true), Verdict::Pass, "the user can copy while paused");
        assert_eq!(chord.key(VK_C, false, true), Verdict::Pass);
        assert_eq!(chord.key(ALT, true, true), Verdict::Pass);
        assert_eq!(chord.key(VK_C, true, true), Verdict::Resume);
        assert_eq!(chord.key(VK_C, true, false), Verdict::Swallow);
        assert_eq!(chord.key(VK_C, false, false), Verdict::Swallow);
    }

    #[test]
    fn modifiers_with_a_missed_release_do_not_resume() {
        let mut chord = Chord::default();
        chord.key(CTRL, true, true);
        chord.key(ALT, true, true);
        chord.forget_released(false, false);
        assert_eq!(chord.key(VK_C, true, true), Verdict::Pass);
    }
}
