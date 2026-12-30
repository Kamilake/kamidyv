//! Clipboard text for copying and pasting in opendyv's own panels.

#[cfg(target_os = "windows")]
use windows::Win32::{
    Foundation::{GlobalFree, HANDLE, HGLOBAL},
    System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    },
    System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock},
};

const UNAVAILABLE: &str = "clipboard_unavailable";
#[cfg(target_os = "windows")]
const CF_UNICODETEXT: u32 = 13;

#[cfg(target_os = "windows")]
struct Open;

#[cfg(target_os = "windows")]
impl Open {
    /// Retries, since another app may have the clipboard open for a moment.
    fn new() -> Result<Self, &'static str> {
        for _ in 0..10 {
            // SAFETY: takes no pointers.
            if unsafe { OpenClipboard(None) }.is_ok() {
                return Ok(Self);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Err(UNAVAILABLE)
    }
}

#[cfg(target_os = "windows")]
impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: this thread opened the clipboard.
        let _ = unsafe { CloseClipboard() };
    }
}

/// Replaces the clipboard with `text`.
#[cfg(target_os = "windows")]
pub fn set_clipboard_text(text: &str) -> Result<(), &'static str> {
    let units: Vec<u16> = text.replace('\n', "\r\n").encode_utf16().chain([0]).collect();
    let _open = Open::new()?;
    // SAFETY: the block holds every unit, and Windows owns it once `SetClipboardData` succeeds.
    unsafe {
        let memory = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2).map_err(|_| UNAVAILABLE)?;
        let data = GlobalLock(memory).cast::<u16>();
        if !data.is_null() {
            data.copy_from_nonoverlapping(units.as_ptr(), units.len());
            let _ = GlobalUnlock(memory);
            if EmptyClipboard().is_ok() && SetClipboardData(CF_UNICODETEXT, Some(HANDLE(memory.0))).is_ok() {
                return Ok(());
            }
        }
        let _ = GlobalFree(Some(memory));
    }
    Err(UNAVAILABLE)
}

#[cfg(not(target_os = "windows"))]
pub fn set_clipboard_text(_text: &str) -> Result<(), &'static str> {
    Err(UNAVAILABLE)
}

/// Returns the clipboard's text, or a short code saying why there is none to paste.
#[cfg(target_os = "windows")]
pub fn clipboard_text() -> Result<String, &'static str> {
    use windows::core::w;

    let _open = Open::new()?;

    // SAFETY: the clipboard stays open, so its memory stays valid until `_open` drops.
    unsafe {
        // Password managers set this format on what they copy.
        let private = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
        if private != 0 && IsClipboardFormatAvailable(private).is_ok() {
            return Err("clipboard_private");
        }
        if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() {
            return Err("clipboard_has_no_text");
        }
        let memory = HGLOBAL(GetClipboardData(CF_UNICODETEXT).map_err(|_| UNAVAILABLE)?.0);
        let data = GlobalLock(memory).cast::<u16>();
        if data.is_null() {
            return Err(UNAVAILABLE);
        }
        let units = std::slice::from_raw_parts(data, GlobalSize(memory) / 2);
        let end = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
        let text = String::from_utf16_lossy(&units[..end]);
        let _ = GlobalUnlock(memory);
        Ok(text)
    }
}

#[cfg(not(target_os = "windows"))]
pub fn clipboard_text() -> Result<String, &'static str> {
    Err(UNAVAILABLE)
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    #[test]
    #[ignore = "replaces the text on the real clipboard, then puts it back"]
    fn text_survives_a_round_trip() {
        let before = super::clipboard_text();
        super::set_clipboard_text("한글\nsecond line").unwrap();
        assert_eq!(super::clipboard_text().unwrap(), "한글\r\nsecond line");
        if let Ok(before) = before {
            super::set_clipboard_text(&before.replace("\r\n", "\n")).unwrap();
        }
    }
}
