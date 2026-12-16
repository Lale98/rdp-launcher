use std::time::Duration;

use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, w};

use crate::R;

const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// Accepts only http(s) URLs with a host and no whitespace or control characters, so `ShellExecuteW`
/// can never be pointed at `file:`, `ms-settings:` or similar.
pub fn check_url(url: &str) -> Result<(), &'static str> {
    let rest = ["https://", "http://"]
        .iter()
        .find_map(|p| url.get(..p.len()).filter(|s| s.eq_ignore_ascii_case(p)).map(|_| &url[p.len()..]));
    let Some(rest) = rest else { return Err("Invalid URL") };
    if url.contains(|c: char| c.is_control() || c.is_whitespace()) {
        return Err("Invalid URL");
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let host = if hostport.starts_with('[') {
        hostport.split_once(']').map_or("", |(h, _)| &h[1..])
    } else {
        hostport.rsplit_once(':').map_or(hostport, |(h, _)| h)
    };
    if host.is_empty() { Err("Invalid URL") } else { Ok(()) }
}

/// Opens `url` in the default browser.
pub fn open(url: &str) -> R<()> {
    check_url(url)?;
    // SAFETY: both strings are NUL-terminated and outlive the call; the other arguments are optional.
    let r = unsafe { ShellExecuteW(None, w!("open"), &HSTRING::from(url), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    // ShellExecuteW returns a value greater than 32 on success.
    if r.0 as isize > 32 { Ok(()) } else { Err("Cannot open the browser".into()) }
}

/// Opens the clipboard, retrying a few times because another process may hold it.
fn open_clipboard() -> R<()> {
    for attempt in 0..5 {
        // SAFETY: no window handle needed; every success is paired with `CloseClipboard` by the callers.
        if unsafe { OpenClipboard(None) }.is_ok() {
            return Ok(());
        }
        if attempt < 4 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    Err("Clipboard is busy".into())
}

/// Puts a DWORD 0 on the clipboard under the registered format `name`.
fn set_dword_format(name: PCWSTR, value: u32) -> R<()> {
    let handle = alloc_global(&value.to_le_bytes())?;
    // SAFETY: the clipboard is open; on success the system owns `handle`, otherwise we free it.
    unsafe {
        let format = RegisterClipboardFormatW(name);
        if format == 0 || SetClipboardData(format, Some(HANDLE(handle.0))).is_err() {
            let _ = GlobalFree(Some(handle));
            return Err("Cannot set clipboard data".into());
        }
    }
    Ok(())
}

/// Moveable global memory holding a copy of `bytes`.
fn alloc_global(bytes: &[u8]) -> R<HGLOBAL> {
    // SAFETY: the block is `bytes.len()` long, locked only while copying, and freed on failure.
    unsafe {
        let handle = GlobalAlloc(GMEM_MOVEABLE, bytes.len())?;
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            let _ = GlobalFree(Some(handle));
            return Err("Cannot lock clipboard memory".into());
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
        let _ = GlobalUnlock(handle);
        Ok(handle)
    }
}

/// Copies `text` to the clipboard, kept out of Win+V history and cloud sync, and clears it after
/// 30 seconds if nothing else has been copied since.
pub fn copy_secret(text: &str) -> R<()> {
    let utf16: Vec<u8> = text.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect();
    open_clipboard()?;
    let result = (|| -> R<()> {
        // SAFETY: the clipboard is open; on success the system owns the handle, otherwise we free it.
        unsafe { EmptyClipboard()? };
        let handle = alloc_global(&utf16)?;
        if unsafe { SetClipboardData(CF_UNICODETEXT.0 as u32, Some(HANDLE(handle.0))) }.is_err() {
            let _ = unsafe { GlobalFree(Some(handle)) };
            return Err("Cannot set clipboard data".into());
        }
        set_dword_format(w!("ExcludeClipboardContentFromMonitorProcessing"), 1)?;
        set_dword_format(w!("CanIncludeInClipboardHistory"), 0)?;
        set_dword_format(w!("CanUploadToCloudClipboard"), 0)
    })();
    if result.is_err() {
        // Do not leave unprotected plaintext behind when a protection format failed.
        let _ = unsafe { EmptyClipboard() };
    }
    // SAFETY: opened above.
    let _ = unsafe { CloseClipboard() };
    result?;
    let sequence = unsafe { GetClipboardSequenceNumber() };
    std::thread::spawn(move || {
        std::thread::sleep(CLEAR_AFTER);
        if unsafe { GetClipboardSequenceNumber() } == sequence && open_clipboard().is_ok() {
            let _ = unsafe { EmptyClipboard() };
            let _ = unsafe { CloseClipboard() };
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes about 31 seconds and touches the real clipboard.
    #[test]
    #[ignore]
    fn copy_secret_then_clear() {
        use windows::Win32::System::DataExchange::{GetClipboardData, IsClipboardFormatAvailable};
        let read = || -> Option<String> {
            open_clipboard().unwrap();
            // SAFETY: the clipboard is open; the global block is NUL-terminated UTF-16 and read before closing.
            let text = unsafe {
                IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32).ok().and_then(|_| {
                    let h = GetClipboardData(CF_UNICODETEXT.0 as u32).ok()?;
                    let p = GlobalLock(HGLOBAL(h.0)) as *const u16;
                    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
                    let _ = GlobalUnlock(HGLOBAL(h.0));
                    Some(s)
                })
            };
            let _ = unsafe { CloseClipboard() };
            text
        };
        copy_secret("x").unwrap();
        assert_eq!(read().as_deref(), Some("x"));
        std::thread::sleep(Duration::from_secs(31));
        assert_eq!(read(), None);
    }

    #[test]
    fn check_url_cases() {
        assert_eq!(check_url("https://g.example.com/x?y=1"), Ok(()));
        assert_eq!(check_url("HTTP://10.0.0.1:8080"), Ok(()));
        assert_eq!(check_url("https://[::1]:8443/"), Ok(()));
        assert_eq!(check_url("https://user:pw@h:8443/a?b=1"), Ok(()));
        for bad in [
            "javascript:alert(1)",
            "file:///C:/x",
            "ms-settings:",
            "https://a b",
            "https://x\n",
            "https://",
            "g.example.com",
            "https://:8080",
            "https://user@",
            "https://@/x",
        ] {
            assert_eq!(check_url(bad), Err("Invalid URL"), "{bad}");
        }
    }
}
