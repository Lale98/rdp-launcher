use std::process::Child;
use std::time::Duration;

use chacha20poly1305::aead::Generate;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW, SW_RESTORE, SetForegroundWindow, ShowWindow, WM_CLOSE,
};
use windows::core::BOOL;

use crate::vault;
use crate::R;

/// `rdp://host[:port][/]` -> `host[:port]`; `None` for other schemes or an empty host.
pub fn parse_rdp_uri(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let (scheme, rest) = uri.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    let valid = !host.is_empty() && !host.contains(|c: char| c.is_control() || c.is_whitespace());
    (scheme.eq_ignore_ascii_case("rdp") && valid).then(|| host.to_string())
}

/// Rejects characters that would inject extra lines into the `.rdp` file.
fn validate_fields(address: &str, username: &str) -> Result<(), &'static str> {
    if address.contains(|c: char| c.is_control() || c.is_whitespace()) {
        Err("Invalid address")
    } else if username.contains(char::is_control) {
        Err("Invalid username")
    } else {
        Ok(())
    }
}

fn is_stale(name: &str, age: Duration) -> bool {
    name.starts_with("rdp-launcher-") && name.ends_with(".rdp") && age > Duration::from_secs(10)
}

/// Deletes leftover temp files from runs that exited before the 10 second cleanup.
pub fn cleanup_stale_files() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for entry in entries.flatten() {
        let age = entry.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.is_some_and(|age| is_stale(&entry.file_name().to_string_lossy(), age)) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

pub fn build_rdp_file(address: &str, username: &str, password_blob: Option<&str>, options: &[String]) -> String {
    let mut lines = vec![format!("full address:s:{address}")];
    if !username.is_empty() {
        lines.push(format!("username:s:{username}"));
    }
    if let Some(blob) = password_blob {
        lines.push(format!("password 51:b:{blob}"));
        lines.push("prompt for credentials:i:0".into());
    }
    lines.extend(options.iter().cloned());
    lines.iter().map(|l| format!("{l}\r\n")).collect()
}

/// UTF-16LE with BOM, as written by PowerShell `-Encoding Unicode`.
fn encode_utf16_bom(s: &str) -> Vec<u8> {
    std::iter::once(0xFEFF).chain(s.encode_utf16()).flat_map(u16::to_le_bytes).collect()
}

/// Writes a temporary `.rdp` file, starts mstsc on it and deletes the file after 10 seconds.
/// The file only holds a DPAPI blob of the password, never the clear text.
pub fn launch(address: &str, username: &str, password: Option<&str>, options: &[String]) -> R<Child> {
    validate_fields(address, username)?;
    let blob = password.map(vault::rdp_password_blob).transpose()?;
    let id: String = <[u8; 8]>::try_generate()?.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("rdp-launcher-{id}.rdp"));
    std::fs::write(&path, encode_utf16_bom(&build_rdp_file(address, username, blob.as_deref(), options)))?;
    let child = match std::process::Command::new("mstsc").arg(&path).spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(e.into());
        }
    };
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(10));
        let _ = std::fs::remove_file(&path);
    });
    Ok(child)
}

/// Visible top-level windows of the process `pid`.
fn windows_of(pid: u32) -> Vec<HWND> {
    unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` is the `(u32, Vec<HWND>)` below, alive for the whole `EnumWindows` call.
        let (pid, found) = unsafe { &mut *(lparam.0 as *mut (u32, Vec<HWND>)) };
        let mut owner = 0;
        unsafe { GetWindowThreadProcessId(hwnd, Some(&mut owner)) };
        if owner == *pid && unsafe { IsWindowVisible(hwnd) }.as_bool() {
            found.push(hwnd);
        }
        BOOL(1)
    }
    let mut data = (pid, Vec::new());
    let _ = unsafe { EnumWindows(Some(each), LPARAM(&mut data as *mut _ as isize)) };
    data.1
}

/// Restores and brings to the front the mstsc window of `pid`; false when it has no visible window yet.
pub fn focus(pid: u32) -> bool {
    let Some(&hwnd) = windows_of(pid).first() else { return false };
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        SetForegroundWindow(hwnd).as_bool()
    }
}

/// Asks the mstsc windows of `pid` to close, as the window's X button does (mstsc may ask to confirm).
pub fn close(pid: u32) {
    for hwnd in windows_of(pid) {
        let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rdp_uri_cases() {
        assert_eq!(parse_rdp_uri("rdp://10.0.0.3"), Some("10.0.0.3".into()));
        assert_eq!(parse_rdp_uri(" RDP://Host:3390/ "), Some("Host:3390".into()));
        assert_eq!(parse_rdp_uri("https://host"), None);
        assert_eq!(parse_rdp_uri("rdp://"), None);
        assert_eq!(parse_rdp_uri("rdp://host\r\nx"), None);
        assert_eq!(parse_rdp_uri("rdp://host/path?x=1"), Some("host".into()));
        assert_eq!(parse_rdp_uri("rdp://ho st"), None);
    }

    #[test]
    fn build_rdp_contains_fixed_lines_then_options() {
        let f = build_rdp_file("srv:3390", "alice", Some("0100ab"), &["screen mode id:i:2".into()]);
        assert_eq!(f, "full address:s:srv:3390\r\nusername:s:alice\r\npassword 51:b:0100ab\r\nprompt for credentials:i:0\r\nscreen mode id:i:2\r\n");
    }

    #[test]
    fn build_rdp_omits_missing_username_and_password() {
        assert_eq!(build_rdp_file("srv", "", None, &[]), "full address:s:srv\r\n");
    }

    #[test]
    fn utf16_bom_encoding() {
        assert_eq!(encode_utf16_bom("aè"), vec![0xFF, 0xFE, b'a', 0, 0xE8, 0]);
    }

    #[test]
    fn launch_rejects_control_characters() {
        assert_eq!(validate_fields("host\r\nx:s:1", "alice"), Err("Invalid address"));
        assert_eq!(validate_fields("ho st", "alice"), Err("Invalid address"));
        assert_eq!(validate_fields("host", "al\nice"), Err("Invalid username"));
        assert_eq!(validate_fields("host:3390", "DOM\\alice smith"), Ok(()));
    }

    /// Opens a real mstsc window for a few seconds.
    #[test]
    #[ignore]
    fn focus_and_close_a_real_mstsc() {
        let mut child = launch("rdp-launcher-test.invalid", "", None, &[]).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        assert!(!windows_of(child.id()).is_empty());
        focus(child.id());
        close(child.id());
        std::thread::sleep(Duration::from_secs(3));
        close(child.id()); // a "cannot connect" dialog may have taken the first close
        std::thread::sleep(Duration::from_secs(2));
        let exited = child.try_wait().unwrap().is_some();
        let _ = child.kill();
        assert!(exited);
    }

    #[test]
    fn stale_file_detection() {
        let old = Duration::from_secs(11);
        assert!(is_stale("rdp-launcher-ab12.rdp", old));
        assert!(!is_stale("rdp-launcher-ab12.rdp", Duration::from_secs(3)));
        assert!(!is_stale("other.rdp", old));
        assert!(!is_stale("rdp-launcher-test-local-x.bin", old));
    }
}
