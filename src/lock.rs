#[cfg(windows)]
use windows::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW,
    WTSSessionInfoEx,
};
#[cfg(windows)]
use windows::core::PWSTR;

/// True when the Windows session is locked (Win+L). Any API error counts as unlocked.
#[cfg(windows)]
pub fn is_session_locked() -> bool {
    unsafe {
        let mut buf = PWSTR::null();
        let mut len = 0u32;
        if WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut buf, &mut len)
            .is_err()
        {
            return false;
        }
        let info = buf.0 as *const WTSINFOEXW;
        let locked = !info.is_null()
            && len as usize >= std::mem::size_of::<WTSINFOEXW>()
            // The app targets Windows 10/11, where WTS_SESSIONSTATE_LOCK (0) means locked (inverted on Windows 7/2008 R2).
            && (*info).Data.WTSInfoExLevel1.SessionFlags == 0;
        WTSFreeMemory(buf.0 as *mut _);
        locked
    }
}

/// True when the macOS screen is locked. No session information (as over ssh) counts as unlocked.
#[cfg(target_os = "macos")]
pub fn is_session_locked() -> bool {
    use objc2_core_foundation::{CFBoolean, CFNumber, CFString, CFType};
    let Some(session) = objc2_core_graphics::CGSessionCopyCurrentDictionary() else { return false };
    // SAFETY: the session dictionary has string keys and property-list values.
    let session = unsafe { session.cast_unchecked::<CFString, CFType>() };
    // Present only while the screen is locked.
    session.get(&CFString::from_static_str("CGSSessionScreenIsLocked")).is_some_and(|v| {
        v.downcast_ref::<CFBoolean>().is_some_and(|b| b.as_bool()) || v.downcast_ref::<CFNumber>().and_then(|n| n.as_i64()).is_some_and(|n| n != 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "CI runners may not have an interactive session"]
    fn session_is_unlocked_while_running_tests() {
        assert!(!is_session_locked());
    }

    /// Manual check: `cargo test lock -- --ignored --nocapture`, lock the screen (Win+L, Ctrl+Cmd+Q on macOS), come back.
    #[test]
    #[ignore]
    fn print_lock_state_for_15_seconds() {
        for _ in 0..15 {
            println!("locked = {}", is_session_locked());
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}
