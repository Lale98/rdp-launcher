use windows::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW,
    WTSSessionInfoEx,
};
use windows::core::PWSTR;

/// True when the Windows session is locked (Win+L). Any API error counts as unlocked.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "CI runners may not have an interactive session"]
    fn session_is_unlocked_while_running_tests() {
        assert!(!is_session_locked());
    }

    /// Manual check: `cargo test lock -- --ignored --nocapture`, press Win+L, come back.
    #[test]
    #[ignore]
    fn print_lock_state_for_15_seconds() {
        for _ in 0..15 {
            println!("locked = {}", is_session_locked());
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}
