// Update check: at start-up, asks npm for the latest published version of the package.
// npm, not a plain HTTP call: Nexus wants the credentials that npm keeps in .npmrc.
// Any failure (no npm, offline, 401) is silent: the check is a hint, not a feature to report on.

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::process::Command;
use std::sync::mpsc::{channel, Receiver};

#[cfg(windows)]
const PACKAGE: &str = "@utility/rdp-launcher";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The latest version, sent only when it is newer than this build.
pub fn spawn_check() -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        if let Some(latest) = latest_version().filter(|v| is_newer(v, env!("CARGO_PKG_VERSION"))) {
            let _ = tx.send(latest);
        }
    });
    rx
}

/// The npm package only holds the Windows exe: on macOS there is never an update to offer.
#[cfg(target_os = "macos")]
fn latest_version() -> Option<String> {
    None
}

#[cfg(windows)]
fn latest_version() -> Option<String> {
    let out = Command::new("cmd").args(["/C", "npm", "view", PACKAGE, "version"]).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !version.is_empty()).then_some(version)
}

/// Never called: `latest_version` finds no update on macOS.
#[cfg(target_os = "macos")]
pub fn start_update() -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Starts a hidden PowerShell that waits for this process to exit, installs the latest version and opens the app again.
/// The app is reopened even when npm fails; npm's output goes to `update.log` in the data folder.
#[cfg(windows)]
pub fn start_update() -> std::io::Result<()> {
    let quote = |p: &std::path::Path| format!("'{}'", p.display().to_string().replace('\'', "''"));
    let script = format!(
        "Wait-Process -Id {} -ErrorAction SilentlyContinue; npm.cmd install -g {PACKAGE}@latest *> {}; Start-Process -FilePath {}",
        std::process::id(),
        quote(&crate::data_dir().join("update.log")),
        quote(&std::env::current_exe()?),
    );
    // Run from %TEMP%: npm cannot replace a package folder that is some process's working directory.
    Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &script]).current_dir(std::env::temp_dir()).creation_flags(CREATE_NO_WINDOW).spawn().map(drop)
}

/// `major.minor.patch` compared as numbers; a pre-release or build suffix is ignored. Unparsable is never newer.
fn is_newer(latest: &str, current: &str) -> bool {
    let parse = |v: &str| -> Option<[u64; 3]> {
        let mut it = v.split(['-', '+']).next()?.split('.').map(|n| n.parse().ok());
        let out = [it.next()??, it.next()??, it.next()??];
        it.next().is_none().then_some(out)
    };
    matches!((parse(latest), parse(current)), (Some(l), Some(c)) if l > c)
}

#[cfg(test)]
mod tests {
    use super::is_newer;

    #[test]
    fn compares_versions_as_numbers() {
        assert!(is_newer("0.2.0", "0.1.0"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.2.0"));
        assert!(!is_newer("0.2.0-beta", "0.2.0"));
        assert!(!is_newer("garbage", "0.1.0"));
        assert!(!is_newer("1.2", "0.1.0"));
    }
}
