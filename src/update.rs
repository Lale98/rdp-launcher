// Update check: at start-up, asks Nexus for the latest published version of the npm package.
// Any failure (offline, 401, bad JSON) is silent: the check is a hint, not a feature to report on.

use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

const PACKAGE_URL: &str = "https://nexus.tapmylife.com/repository/npm-hosted/@utility%2frdp-launcher";
pub const UPDATE_COMMAND: &str = "npm update -g @utility/rdp-launcher";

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

fn latest_version() -> Option<String> {
    let http = reqwest::blocking::Client::builder().connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15)).build().ok()?;
    let doc: serde_json::Value = http.get(PACKAGE_URL).send().ok()?.error_for_status().ok()?.json().ok()?;
    doc["dist-tags"]["latest"].as_str().map(str::to_string)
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
