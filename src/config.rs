use serde::{Deserialize, Serialize};

use crate::connection::Kind;
use std::io::{Error, ErrorKind};
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Protection {
    Dpapi,
    Master,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PassboltConfig {
    pub url: String,
    pub server_fingerprint: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Config {
    pub local_protection: Protection,
    pub rdp_options: Vec<String>,
    pub passbolt: Option<PassboltConfig>,
    /// Missing in files written before the setting existed.
    #[serde(default)]
    pub theme: ThemeChoice,
    #[serde(default = "default_visible_kinds", deserialize_with = "lenient_kinds")]
    pub visible_kinds: Vec<Kind>,
    #[serde(default)]
    pub ssh_options: Vec<String>,
    /// Main screen side panels open: (folders, details).
    #[serde(default = "both_open")]
    pub panels: (bool, bool),
}

fn both_open() -> (bool, bool) {
    (true, true)
}

fn default_visible_kinds() -> Vec<Kind> {
    vec![Kind::Rdp, Kind::Ssh]
}

/// An unreadable value (unknown kind, wrong type) falls back to the default instead of failing the whole file.
fn lenient_kinds<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Kind>, D::Error> {
    Ok(toml::Value::deserialize(d).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(default_visible_kinds))
}

impl Config {
    pub fn new(p: Protection) -> Config {
        Config {
            local_protection: p,
            rdp_options: ["screen mode id:i:2", "use multimon:i:0", "redirectclipboard:i:1"]
                .map(String::from)
                .to_vec(),
            passbolt: None,
            theme: ThemeChoice::System,
            visible_kinds: default_visible_kinds(),
            ssh_options: Vec::new(),
            panels: both_open(),
        }
    }

    /// `Ok(None)` when the file does not exist; a parse error is `InvalidData`.
    pub fn load(path: &Path) -> std::io::Result<Option<Config>> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str::<Config>(&s)
                .map(|mut c| {
                    if c.visible_kinds.is_empty() {
                        c.visible_kinds = default_visible_kinds();
                    }
                    Some(c)
                })
                .map_err(|e| Error::new(ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let s = toml::to_string_pretty(self).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
        crate::vault::write_atomic(path, s.as_bytes()).map_err(Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_config_defaults() {
        let c = Config::new(Protection::Dpapi);
        assert_eq!(c.rdp_options, vec!["screen mode id:i:2", "use multimon:i:0", "redirectclipboard:i:1"]);
        assert_eq!(c.passbolt, None);
    }

    #[test]
    fn config_roundtrips_through_toml_file() {
        let path = std::env::temp_dir().join("rdp-launcher-config-test.toml");
        let mut c = Config::new(Protection::Master);
        c.passbolt = Some(PassboltConfig { url: "https://passbolt.example.com".into(), server_fingerprint: "ABC".into() });
        c.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), Some(c));
        assert!(std::fs::read_to_string(&path).unwrap().contains("local_protection = \"master\""));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn config_without_theme_defaults_to_system() {
        let c: Config = toml::from_str("local_protection = \"dpapi\"\nrdp_options = []\n").unwrap();
        assert_eq!(c.theme, ThemeChoice::System);
    }

    #[test]
    fn config_without_kinds_gets_defaults_and_empty_kinds_normalize() {
        let c: Config = toml::from_str("local_protection = \"dpapi\"\nrdp_options = []\n").unwrap();
        assert_eq!((c.visible_kinds, c.ssh_options, c.panels), (vec![Kind::Rdp, Kind::Ssh], Vec::<String>::new(), (true, true)));
        let path = std::env::temp_dir().join("rdp-launcher-empty-kinds-test.toml");
        std::fs::write(&path, "local_protection = \"dpapi\"\nrdp_options = []\nvisible_kinds = []\n").unwrap();
        assert_eq!(Config::load(&path).unwrap().unwrap().visible_kinds, vec![Kind::Rdp, Kind::Ssh]);
        for bad in ["[\"vnc\"]", "\"rdp\"", "[\"RDP\"]"] {
            std::fs::write(&path, format!("local_protection = \"master\"\nrdp_options = []\nvisible_kinds = {bad}\n")).unwrap();
            let c = Config::load(&path).unwrap().unwrap();
            assert_eq!((c.visible_kinds, c.local_protection), (vec![Kind::Rdp, Kind::Ssh], Protection::Master));
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn missing_config_file_is_none() {
        let path = std::env::temp_dir().join("rdp-launcher-missing-config.toml");
        let _ = std::fs::remove_file(&path);
        assert_eq!(Config::load(&path).unwrap(), None);
    }
}
