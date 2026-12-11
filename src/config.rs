use serde::{Deserialize, Serialize};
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
        }
    }

    /// `Ok(None)` when the file does not exist; a parse error is `InvalidData`.
    pub fn load(path: &Path) -> std::io::Result<Option<Config>> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s).map(Some).map_err(|e| Error::new(ErrorKind::InvalidData, e)),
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
    fn missing_config_file_is_none() {
        let path = std::env::temp_dir().join("rdp-launcher-missing-config.toml");
        let _ = std::fs::remove_file(&path);
        assert_eq!(Config::load(&path).unwrap(), None);
    }
}
