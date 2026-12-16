use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::Generate;
use serde::{Deserialize, Serialize};

use crate::connection::{Connection, Kind, Source};
use crate::vault::{self, MasterKey};
use crate::R;

pub enum Cipher {
    Dpapi,
    Master(MasterKey),
}

/// Stored record; no `Debug` on purpose, it holds the password.
#[derive(Serialize, Deserialize)]
struct Record {
    id: String,
    name: String,
    address: String,
    username: String,
    password: String,
    #[serde(default)]
    folder: String,
    #[serde(default)]
    kind: Kind,
}

/// Plaintext of `connections.bin`; no `Debug` on purpose, it holds the passwords.
#[derive(Serialize, Deserialize, Default)]
struct Store {
    #[serde(default)]
    connections: Vec<Record>,
    #[serde(default)]
    folders: Vec<String>,
    /// Passbolt connection id -> folder, only for connections moved inside this app.
    #[serde(default)]
    passbolt_folders: BTreeMap<String, String>,
    /// Connection key (`l:<id>` / `p:<id>`) -> unix seconds of the last launch.
    #[serde(default)]
    recent: BTreeMap<String, u64>,
}

/// The old format was a bare array of records.
#[derive(Deserialize)]
#[serde(untagged)]
enum OnDisk {
    Old(Vec<Record>),
    New(Store),
}

/// Everything in the store except the passwords.
#[derive(Debug, Default, PartialEq)]
pub struct Library {
    pub folders: Vec<String>,
    pub passbolt_folders: HashMap<String, String>,
    pub recent: HashMap<String, u64>,
}

const MAX_RECENT: usize = 50;

pub fn validate(kind: Kind, name: &str, address: &str) -> Result<(), String> {
    let (name, address) = (name.trim(), address.trim());
    if name.is_empty() {
        Err("Name is required".into())
    } else if address.is_empty() {
        Err("Address is required".into())
    } else if address.contains(char::is_whitespace) {
        Err("Address must not contain spaces".into())
    } else if kind == Kind::Web {
        let lower = address.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            crate::web::check_url(address).map_err(String::from)
        } else {
            Err("The address must start with http:// or https://".into())
        }
    } else if address.contains("://") {
        Err("Use host or host:port".into())
    } else {
        Ok(())
    }
}

/// Trims each segment, drops empty ones and joins with `/`; `""` is the root.
pub fn normalize_folder(s: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    for seg in s.split('/').map(str::trim).filter(|p| !p.is_empty()) {
        if seg.chars().any(char::is_control) {
            return Err("Folder name contains invalid characters".into());
        }
        if seg.chars().count() > 64 {
            return Err("Folder name is too long".into());
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// True if `folder` is `path` or lies below it.
pub fn in_folder(folder: &str, path: &str) -> bool {
    folder == path || folder.strip_prefix(path).is_some_and(|rest| rest.starts_with('/'))
}

/// Rewrites `from` (and `from/...`) to `to`; `None` if `path` is not under `from`.
fn rewrite(path: &str, from: &str, to: &str) -> Option<String> {
    in_folder(path, from).then(|| format!("{to}{}", &path[from.len()..]))
}

/// No connection data is kept in memory: every operation reads, decrypts, modifies and rewrites the file.
pub struct LocalStore {
    path: PathBuf,
    cipher: Cipher,
}

impl LocalStore {
    pub fn create(path: &Path, cipher: Cipher) -> R<LocalStore> {
        let store = LocalStore { path: path.to_path_buf(), cipher };
        store.save(&Store::default())?;
        Ok(store)
    }

    pub fn open(path: &Path, cipher: Cipher) -> R<LocalStore> {
        let store = LocalStore { path: path.to_path_buf(), cipher };
        store.load()?;
        Ok(store)
    }

    pub fn salt(path: &Path) -> R<[u8; 16]> { vault::read_salt(&std::fs::read(path)?) }

    pub fn list(&self) -> R<Vec<Connection>> {
        Ok(self
            .load()?
            .connections
            .into_iter()
            .map(|r| Connection {
                id: r.id,
                source: Source::Local,
                kind: r.kind,
                name: r.name,
                address: r.address,
                username: r.username,
                folder: r.folder,
                description: String::new(),
                last_used: None,
            })
            .collect())
    }

    pub fn library(&self) -> R<Library> {
        let s = self.load()?;
        Ok(Library { folders: s.folders, passbolt_folders: s.passbolt_folders.into_iter().collect(), recent: s.recent.into_iter().collect() })
    }

    pub fn password(&self, id: &str) -> R<Option<String>> {
        Ok(self.load()?.connections.into_iter().find(|r| r.id == id).map(|r| r.password).filter(|p| !p.is_empty()))
    }

    pub fn add(&self, kind: Kind, name: &str, address: &str, username: &str, password: &str, folder: &str) -> R<String> {
        validate(kind, name, address)?;
        let folder = normalize_folder(folder)?;
        let id: String = <[u8; 8]>::try_generate()?.iter().map(|b| format!("{b:02x}")).collect();
        let mut store = self.load()?;
        store.connections.push(Record {
            id: id.clone(),
            name: name.trim().into(),
            address: address.trim().into(),
            username: username.into(),
            password: password.into(),
            folder,
            kind,
        });
        self.save(&store)?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update(&self, id: &str, kind: Kind, name: &str, address: &str, username: &str, password: Option<&str>, folder: &str) -> R<()> {
        validate(kind, name, address)?;
        let folder = normalize_folder(folder)?;
        let mut store = self.load()?;
        let record = store.connections.iter_mut().find(|r| r.id == id).ok_or("Connection not found")?;
        record.kind = kind;
        record.name = name.trim().into();
        record.address = address.trim().into();
        record.username = username.into();
        record.folder = folder;
        if let Some(p) = password {
            record.password = p.into();
        }
        self.save(&store)
    }

    pub fn delete(&self, id: &str) -> R<()> {
        let mut store = self.load()?;
        store.connections.retain(|r| r.id != id);
        store.recent.remove(&format!("l:{id}"));
        self.save(&store)
    }

    pub fn create_folder(&self, path: &str) -> R<()> {
        let path = normalize_folder(path)?;
        if path.is_empty() {
            return Err("Folder name is required".into());
        }
        let mut store = self.load()?;
        if !store.folders.contains(&path) {
            store.folders.push(path);
        }
        self.save(&store)
    }

    /// Rewrites `from` and `from/...` in the stored folders, local records and Passbolt overrides.
    /// `passbolt_paths` (id -> folder as Passbolt reports it) gives an override to the Passbolt connections
    /// that are under `from` only through Passbolt.
    pub fn rename_folder(&self, from: &str, to: &str, passbolt_paths: &HashMap<String, String>) -> R<()> {
        let (from, to) = (normalize_folder(from)?, normalize_folder(to)?);
        if from.is_empty() || to.is_empty() {
            return Err("Folder name is required".into());
        }
        if to == from {
            return Ok(());
        }
        if in_folder(&to, &from) {
            return Err("Cannot move a folder into itself".into());
        }
        let mut store = self.load()?;
        if store.folders.iter().chain(store.connections.iter().map(|r| &r.folder)).chain(passbolt_paths.values()).chain(store.passbolt_folders.values()).any(|f| in_folder(f, &to)) {
            return Err("A folder with that name already exists".into());
        }
        for (id, path) in passbolt_paths {
            if !store.passbolt_folders.contains_key(id) {
                if let Some(new) = rewrite(path, &from, &to) {
                    store.passbolt_folders.insert(id.clone(), new);
                }
            }
        }
        for path in store.folders.iter_mut().chain(store.connections.iter_mut().map(|r| &mut r.folder)).chain(store.passbolt_folders.values_mut()) {
            if let Some(new) = rewrite(path, &from, &to) {
                *path = new;
            }
        }
        let mut seen = std::collections::HashSet::new();
        store.folders.retain(|f| seen.insert(f.clone()));
        self.save(&store)
    }

    /// `in_use`: the caller saw a connection (local or Passbolt as shown) in or below the folder.
    pub fn delete_folder(&self, path: &str, in_use: bool) -> R<()> {
        let path = normalize_folder(path)?;
        let mut store = self.load()?;
        if in_use || store.connections.iter().any(|r| in_folder(&r.folder, &path)) {
            return Err("Folder is not empty".into());
        }
        store.folders.retain(|f| !in_folder(f, &path));
        self.save(&store)
    }

    /// `key` is `l:<id>` or `p:<id>`.
    pub fn move_to(&self, key: &str, folder: &str) -> R<()> {
        let folder = normalize_folder(folder)?;
        let mut store = self.load()?;
        match key.split_once(':') {
            Some(("l", id)) => store.connections.iter_mut().find(|r| r.id == id).ok_or("Connection not found")?.folder = folder,
            Some(("p", id)) => {
                store.passbolt_folders.insert(id.into(), folder);
            }
            _ => return Err("Connection not found".into()),
        }
        self.save(&store)
    }

    /// Records a launch and keeps only the 50 newest.
    pub fn touch(&self, key: &str, now: u64) -> R<()> {
        let mut store = self.load()?;
        store.recent.insert(key.into(), now);
        if store.recent.len() > MAX_RECENT {
            let mut all: Vec<_> = std::mem::take(&mut store.recent).into_iter().collect();
            all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            all.truncate(MAX_RECENT);
            store.recent = all.into_iter().collect();
        }
        self.save(&store)
    }

    fn load(&self) -> R<Store> {
        let blob = std::fs::read(&self.path)?;
        let plain = match &self.cipher {
            Cipher::Dpapi => vault::unprotect(&blob)?,
            Cipher::Master(key) => vault::open(key, &blob)?,
        };
        Ok(match serde_json::from_slice(&plain)? {
            OnDisk::Old(connections) => Store { connections, ..Store::default() },
            OnDisk::New(store) => store,
        })
    }

    fn save(&self, store: &Store) -> R<()> {
        let plain = serde_json::to_vec(store)?;
        let blob = match &self.cipher {
            Cipher::Dpapi => vault::protect(&plain)?,
            Cipher::Master(key) => vault::seal(key, &plain)?,
        };
        vault::write_atomic(&self.path, &blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("rdp-launcher-test-local-{name}.bin"));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn validate_by_kind() {
        assert_eq!(validate(Kind::Rdp, " ", "10.0.0.1"), Err("Name is required".into()));
        assert_eq!(validate(Kind::Rdp, "A", ""), Err("Address is required".into()));
        assert_eq!(validate(Kind::Rdp, "A", "10.0.0.1 x"), Err("Address must not contain spaces".into()));
        assert_eq!(validate(Kind::Rdp, "A", "host.example.com:3390"), Ok(()));
        assert_eq!(validate(Kind::Ssh, "A", "[::1]:22"), Ok(()));
        assert_eq!(validate(Kind::Ssh, "A", "https://x"), Err("Use host or host:port".into()));
        assert_eq!(validate(Kind::Rdp, "A", "https://x"), Err("Use host or host:port".into()));
        assert_eq!(validate(Kind::Web, "A", "grafana.example.com"), Err("The address must start with http:// or https://".into()));
        assert_eq!(validate(Kind::Web, "A", "https://h:8443/a?b=1"), Ok(()));
        assert!(validate(Kind::Web, "A", "https://").is_err());
        assert!(validate(Kind::Web, "A", "https://:8080").is_err());
    }

    #[test]
    fn record_without_kind_is_rdp() {
        let path = tmp("no-kind");
        let plain = br#"{"connections":[{"id":"01","name":"Old","address":"10.0.0.9","username":"alice","password":"pw"}]}"#;
        std::fs::write(&path, vault::protect(plain).unwrap()).unwrap();
        let store = LocalStore::open(&path, Cipher::Dpapi).unwrap();
        assert_eq!(store.list().unwrap()[0].kind, Kind::Rdp);
        std::fs::remove_file(&path).unwrap();
    }

    fn exercise(store: &LocalStore) {
        let id = store.add(Kind::Ssh, "Server A", "10.0.0.5", "alice", "pàss; \"è\"", "").unwrap();
        assert_eq!(store.list().unwrap()[0].address, "10.0.0.5");
        assert_eq!(store.list().unwrap()[0].kind, Kind::Ssh);
        assert_eq!(store.password(&id).unwrap().as_deref(), Some("pàss; \"è\""));
        store.update(&id, Kind::Web, "Server B", "http://10.0.0.6", "alice", None, "").unwrap();
        assert_eq!(store.list().unwrap()[0].kind, Kind::Web);
        assert_eq!(store.password(&id).unwrap().as_deref(), Some("pàss; \"è\""));
        store.update(&id, Kind::Web, "Server B", "http://10.0.0.6", "alice", Some(""), "").unwrap();
        assert_eq!(store.password(&id).unwrap(), None);
        store.delete(&id).unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn store_roundtrip_dpapi() {
        let path = tmp("dpapi");
        exercise(&LocalStore::create(&path, Cipher::Dpapi).unwrap());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn store_roundtrip_master() {
        let path = tmp("master");
        LocalStore::create(&path, Cipher::Master(MasterKey::generate("m").unwrap())).unwrap();
        let key = MasterKey::derive("m", LocalStore::salt(&path).unwrap()).unwrap();
        exercise(&LocalStore::open(&path, Cipher::Master(key)).unwrap());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn open_with_wrong_master_password_fails() {
        let path = tmp("wrong");
        LocalStore::create(&path, Cipher::Master(MasterKey::generate("m").unwrap())).unwrap();
        let wrong = MasterKey::derive("x", LocalStore::salt(&path).unwrap()).unwrap();
        assert_eq!(LocalStore::open(&path, Cipher::Master(wrong)).err().unwrap().to_string(), "Wrong master password");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn normalize_folder_cleans_and_validates() {
        assert_eq!(normalize_folder(" /a// b/ "), Ok("a/b".into()));
        assert_eq!(normalize_folder(""), Ok(String::new()));
        assert_eq!(normalize_folder(" / "), Ok(String::new()));
        assert_eq!(normalize_folder("a/b\u{7}"), Err("Folder name contains invalid characters".into()));
        assert_eq!(normalize_folder(&"x".repeat(65)), Err("Folder name is too long".into()));
        assert_eq!(normalize_folder(&"x".repeat(64)), Ok("x".repeat(64)));
    }

    #[test]
    fn old_array_format_loads_and_is_rewritten_as_object() {
        let path = tmp("old-format");
        let plain = br#"[{"id":"01","name":"Old","address":"10.0.0.9","username":"alice","password":"pw"}]"#;
        std::fs::write(&path, vault::protect(plain).unwrap()).unwrap();
        let store = LocalStore::open(&path, Cipher::Dpapi).unwrap();
        let list = store.list().unwrap();
        assert_eq!((list[0].name.as_str(), list[0].folder.as_str()), ("Old", ""));
        let lib = store.library().unwrap();
        assert!(lib.folders.is_empty() && lib.passbolt_folders.is_empty() && lib.recent.is_empty());
        store.create_folder("Customers").unwrap();
        let on_disk = vault::unprotect(&std::fs::read(&path).unwrap()).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&on_disk).unwrap();
        assert!(json.is_object());
        assert_eq!(json["connections"][0]["name"], "Old");
        assert_eq!(json["folders"][0], "Customers");
        assert_eq!(store.password("01").unwrap().as_deref(), Some("pw"));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn rename_folder_rewrites_prefixes_and_creates_passbolt_override() {
        let path = tmp("rename");
        let store = LocalStore::create(&path, Cipher::Dpapi).unwrap();
        store.create_folder("A/B").unwrap();
        store.create_folder("AB").unwrap();
        let id = store.add(Kind::Rdp, "S", "10.0.0.1", "alice", "", "A/B").unwrap();
        let other = store.add(Kind::Rdp, "T", "10.0.0.2", "alice", "", "AB").unwrap();
        store.move_to("p:moved", "A/C").unwrap(); // existing override under A
        let paths = HashMap::from([("pb1".to_string(), "A/X".to_string()), ("moved".to_string(), "Z".to_string()), ("pb2".to_string(), "AB".to_string())]);
        assert_eq!(store.rename_folder("A", "A/Sub", &paths).unwrap_err().to_string(), "Cannot move a folder into itself");
        assert_eq!(store.rename_folder("A", "AB", &paths).unwrap_err().to_string(), "A folder with that name already exists");
        store.rename_folder("A", "Z2", &paths).unwrap();
        let lib = store.library().unwrap();
        assert!(lib.folders.contains(&"Z2/B".to_string()) && lib.folders.contains(&"AB".to_string()));
        assert!(!lib.folders.iter().any(|f| f == "A" || f.starts_with("A/")));
        let list = store.list().unwrap();
        assert_eq!(list.iter().find(|c| c.id == id).unwrap().folder, "Z2/B");
        assert_eq!(list.iter().find(|c| c.id == other).unwrap().folder, "AB");
        assert_eq!(lib.passbolt_folders["pb1"], "Z2/X");
        assert_eq!(lib.passbolt_folders["moved"], "Z2/C");
        assert!(!lib.passbolt_folders.contains_key("pb2"));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn delete_folder_refused_when_not_empty() {
        let path = tmp("delete-folder");
        let store = LocalStore::create(&path, Cipher::Dpapi).unwrap();
        store.create_folder("A/B").unwrap();
        let id = store.add(Kind::Rdp, "S", "10.0.0.1", "alice", "", "A/B").unwrap();
        assert_eq!(store.delete_folder("A", false).unwrap_err().to_string(), "Folder is not empty");
        assert_eq!(store.delete_folder("A/B", true).unwrap_err().to_string(), "Folder is not empty");
        store.delete(&id).unwrap();
        store.move_to("p:hidden", "A/B").unwrap(); // a Passbolt move while Passbolt is locked
        store.delete_folder("A", false).unwrap();
        let lib = store.library().unwrap();
        assert!(lib.folders.is_empty());
        assert_eq!(lib.passbolt_folders["hidden"], "A/B"); // the override survives
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn move_and_touch() {
        let path = tmp("touch");
        let store = LocalStore::create(&path, Cipher::Dpapi).unwrap();
        let id = store.add(Kind::Rdp, "S", "10.0.0.1", "alice", "", "").unwrap();
        store.move_to(&format!("l:{id}"), " X / Y ").unwrap();
        assert_eq!(store.list().unwrap()[0].folder, "X/Y");
        store.move_to("p:abc", "").unwrap();
        assert_eq!(store.library().unwrap().passbolt_folders["abc"], "");
        for i in 0..60 {
            store.touch(&format!("l:{i}"), 1000 + i).unwrap();
        }
        let recent = store.library().unwrap().recent;
        assert_eq!(recent.len(), 50);
        assert!(recent.contains_key("l:59") && recent.contains_key("l:10") && !recent.contains_key("l:9"));
        std::fs::remove_file(&path).unwrap();
    }
}
