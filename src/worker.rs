// Background thread: owns the in-memory secrets, the Passbolt session and the local store.
// The UI talks to it with `Cmd` and listens to `Event`. Never put secrets in an `Event` or in an error;
// the one exception is `Event::Notes`, sent only when the user asks to see a resource's notes.

use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::Child;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use pgp::composed::SignedSecretKey;
use pgp::types::Password;

use crate::config::{Config, PassboltConfig, Protection, ThemeChoice};
use crate::connection::{key, Connection, Kind, Source};
use crate::data_dir;
use crate::local::{in_folder, Cipher, Library, LocalStore};
use crate::passbolt::{check_passphrase, read_key, PbError, PbResult, Session};
use crate::rdp::{self, launch};
use crate::vault::{delete_secret, load_secret, save_secret, MasterKey};
use crate::{ssh, web, R};

// No `Debug` on purpose: several variants hold passwords.
pub enum Cmd {
    Setup { protection: Protection, master_password: Option<String> },
    Unlock { master_password: Option<String>, passbolt_passphrase: Option<String> },
    Mfa { code: String },
    Refresh,
    /// Starts the connection by kind (mstsc, ssh, browser), or brings an open RDP session to the front.
    Connect { id: String, source: Source },
    /// Closes the mstsc session started for the connection `key`.
    Disconnect { key: String },
    /// The encrypted notes of a Passbolt resource.
    Notes { id: String },
    AddLocal { kind: Kind, name: String, address: String, username: String, password: String, folder: String },
    UpdateLocal { id: String, kind: Kind, name: String, address: String, username: String, password: Option<String>, folder: String },
    DeleteLocal { id: String },
    CreateFolder { path: String },
    RenameFolder { from: String, to: String },
    DeleteFolder { path: String },
    MoveToFolder { id: String, source: Source, folder: String },
    ConnectPassbolt { url: String, key_path: String, passphrase: String },
    DisconnectPassbolt,
    SetTheme(ThemeChoice),
    CopyPassword { id: String, source: Source },
    SetVisibleKinds(Vec<Kind>),
    SetPanels(bool, bool),
    Lock,
}

pub enum Event {
    NeedSetup,
    NeedUnlock { master: bool, passbolt: bool },
    NeedMfa,
    /// All folders, sorted; always sent right before `Connections`.
    Folders(Vec<String>),
    Connections(Vec<Connection>),
    PassboltUrl(Option<String>),
    /// Decrypted notes for the connection `key`; empty when there are none.
    Notes { key: String, text: String },
    /// Keys of the connections with an mstsc session started by this app and still running.
    Sessions(HashSet<String>),
    Status(String),
    Error(String),
}

/// Handlers report failures as `PbError`: `MfaRequired` becomes `NeedMfa`, `Fail` becomes `Error`.
type Res = PbResult<()>;

fn fail<E: ToString>(e: E) -> PbError {
    PbError::Fail(e.to_string())
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.toml")
}

fn store_path() -> PathBuf {
    data_dir().join("connections.bin")
}

fn load_key() -> PbResult<SignedSecretKey> {
    let bytes = load_secret("key.bin").map_err(fail)?.ok_or_else(|| fail("Passbolt key not found"))?;
    read_key(&String::from_utf8(bytes).map_err(fail)?)
}

/// Local and Passbolt connections together, sorted by name without regard to case.
fn merge(mut local: Vec<Connection>, passbolt: &[Connection]) -> Vec<Connection> {
    local.extend_from_slice(passbolt);
    local.sort_by_cached_key(|c| c.name.to_lowercase());
    local
}

/// Stored folders, every connection's folder and all their ancestors, sorted without regard to case.
fn all_folders(stored: &[String], conns: &[Connection]) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for path in stored.iter().chain(conns.iter().map(|c| &c.folder)) {
        let mut end = 0;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            end += if end == 0 { 0 } else { 1 } + seg.len();
            set.insert(path[..end].to_string());
        }
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort_by_cached_key(|f| f.to_lowercase());
    out
}

/// Applies the Passbolt folder overrides and the recent timestamps.
fn decorate(conns: &mut [Connection], lib: &Library) {
    for c in conns {
        if c.source == Source::Passbolt {
            if let Some(folder) = lib.passbolt_folders.get(&c.id) {
                c.folder = folder.clone();
            }
        }
        c.last_used = lib.recent.get(&c.key()).copied();
    }
}

pub fn spawn() -> (Sender<Cmd>, Receiver<Event>) {
    let (cmd_tx, cmd_rx) = channel();
    let (event_tx, event_rx) = channel();
    std::thread::spawn(move || {
        let mut worker = Worker { tx: event_tx, config: None, store: None, key: None, session: None, passphrase: None, passbolt_conns: vec![], sessions: Arc::default() };
        // A panic would leave the UI waiting forever: turn it into an error and keep going.
        if catch_unwind(AssertUnwindSafe(|| worker.start())).is_err() {
            worker.emit(Event::Error("Internal error".into()));
        }
        for cmd in cmd_rx {
            if catch_unwind(AssertUnwindSafe(|| worker.handle(cmd))).is_err() {
                worker.emit(Event::Error("Internal error".into()));
            }
        }
    });
    (cmd_tx, event_rx)
}

struct Worker {
    tx: Sender<Event>,
    config: Option<Config>,
    store: Option<LocalStore>,
    key: Option<SignedSecretKey>,
    session: Option<Session>,
    passphrase: Option<Password>,
    passbolt_conns: Vec<Connection>,
    /// Connection key -> mstsc process id; a waiting thread per session removes it when mstsc exits.
    sessions: Arc<Mutex<HashMap<String, u32>>>,
}

fn open_keys(sessions: &HashMap<String, u32>) -> Event {
    Event::Sessions(sessions.keys().cloned().collect())
}

impl Worker {
    fn emit(&self, event: Event) {
        let _ = self.tx.send(event); // the UI is gone: the command channel closes and the loop ends
    }

    fn passbolt_configured(&self) -> bool {
        self.config.as_ref().is_some_and(|c| c.passbolt.is_some())
    }

    fn need_unlock(&self) -> Option<Event> {
        let master = self.config.as_ref().is_some_and(|c| c.local_protection == Protection::Master) && self.store.is_none();
        let passbolt = self.passbolt_configured() && self.passphrase.is_none();
        (master || passbolt).then_some(Event::NeedUnlock { master, passbolt })
    }

    fn store(&self) -> PbResult<&LocalStore> {
        self.store.as_ref().ok_or_else(|| fail("The local store is locked"))
    }

    fn folder_store(&self) -> PbResult<&LocalStore> {
        self.store.as_ref().ok_or_else(|| fail("Unlock first"))
    }

    fn folders_changed(&self, status: &str) -> Res {
        self.send_connections();
        self.emit(Event::Status(status.into()));
        Ok(())
    }

    fn rename_folder(&self, from: &str, to: &str) -> Res {
        // Without the Passbolt list the folders that hold Passbolt connections are unknown.
        if self.passbolt_configured() && self.passbolt_conns.is_empty() {
            return Err(fail("Unlock Passbolt before renaming folders"));
        }
        let paths: HashMap<String, String> = self.passbolt_conns.iter().filter(|c| !c.folder.is_empty()).map(|c| (c.id.clone(), c.folder.clone())).collect();
        self.folder_store()?.rename_folder(from, to, &paths).map_err(fail)?;
        self.folders_changed("Folder renamed")
    }

    fn delete_folder(&self, path: &str) -> Res {
        let store = self.folder_store()?;
        let (_, conns) = self.snapshot(store).map_err(fail)?;
        let in_use = conns.iter().any(|c| in_folder(&c.folder, path));
        store.delete_folder(path, in_use).map_err(fail)?;
        self.folders_changed("Folder deleted")
    }

    fn start(&mut self) {
        match Config::load(&config_path()) {
            Ok(None) => self.emit(Event::NeedSetup),
            Ok(Some(config)) => {
                self.emit(Event::PassboltUrl(config.passbolt.as_ref().map(|p| p.url.clone())));
                self.config = Some(config);
                // Passbolt never blocks local use: with DPAPI the local list is sent right away.
                let dpapi = self.config.as_ref().is_some_and(|c| c.local_protection == Protection::Dpapi);
                let opened = if dpapi { Some(self.open_store(None)) } else { None };
                if let Some(event) = self.need_unlock() {
                    self.emit(event);
                }
                match opened {
                    Some(Ok(())) => self.send_connections(),
                    Some(Err(e)) => self.emit(Event::Error(e.to_string())),
                    None => {}
                }
            }
            Err(e) => self.emit(Event::Error(format!("Cannot read the configuration: {e}"))),
        }
    }

    fn handle(&mut self, cmd: Cmd) {
        let result = match cmd {
            Cmd::Setup { protection, master_password } => self.setup(protection, master_password),
            Cmd::Unlock { master_password, passbolt_passphrase } => self.unlock(master_password, passbolt_passphrase),
            Cmd::Mfa { code } => self.mfa(&code),
            Cmd::Refresh => self.refresh(),
            Cmd::Connect { id, source } => self.connect(&id, source),
            Cmd::Disconnect { key } => {
                match self.session_pid(&key) {
                    Some(pid) => {
                        rdp::close(pid);
                        self.emit(Event::Status("Closing the session".into()));
                    }
                    None => self.emit(Event::Status("The session is already closed".into())),
                }
                Ok(())
            }
            Cmd::CopyPassword { id, source } => self.copy_password(&id, source),
            Cmd::Notes { id } => self.notes(&id),
            Cmd::AddLocal { kind, name, address, username, password, folder } => {
                self.store().and_then(|s| s.add(kind, &name, &address, &username, &password, &folder).map_err(fail)).and_then(|_| self.saved())
            }
            Cmd::UpdateLocal { id, kind, name, address, username, password, folder } => {
                self.store().and_then(|s| s.update(&id, kind, &name, &address, &username, password.as_deref(), &folder).map_err(fail)).and_then(|_| self.saved())
            }
            Cmd::CreateFolder { path } => self.folder_store().and_then(|s| s.create_folder(&path).map_err(fail)).and_then(|_| self.folders_changed("Folder created")),
            Cmd::RenameFolder { from, to } => self.rename_folder(&from, &to),
            Cmd::DeleteFolder { path } => self.delete_folder(&path),
            Cmd::MoveToFolder { id, source, folder } => {
                self.folder_store().and_then(|s| s.move_to(&key(source, &id), &folder).map_err(fail)).and_then(|_| self.folders_changed("Moved"))
            }
            Cmd::DeleteLocal { id } => self.store().and_then(|s| s.delete(&id).map_err(fail)).map(|_| {
                self.send_connections();
                self.emit(Event::Status("Deleted".into()));
            }),
            Cmd::ConnectPassbolt { url, key_path, passphrase } => self.connect_passbolt(&url, &key_path, &passphrase),
            Cmd::DisconnectPassbolt => self.disconnect_passbolt(),
            Cmd::SetTheme(theme) => self.set_theme(theme),
            Cmd::SetVisibleKinds(kinds) => self.set_visible_kinds(kinds),
            Cmd::SetPanels(left, right) => self.set_panels((left, right)),
            Cmd::Lock => {
                self.lock();
                Ok(())
            }
        };
        match result {
            Ok(()) => {}
            Err(PbError::MfaRequired) => self.emit(Event::NeedMfa),
            Err(PbError::Fail(msg)) => self.emit(Event::Error(msg)),
        }
    }

    fn saved(&self) -> Res {
        self.send_connections();
        self.emit(Event::Status("Saved".into()));
        Ok(())
    }

    /// Local plus Passbolt connections. A local read error is reported and the Passbolt ones are still sent.
    fn send_connections(&self) {
        let (folders, conns) = match &self.store {
            Some(store) => self.snapshot(store).unwrap_or_else(|e| {
                self.emit(Event::Error(e.to_string()));
                (vec![], merge(vec![], &self.passbolt_conns))
            }),
            None => (vec![], merge(vec![], &self.passbolt_conns)),
        };
        self.emit(Event::Folders(folders));
        self.emit(Event::Connections(conns));
    }

    /// Folders and connections as shown: Passbolt overrides applied, `last_used` filled in.
    fn snapshot(&self, store: &LocalStore) -> R<(Vec<String>, Vec<Connection>)> {
        let lib = store.library()?;
        let mut conns = merge(store.list()?, &self.passbolt_conns);
        decorate(&mut conns, &lib);
        Ok((all_folders(&lib.folders, &conns), conns))
    }

    fn open_store(&mut self, master_password: Option<&str>) -> R<()> {
        let protection = self.config.as_ref().map(|c| c.local_protection).ok_or("Not set up")?;
        let cipher = match protection {
            Protection::Dpapi => Cipher::Dpapi,
            Protection::Master => {
                let password = master_password.filter(|p| !p.is_empty()).ok_or("Master password is required")?;
                Cipher::Master(MasterKey::derive(password, LocalStore::salt(&store_path())?)?)
            }
        };
        self.store = Some(LocalStore::open(&store_path(), cipher)?);
        Ok(())
    }

    fn setup(&mut self, protection: Protection, master_password: Option<String>) -> Res {
        if self.config.is_some() {
            return Err(fail("Already set up"));
        }
        if store_path().exists() {
            return Err(fail("Existing connections found; refusing to overwrite them"));
        }
        let cipher = match protection {
            Protection::Dpapi => Cipher::Dpapi,
            Protection::Master => {
                let password = master_password.filter(|p| !p.is_empty()).ok_or_else(|| fail("Master password is required"))?;
                Cipher::Master(MasterKey::generate(&password).map_err(fail)?)
            }
        };
        let store = LocalStore::create(&store_path(), cipher).map_err(fail)?;
        let config = Config::new(protection);
        config.save(&config_path()).map_err(fail)?;
        self.store = Some(store);
        self.config = Some(config);
        self.emit(Event::Folders(vec![]));
        self.emit(Event::Connections(vec![]));
        Ok(())
    }

    fn unlock(&mut self, master_password: Option<String>, passphrase: Option<String>) -> Res {
        if self.store.is_none() {
            if let Err(e) = self.open_store(master_password.as_deref()) {
                if let Some(event) = self.need_unlock() {
                    self.emit(event); // wrong password: ask again for both secrets
                }
                return Err(fail(e));
            }
        }
        // One listing at the end: an earlier one would take the UI off the unlock screen before Passbolt answers.
        // The HTTP timeouts bound the wait; with DPAPI the local list was already sent at start.
        let passbolt = match passphrase {
            Some(pw) if self.passbolt_configured() && (self.passphrase.is_none() || self.session.is_none()) => self.passbolt_start(&pw),
            _ => Ok(()),
        };
        self.send_connections(); // local connections are usable even if Passbolt failed
        if passbolt.is_err() && self.passphrase.is_none() {
            if let Some(event) = self.need_unlock() {
                self.emit(event); // wrong passphrase: ask again
            }
        }
        passbolt
    }

    /// Checks the passphrase offline and keeps it (a network failure must stay retryable with `Refresh`),
    /// then connects unless a session already exists.
    fn passbolt_start(&mut self, pw: &str) -> Res {
        let key = match self.key.take() {
            Some(key) => key,
            None => load_key()?,
        };
        self.key = Some(key.clone());
        let password = Password::from(pw);
        if !check_passphrase(&key, &password) {
            return Err(fail("Wrong Passbolt passphrase"));
        }
        self.passphrase = Some(password);
        if self.session.is_some() {
            return self.passbolt_list(); // after `Lock` the cached list was cleared
        }
        self.passbolt_connect()
    }

    /// Pins the server key, sets the MFA cookie, logs in and lists the resources. An MFA challenge keeps the
    /// session for the following `Mfa` command; any other failure drops it (the passphrase stays).
    fn passbolt_connect(&mut self) -> Res {
        let cfg = self.config.as_ref().and_then(|c| c.passbolt.clone()).ok_or_else(|| fail("Passbolt is not configured"))?;
        let key = self.key.clone().ok_or_else(|| fail("Passbolt key not loaded"))?;
        let session = Session::new(&cfg.url, key)?;
        if session.server_fingerprint()? != cfg.server_fingerprint {
            return Err(fail("The Passbolt server key has changed: refusing to connect"));
        }
        if let Ok(Some(cookie)) = load_secret("mfa.bin") {
            session.set_mfa_cookie(&String::from_utf8_lossy(&cookie));
        }
        self.session = Some(session);
        let result = self.passbolt_login();
        if matches!(result, Err(PbError::Fail(_))) {
            self.session = None;
        }
        result
    }

    fn passbolt_login(&mut self) -> Res {
        let (Some(session), Some(pw)) = (self.session.as_mut(), self.passphrase.as_ref()) else { return Err(fail("Passbolt is locked")) };
        session.login(pw)?;
        self.passbolt_conns = session.list(pw)?;
        Ok(())
    }

    fn passbolt_list(&mut self) -> Res {
        let (Some(session), Some(pw)) = (self.session.as_mut(), self.passphrase.as_ref()) else { return Err(fail("Passbolt is locked")) };
        self.passbolt_conns = session.list(pw)?;
        Ok(())
    }

    fn mfa(&mut self, code: &str) -> Res {
        let Some(session) = self.session.as_mut() else { return Err(fail("Passbolt is locked")) };
        session.verify_totp(code.trim())?;
        let cookie = session.mfa_cookie();
        if let Some(cookie) = cookie {
            if let Err(e) = save_secret("mfa.bin", cookie.as_bytes()) {
                self.emit(Event::Error(e.to_string())); // the TOTP was accepted: keep going
            }
        }
        let result = self.passbolt_list();
        self.send_connections();
        result
    }

    fn refresh(&mut self) -> Res {
        let result = if !self.passbolt_configured() {
            Ok(())
        } else if self.passphrase.is_none() {
            if let Some(event) = self.need_unlock() {
                self.emit(event);
            }
            Ok(())
        } else if self.session.is_none() {
            self.passbolt_connect()
        } else {
            self.passbolt_list()
        };
        self.send_connections();
        result
    }

    fn session_pid(&self, key: &str) -> Option<u32> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner).get(key).copied()
    }

    /// Remembers the session and waits for mstsc on its own thread to report when it closes.
    fn track(&self, key: String, mut child: Child) {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.insert(key.clone(), child.id());
        self.emit(open_keys(&sessions));
        let (sessions, tx) = (self.sessions.clone(), self.tx.clone());
        std::thread::spawn(move || {
            let _ = child.wait();
            let mut sessions = sessions.lock().unwrap_or_else(PoisonError::into_inner);
            sessions.remove(&key);
            let _ = tx.send(open_keys(&sessions));
        });
    }

    fn connect(&mut self, id: &str, source: Source) -> Res {
        if let Some(pid) = self.session_pid(&key(source, id)) {
            let msg = if rdp::focus(pid) { "Switched to the open session" } else { "The session is still starting" };
            self.emit(Event::Status(msg.into()));
            return Ok(());
        }
        let (rdp_options, ssh_options) = self.config.as_ref().map(|c| (c.rdp_options.clone(), c.ssh_options.clone())).ok_or_else(|| fail("Not set up"))?;
        let (conn, password) = self.credentials(id, source)?;
        let status = match conn.kind {
            Kind::Rdp => {
                if let Some(child) = launch(&conn.address, &conn.username, password.as_deref(), &rdp_options).map_err(fail)? {
                    self.track(conn.key(), child);
                }
                // The macOS client cannot be given the password: it is on the clipboard, to paste when asked.
                let copied = if cfg!(target_os = "macos") && password.is_some() { ", password copied for 30 s" } else { "" };
                format!("Connection started: {}{copied}", conn.name)
            }
            Kind::Ssh => {
                ssh::launch(&conn.name, &conn.address, &conn.username, password.as_deref(), &ssh_options).map_err(fail)?;
                format!("SSH session started: {}", conn.name)
            }
            Kind::Web => {
                web::open(&conn.address).map_err(fail)?;
                match password.as_deref() {
                    Some(p) => {
                        web::copy_secret(p).map_err(fail)?;
                        format!("Opened {}, password copied for 30 s", conn.name)
                    }
                    None => format!("Opened {}", conn.name),
                }
            }
            // Nothing to open: launching it copies its password, the one thing it is good for.
            Kind::Other => {
                web::copy_secret(&password.ok_or_else(|| fail("No password saved"))?).map_err(fail)?;
                format!("Password of {} copied for 30 s", conn.name)
            }
        };
        if let Some(store) = &self.store {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let _ = store.touch(&conn.key(), now); // the launch worked: a failed "recent" write is not worth an error
            self.send_connections();
        }
        self.emit(Event::Status(status));
        Ok(())
    }

    /// The connection and its saved password (if any), from the local store or Passbolt.
    fn credentials(&mut self, id: &str, source: Source) -> PbResult<(Connection, Option<String>)> {
        match source {
            Source::Local => {
                let store = self.store()?;
                let conn = store.list().map_err(fail)?.into_iter().find(|c| c.id == id).ok_or_else(|| fail("Connection not found"))?;
                Ok((conn, store.password(id).map_err(fail)?))
            }
            Source::Passbolt => {
                let conn = self.passbolt_conns.iter().find(|c| c.id == id).cloned().ok_or_else(|| fail("Connection not found"))?;
                let (Some(session), Some(pw)) = (self.session.as_mut(), self.passphrase.as_ref()) else { return Err(fail("Passbolt is locked")) };
                Ok((conn, session.password(id, pw)?))
            }
        }
    }

    fn copy_password(&mut self, id: &str, source: Source) -> Res {
        let (_, password) = self.credentials(id, source)?;
        web::copy_secret(&password.ok_or_else(|| fail("No password saved"))?).map_err(fail)?;
        self.emit(Event::Status("Password copied for 30 s".into()));
        Ok(())
    }

    fn notes(&mut self, id: &str) -> Res {
        let (Some(session), Some(pw)) = (self.session.as_mut(), self.passphrase.as_ref()) else { return Err(fail("Passbolt is locked")) };
        let text = session.notes(id, pw)?;
        self.emit(Event::Notes { key: key(Source::Passbolt, id), text });
        Ok(())
    }

    fn connect_passbolt(&mut self, url: &str, key_path: &str, passphrase: &str) -> Res {
        let mut config = self.config.clone().ok_or_else(|| fail("Not set up"))?;
        let url = url.trim();
        if !url.starts_with("https://") {
            return Err(fail("Passbolt URL must start with https://"));
        }
        let armored = std::fs::read_to_string(key_path.trim()).map_err(|e| fail(format!("Cannot read the key file: {e}")))?;
        let key = read_key(&armored)?;
        if !check_passphrase(&key, &Password::from(passphrase)) {
            return Err(fail("Wrong Passbolt passphrase"));
        }
        let fingerprint = Session::new(url, key.clone())?.server_fingerprint()?;
        delete_secret("mfa.bin").map_err(fail)?; // never send an old server's "remember device" cookie to the new one
        save_secret("key.bin", armored.as_bytes()).map_err(fail)?;
        config.passbolt = Some(PassboltConfig { url: url.into(), server_fingerprint: fingerprint });
        config.save(&config_path()).map_err(fail)?;
        self.config = Some(config);
        self.key = Some(key);
        self.session = None;
        self.passphrase = None;
        self.passbolt_conns.clear();
        self.emit(Event::PassboltUrl(Some(url.into())));
        let result = self.passbolt_start(passphrase);
        self.send_connections();
        if !matches!(result, Err(PbError::Fail(_))) {
            self.emit(Event::Status("Passbolt connected. You can now delete the .asc file.".into()));
        }
        result
    }

    fn disconnect_passbolt(&mut self) -> Res {
        let mut config = self.config.clone().ok_or_else(|| fail("Not set up"))?;
        delete_secret("key.bin").map_err(fail)?;
        delete_secret("mfa.bin").map_err(fail)?;
        config.passbolt = None;
        config.save(&config_path()).map_err(fail)?;
        self.config = Some(config);
        self.key = None;
        self.session = None;
        self.passphrase = None;
        self.passbolt_conns.clear();
        self.emit(Event::PassboltUrl(None));
        self.send_connections();
        Ok(())
    }

    fn set_theme(&mut self, theme: ThemeChoice) -> Res {
        let mut config = self.config.clone().ok_or_else(|| fail("Not set up"))?;
        config.theme = theme;
        config.save(&config_path()).map_err(fail)?;
        self.config = Some(config);
        Ok(())
    }

    fn set_visible_kinds(&mut self, kinds: Vec<Kind>) -> Res {
        let mut config = self.config.clone().ok_or_else(|| fail("Not set up"))?;
        config.visible_kinds = kinds;
        config.save(&config_path()).map_err(fail)?;
        self.config = Some(config);
        Ok(())
    }

    fn set_panels(&mut self, panels: (bool, bool)) -> Res {
        let mut config = self.config.clone().ok_or_else(|| fail("Not set up"))?;
        config.panels = panels;
        config.save(&config_path()).map_err(fail)?;
        self.config = Some(config);
        Ok(())
    }

    /// Drops the master key (with the store) and the Passbolt passphrase; the session cookies stay.
    /// A DPAPI store holds no key, so it stays open.
    fn lock(&mut self) {
        if self.config.as_ref().is_some_and(|c| c.local_protection == Protection::Master) {
            self.store = None;
        }
        self.passphrase = None;
        self.passbolt_conns.clear();
        if self.store.is_some() {
            self.send_connections();
        }
        if let Some(event) = self.need_unlock() {
            self.emit(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Kind;

    fn conn(id: &str, source: Source, name: &str) -> Connection {
        Connection { id: id.into(), source, name: name.into(), address: "10.0.0.1".into(), username: "alice".into(), folder: String::new(), description: String::new(), kind: Kind::Rdp, last_used: None }
    }

    #[test]
    fn all_folders_adds_ancestors_sorted_case_insensitive() {
        let mut c = conn("1", Source::Local, "a");
        c.folder = "beta/Sub".into();
        let stored = vec!["Alpha/X/Y".to_string(), "alpha".to_string()];
        assert_eq!(all_folders(&stored, &[c]), ["Alpha", "alpha", "Alpha/X", "Alpha/X/Y", "beta", "beta/Sub"]);
    }

    #[test]
    fn decorate_applies_override_and_recent() {
        let mut v = vec![conn("1", Source::Passbolt, "a"), conn("1", Source::Local, "b")];
        let lib = Library { passbolt_folders: HashMap::from([("1".into(), "X".into())]), recent: HashMap::from([("l:1".into(), 7)]), ..Library::default() };
        decorate(&mut v, &lib);
        assert_eq!((v[0].folder.as_str(), v[0].last_used), ("X", None));
        assert_eq!((v[1].folder.as_str(), v[1].last_used), ("", Some(7)));
    }

    #[test]
    fn merge_sorts_case_insensitively_across_sources() {
        let local = vec![conn("1", Source::Local, "beta"), conn("2", Source::Local, "Delta")];
        let passbolt = [conn("3", Source::Passbolt, "Alpha"), conn("4", Source::Passbolt, "charlie")];
        let names: Vec<_> = merge(local, &passbolt).into_iter().map(|c| c.name).collect();
        assert_eq!(names, ["Alpha", "beta", "charlie", "Delta"]);
    }
}
