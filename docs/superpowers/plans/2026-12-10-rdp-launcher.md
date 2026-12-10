# RDP Launcher Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Lanciatore RDP open source per Windows in Rust: connessioni locali (DPAPI o master password) e, facoltativamente, da Passbolt; ricerca e avvio di `mstsc` già autenticato.

**Architecture:** Finestra `eframe`/`egui` sul thread principale; un thread di lavoro possiede segreti in memoria, sessione Passbolt e archivio locale, e parla con la UI via `std::sync::mpsc` (`Cmd` → worker, `Event` → UI). Il codice Passbolt viene dal programma di prova già verificato.

**Tech Stack:** Rust 1.99 (edition 2024), `eframe`, `pgp` 0.22, `reqwest` 0.13 (`blocking`, `json`, `cookies`), `serde` + `serde_json` + `toml`, `urlencoding`, `argon2`, `chacha20poly1305`, `rand`, `windows` (DPAPI, WTS).

**Spec:** `docs/2026-12-10-rdp-launcher-design.md` (revisione 2).

**Codice di riferimento verificato:** `passbolt-test/src/main.rs` e `test-rdp.ps1` nella cartella della sessione; il Task 1 li copia in `reference/` (fuori dal repository pubblico: `reference/` va in `.gitignore`).

## Global Constraints

- Windows 10/11. Progetto in `C:\Repositories\rdp-launcher` (percorsi lunghi rompono il linker MSVC).
- Testi della UI, identificatori, commenti e README in **inglese**.
- Mai password, passphrase, master password, chiave privata, token o cookie in chiaro: né su disco, né in stdout/stderr, né nella UI, né nei messaggi di errore.
- Nessun dato reale di persone o aziende in codice, test, documenti o commit: esempi solo con `example.com`, `10.0.0.x`, `alice`.
- Dati in `%APPDATA%\rdp-launcher\`: `config.toml` (in chiaro), `connections.bin`, `key.bin`, `mfa.bin`.
- Passbolt è sempre facoltativo: ogni errore Passbolt lascia utilizzabili le connessioni locali.
- `#![windows_subsystem = "windows"]` in `main.rs`.
- Commit a ogni task, senza righe `Co-Authored-By`. Mai `git push`.

## Review Focus

1. Sessione Passbolt scaduta dopo ore di app aperta → "Refresh" o "Connect" rifanno il login da soli; se serve MFA compare la schermata del codice. (Task 5: `Session` ritenta una volta su 401; verifica manuale nel Task 8.)
2. Indirizzi scritti a mano: `RDP://Host`, `rdp://host:3390/`, spazi attorno → host e porta corretti; nelle connessioni locali un indirizzo con spazi è rifiutato. (Task 4: `parse_rdp_uri_cases`; Task 3: `validate_rejects_bad_fields`.)
3. Username o password vuoti → righe omesse nel `.rdp`, mstsc chiede ciò che manca. (Task 4: `build_rdp_omits_missing_username_and_password`.)
4. Password con caratteri non ASCII o speciali (`è`, `;`, `"`, spazi) → identiche dopo DPAPI, master password e archivio locale. (Task 2: `password_blob_roundtrips_unicode`, `seal_open_roundtrip`; Task 3: `store_roundtrip_*`.)
5. Passbolt irraggiungibile, passphrase Passbolt errata o master password errata → messaggio chiaro, nessun crash; con Passbolt in errore le connessioni locali restano in elenco. (Task 3: `open_with_wrong_master_password_fails`; Task 7 come `Event::Error`; verifica manuale nel Task 8.)

---

### Task 1: Progetto, configurazione, licenza e CI

**Files:**
- Create in `C:\Repositories\rdp-launcher\`: `git init`, `Cargo.toml`, `.gitignore` (`/target`, `/reference`), `LICENSE-MIT`, `LICENSE-APACHE` (testi standard), `.github/workflows/ci.yml`, `src/main.rs`, `src/config.rs`
- Move: `docs/2026-12-10-rdp-launcher-design.md` e `docs/superpowers/plans/2026-12-10-rdp-launcher.md` dalla cartella della sessione a `docs/` (stessa struttura)
- Copy: `passbolt-test/src/main.rs` → `reference/passbolt_spike.rs`, `test-rdp.ps1` → `reference/test-rdp.ps1`

**Interfaces:**
- Produces:
  - `pub type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>` in `main.rs`
  - `pub fn data_dir() -> PathBuf` → `%APPDATA%\rdp-launcher`, creata se manca
  - `#[serde(rename_all = "lowercase")] pub enum Protection { Dpapi, Master }` (`Serialize, Deserialize, Clone, Copy, Debug, PartialEq`)
  - `pub struct PassboltConfig { pub url: String, pub server_fingerprint: String }`
  - `pub struct Config { pub local_protection: Protection, pub rdp_options: Vec<String>, pub passbolt: Option<PassboltConfig> }`
  - `impl Config { pub fn new(p: Protection) -> Config; pub fn load(path: &Path) -> std::io::Result<Option<Config>>; pub fn save(&self, path: &Path) -> std::io::Result<()> }`
- `Cargo.toml`: `license = "MIT OR Apache-2.0"`, `description`, `repository` vuoto da completare dall'autore.
- `ci.yml`: su `push` e `pull_request`, `runs-on: windows-latest`, passi `cargo test` e `cargo build --release`.

- [ ] **Step 1:** Crea la struttura, `cargo init --name rdp-launcher`, aggiungi le dipendenze del Tech Stack (`windows` con feature `Win32_Foundation`, `Win32_Security_Cryptography`, `Win32_System_RemoteDesktop`; `serde` con `derive`).
- [ ] **Step 2: Test che falliscono** in `src/config.rs`:

```rust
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
fn missing_config_file_is_none() {
    assert_eq!(Config::load(Path::new("Z:/does/not/exist.toml")).unwrap(), None);
}
```

- [ ] **Step 3:** `cargo test config` → FAIL (non compila).
- [ ] **Step 4:** Implementa `config.rs`; `main.rs` con `mod config;` e `fn main() {}`.
- [ ] **Step 5:** `cargo test config` → 3 passed.
- [ ] **Step 6:** `git status`: `reference/` non compare.
- [ ] **Step 7: Commit** `feat: project scaffold, config, licenses and CI`

---

### Task 2: Cifratura (`vault.rs`)

**Files:**
- Create: `src/vault.rs`

**Interfaces:**
- Consumes: `data_dir()` (T1)
- Produces:
  - `pub fn protect(data: &[u8]) -> R<Vec<u8>>` / `pub fn unprotect(blob: &[u8]) -> R<Vec<u8>>` → DPAPI utente corrente, nessuna entropia, output liberato con `LocalFree`
  - `pub fn rdp_password_blob(password: &str) -> R<String>` → UTF-16LE senza terminatore, `protect`, esadecimale minuscolo
  - `pub struct MasterKey { key: [u8; 32], salt: [u8; 16] }` con `impl MasterKey { pub fn derive(password: &str, salt: [u8; 16]) -> R<MasterKey>; pub fn generate(password: &str) -> R<MasterKey> }` → argon2id con `Argon2::default()`; `generate` usa un salt casuale (`rand`)
  - `pub fn seal(key: &MasterKey, plaintext: &[u8]) -> R<Vec<u8>>` → `b"RLV1"` + salt + nonce casuale 24 byte + testo cifrato XChaCha20-Poly1305
  - `pub fn read_salt(blob: &[u8]) -> R<[u8; 16]>` → errore `"Not a valid encrypted file"` se manca il prefisso `RLV1` o il file è troppo corto
  - `pub fn open(key: &MasterKey, blob: &[u8]) -> R<Vec<u8>>` → errore `"Wrong master password"` se l'autenticazione fallisce
  - `pub fn write_atomic(path: &Path, data: &[u8]) -> R<()>` → scrive `path` + `.tmp`, poi `std::fs::rename`
  - `pub fn save_secret(name: &str, data: &[u8]) -> R<()>` / `pub fn load_secret(name: &str) -> R<Option<Vec<u8>>>` / `pub fn delete_secret(name: &str) -> R<()>` → file `data_dir()/name` cifrato con `protect`

- [ ] **Step 1: Test che falliscono:**

```rust
#[test]
fn protect_roundtrips() { assert_eq!(unprotect(&protect(b"secret").unwrap()).unwrap(), b"secret"); }

#[test]
fn password_blob_has_dpapi_header() { assert!(rdp_password_blob("x").unwrap().starts_with("01000000d08c9ddf")); }

#[test]
fn password_blob_roundtrips_unicode() {
    let pw = "pàss; \"è\" 1";
    let hex = rdp_password_blob(pw).unwrap();
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let utf16: Vec<u16> = unprotect(&bytes).unwrap().chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    assert_eq!(String::from_utf16(&utf16).unwrap(), pw);
}

#[test]
fn seal_open_roundtrip() {
    let key = MasterKey::generate("pàss; \"è\"").unwrap();
    let blob = seal(&key, b"data").unwrap();
    let again = MasterKey::derive("pàss; \"è\"", read_salt(&blob).unwrap()).unwrap();
    assert_eq!(open(&again, &blob).unwrap(), b"data");
}

#[test]
fn open_with_wrong_password_fails() {
    let blob = seal(&MasterKey::generate("right").unwrap(), b"data").unwrap();
    let wrong = MasterKey::derive("wrong", read_salt(&blob).unwrap()).unwrap();
    assert_eq!(open(&wrong, &blob).unwrap_err().to_string(), "Wrong master password");
}
```

- [ ] **Step 2:** `cargo test vault` → FAIL.
- [ ] **Step 3:** Implementa `vault.rs`.
- [ ] **Step 4:** `cargo test vault` → 5 passed.
- [ ] **Step 5: Commit** `feat: DPAPI and master password encryption`

---

### Task 3: Modello connessioni e archivio locale (`connection.rs`, `local.rs`)

**Files:**
- Create: `src/connection.rs`, `src/local.rs`

**Interfaces:**
- Consumes: `vault::{protect, unprotect, MasterKey, seal, open, read_salt, write_atomic}` (T2)
- Produces:
  - `connection.rs`: `#[derive(Clone, Copy, Debug, PartialEq)] pub enum Source { Local, Passbolt }`; `#[derive(Clone, Debug, PartialEq)] pub struct Connection { pub id: String, pub source: Source, pub name: String, pub address: String, pub username: String }`
  - `local.rs`:
    - `pub enum Cipher { Dpapi, Master(MasterKey) }`
    - `pub fn validate(name: &str, address: &str) -> Result<(), String>` → messaggi esatti: `"Name is required"`, `"Address is required"`, `"Address must not contain spaces"` (controlli dopo `trim`)
    - `pub struct LocalStore { path: PathBuf, cipher: Cipher }` **senza dati in memoria**: ogni operazione legge, decifra, modifica e riscrive il file (`write_atomic`); il JSON interno è `Vec<{id, name, address, username, password}>`, password vuota = nessuna
    - `impl LocalStore`:
      - `pub fn create(path: &Path, cipher: Cipher) -> R<LocalStore>` → scrive un elenco vuoto (fissa il salt della master password)
      - `pub fn open(path: &Path, cipher: Cipher) -> R<LocalStore>` → verifica che il file si decifri (errore `"Wrong master password"` dal vault)
      - `pub fn salt(path: &Path) -> R<[u8; 16]>` → per derivare la `MasterKey` allo sblocco
      - `pub fn list(&self) -> R<Vec<Connection>>` (`Source::Local`, nessuna password)
      - `pub fn password(&self, id: &str) -> R<Option<String>>`
      - `pub fn add(&self, name: &str, address: &str, username: &str, password: &str) -> R<String>` → `validate`, id casuale esadecimale di 16 caratteri, restituisce l'id
      - `pub fn update(&self, id: &str, name: &str, address: &str, username: &str, password: Option<&str>) -> R<()>` → `None` lascia la password, `Some("")` la rimuove
      - `pub fn delete(&self, id: &str) -> R<()>`

- [ ] **Step 1: Test che falliscono** in `src/local.rs` (file temporanei in `std::env::temp_dir()`, nomi unici per test):

```rust
#[test]
fn validate_rejects_bad_fields() {
    assert_eq!(validate(" ", "10.0.0.1"), Err("Name is required".into()));
    assert_eq!(validate("A", ""), Err("Address is required".into()));
    assert_eq!(validate("A", "10.0.0.1 x"), Err("Address must not contain spaces".into()));
    assert_eq!(validate("A", "host.example.com:3390"), Ok(()));
}

fn exercise(store: &LocalStore) {
    let id = store.add("Server A", "10.0.0.5", "alice", "pàss; \"è\"").unwrap();
    assert_eq!(store.list().unwrap()[0].address, "10.0.0.5");
    assert_eq!(store.password(&id).unwrap().as_deref(), Some("pàss; \"è\""));
    store.update(&id, "Server B", "10.0.0.6", "alice", None).unwrap();
    assert_eq!(store.password(&id).unwrap().as_deref(), Some("pàss; \"è\""));
    store.update(&id, "Server B", "10.0.0.6", "alice", Some("")).unwrap();
    assert_eq!(store.password(&id).unwrap(), None);
    store.delete(&id).unwrap();
    assert!(store.list().unwrap().is_empty());
}

#[test]
fn store_roundtrip_dpapi() { exercise(&LocalStore::create(&tmp("dpapi"), Cipher::Dpapi).unwrap()); }

#[test]
fn store_roundtrip_master() {
    let path = tmp("master");
    LocalStore::create(&path, Cipher::Master(MasterKey::generate("m").unwrap())).unwrap();
    let key = MasterKey::derive("m", LocalStore::salt(&path).unwrap()).unwrap();
    exercise(&LocalStore::open(&path, Cipher::Master(key)).unwrap());
}

#[test]
fn open_with_wrong_master_password_fails() {
    let path = tmp("wrong");
    LocalStore::create(&path, Cipher::Master(MasterKey::generate("m").unwrap())).unwrap();
    let wrong = MasterKey::derive("x", LocalStore::salt(&path).unwrap()).unwrap();
    assert_eq!(LocalStore::open(&path, Cipher::Master(wrong)).err().unwrap().to_string(), "Wrong master password");
}
```

- [ ] **Step 2:** `cargo test local` → FAIL.
- [ ] **Step 3:** Implementa `connection.rs` e `local.rs`.
- [ ] **Step 4:** `cargo test local` → 4 passed.
- [ ] **Step 5: Commit** `feat: local connection store`

---

### Task 4: File `.rdp` e avvio di mstsc (`rdp.rs`)

**Files:**
- Create: `src/rdp.rs`

**Interfaces:**
- Consumes: `vault::rdp_password_blob` (T2)
- Produces:
  - `pub fn parse_rdp_uri(uri: &str) -> Option<String>` → `"host"` o `"host:port"`; `None` se lo schema non è `rdp` (case-insensitive) o l'host è vuoto; toglie spazi e `/` finali
  - `pub fn build_rdp_file(address: &str, username: &str, password_blob: Option<&str>, options: &[String]) -> String` → righe con `\r\n`, nell'ordine: `full address:s:{address}`, `username:s:{username}` (se non vuoto), `password 51:b:{blob}` e `prompt for credentials:i:0` (solo con blob), poi `options`
  - `pub fn launch(address: &str, username: &str, password: Option<&str>, options: &[String]) -> R<()>` → file `%TEMP%\rdp-launcher-{id casuale}.rdp` in **UTF-16LE con BOM**, `mstsc "<file>"`, cancellazione dopo 10 secondi in un thread

- [ ] **Step 1: Test che falliscono:**

```rust
#[test]
fn parse_rdp_uri_cases() {
    assert_eq!(parse_rdp_uri("rdp://10.0.0.3"), Some("10.0.0.3".into()));
    assert_eq!(parse_rdp_uri(" RDP://Host:3390/ "), Some("Host:3390".into()));
    assert_eq!(parse_rdp_uri("https://host"), None);
    assert_eq!(parse_rdp_uri("rdp://"), None);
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
```

- [ ] **Step 2:** `cargo test rdp` → FAIL.
- [ ] **Step 3:** Implementa `rdp.rs`.
- [ ] **Step 4:** `cargo test rdp` → 3 passed.
- [ ] **Step 5: Commit** `feat: rdp file generation and mstsc launch`

---

### Task 5: Client Passbolt (`passbolt.rs`)

**Files:**
- Create: `src/passbolt.rs` (dal riferimento `reference/passbolt_spike.rs`)

**Interfaces:**
- Consumes: `rdp::parse_rdp_uri` (T4), `connection::{Connection, Source}` (T3)
- Produces:
  - `pub enum PbError { MfaRequired, Fail(String) }` con `Display` e `impl<E: std::error::Error> From<E>` → `Fail`; `pub type PbResult<T> = Result<T, PbError>`
  - `pub fn decode_token_header(raw: &str) -> String`
  - `pub fn to_connection(id: &str, meta: &serde_json::Value) -> Option<Connection>` → `name`, `username`, `uris` (array) o `uri` (stringa); `Source::Passbolt`
  - `pub fn read_key(armored: &str) -> PbResult<SignedSecretKey>`; `pub fn check_passphrase(key: &SignedSecretKey, pw: &Password) -> bool` → sblocco della chiave primaria con rPGP, senza rete
  - `pub struct Session`, `impl Session`:
    - `pub fn new(base_url: &str, key: SignedSecretKey) -> PbResult<Session>` (cookie jar `reqwest::cookie::Jar` in `Arc`)
    - `pub fn server_fingerprint(&self) -> PbResult<String>` → `GET /auth/verify.json`, `body.fingerprint` (verifica il nome reale sul server e adegua)
    - `pub fn login(&mut self, pw: &Password) -> PbResult<()>` → GPGAuth fasi 1-2, poi `GET /users/me.json`; 403 MFA → `Err(MfaRequired)`
    - `pub fn verify_totp(&mut self, code: &str) -> PbResult<()>` → `{"totp": code, "remember": 1}`, header `X-CSRF-Token` dal cookie `csrfToken`
    - `pub fn mfa_cookie(&self) -> Option<String>` (cookie `passbolt_mfa`; se il server usa un altro nome, adegua e commenta) / `pub fn set_mfa_cookie(&self, value: &str)`
    - `pub fn list_rdp(&mut self, pw: &Password) -> PbResult<Vec<Connection>>` → `GET /resources.json` + `to_connection`; ramo `metadata` cifrato dal riferimento con commento `// untested`
    - `pub fn password(&mut self, id: &str, pw: &Password) -> PbResult<Option<String>>` → JSON con `password` o stringa nuda; vuota → `None`
    - GET autenticati: su 401 rifà `login(pw)` una volta e ripete
  - Messaggi d'errore: stato HTTP e `header.message`, mai contenuti dei segreti

- [ ] **Step 1: Test che falliscono:**

```rust
#[test]
fn decodes_php_urlencoded_armor() { /* test del riferimento */ }

#[test]
fn to_connection_v4_and_v5_shapes() {
    let v4 = json!({"name": "Server A", "username": "alice", "uri": "rdp://10.0.0.3"});
    assert_eq!(to_connection("1", &v4), Some(Connection { id: "1".into(), source: Source::Passbolt, name: "Server A".into(), address: "10.0.0.3".into(), username: "alice".into() }));
    let v5 = json!({"name": "SQL", "uris": ["https://x.example.com", "RDP://sql:3390"]});
    let c = to_connection("2", &v5).unwrap();
    assert_eq!((c.address.as_str(), c.username.as_str()), ("sql:3390", ""));
    assert_eq!(to_connection("3", &json!({"name": "Web", "uri": "https://web.example.com"})), None);
}
```

- [ ] **Step 2:** `cargo test passbolt` → FAIL.
- [ ] **Step 3:** Implementa `passbolt.rs` portando il riferimento nelle firme sopra.
- [ ] **Step 4:** `cargo test passbolt` → 2 passed.
- [ ] **Step 5: Commit** `feat: Passbolt client (GPGAuth, MFA, rdp resources, secrets)`

---

### Task 6: Blocco di Windows (`lock.rs`)

**Files:**
- Create: `src/lock.rs`

**Interfaces:**
- Produces: `pub fn is_session_locked() -> bool` → `WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx)`, `SessionFlags == WTS_SESSIONSTATE_LOCK` (0); errore API → `false`; `WTSFreeMemory`

- [ ] **Step 1: Test che fallisce:** `#[test] fn session_is_unlocked_while_running_tests() { assert!(!is_session_locked()); }`
- [ ] **Step 2:** `cargo test lock` → FAIL.
- [ ] **Step 3:** Implementa `lock.rs`.
- [ ] **Step 4:** `cargo test lock` → 1 passed.
- [ ] **Step 5:** Verifica manuale con un test `#[ignore]` che stampa `is_session_locked()` ogni secondo per 15 secondi: `cargo test lock -- --ignored --nocapture`, `Win+L`, rientro → `true` poi `false`.
- [ ] **Step 6: Commit** `feat: detect Windows session lock`

---

### Task 7: Thread di lavoro (`worker.rs`)

**Files:**
- Create: `src/worker.rs`

**Interfaces:**
- Consumes: T1 `Config`, `Protection`, `PassboltConfig`, `data_dir`; T2 `MasterKey`, `save_secret`, `load_secret`, `delete_secret`; T3 `LocalStore`, `Cipher`, `Connection`, `Source`; T4 `launch`; T5 `Session`, `PbError`, `read_key`, `check_passphrase`
- Produces:
  - `pub enum Cmd { Setup { protection: Protection, master_password: Option<String> }, Unlock { master_password: Option<String>, passbolt_passphrase: Option<String> }, Mfa { code: String }, Refresh, Connect { id: String, source: Source }, AddLocal { name: String, address: String, username: String, password: String }, UpdateLocal { id: String, name: String, address: String, username: String, password: Option<String> }, DeleteLocal { id: String }, ConnectPassbolt { url: String, key_path: String, passphrase: String }, DisconnectPassbolt, Lock }`
  - `pub enum Event { NeedSetup, NeedUnlock { master: bool, passbolt: bool }, NeedMfa, Connections(Vec<Connection>), PassboltUrl(Option<String>), Status(String), Error(String) }`
  - `pub fn spawn() -> (Sender<Cmd>, Receiver<Event>)`

Comportamento (stato: `Option<Config>`, `Option<LocalStore>`, `Option<SignedSecretKey>`, `Option<Session>`, `Option<Password>`, ultimo elenco Passbolt):
- **Avvio:** senza `config.toml` → `NeedSetup`. Altrimenti `PassboltUrl(...)`, poi `NeedUnlock { master, passbolt }` se almeno uno è vero; se nessuno, apri lo store DPAPI e invia `Connections`.
- **Setup:** `Master` richiede `master_password` non vuota; crea `connections.bin` con `LocalStore::create`, salva `Config::new`, invia `Connections(vec![])`.
- **Unlock:** prima il locale (`MasterKey::derive` con `LocalStore::salt`; errore → `Error`, resta in `NeedUnlock`). Poi Passbolt, se configurato: `check_passphrase` (falso → `Error("Wrong Passbolt passphrase")`); se la sessione esiste già tieni la passphrase; altrimenti crea la sessione, confronta `server_fingerprint` (diverso → `Error("The Passbolt server key has changed: refusing to connect")`), `set_mfa_cookie` da `mfa.bin` se presente, `login`, `list_rdp`. Gli errori Passbolt diventano `Error` ma si invia comunque `Connections` con le locali.
- **Connections** è sempre locali + Passbolt, ordinate per `name` senza distinzione maiuscole.
- **MfaRequired** → `NeedMfa`. **Mfa** → `verify_totp`, salva `mfa.bin` se `mfa_cookie()` c'è, `list_rdp`, `Connections`.
- **Refresh** → ricarica Passbolt e locali, `Connections`.
- **Connect** → password dalla fonte giusta, `launch` con `config.rdp_options`, `Status("Connection started: {name}")`.
- **AddLocal / UpdateLocal / DeleteLocal** → metodo dello store, `Connections`, `Status("Saved")` o `Status("Deleted")`; errori di validazione → `Error(messaggio)`.
- **ConnectPassbolt** → legge il `.asc`, `read_key`, `check_passphrase`, `server_fingerprint`, salva `key.bin` e `config.passbolt`, poi come la parte Passbolt di Unlock; `PassboltUrl(Some(url))`; `Status("Passbolt connected. You can now delete the .asc file.")`.
- **DisconnectPassbolt** → `delete_secret("key.bin")` e `("mfa.bin")`, `config.passbolt = None`, sessione e passphrase scartate, `PassboltUrl(None)`, `Connections` solo locali.
- **Lock** → scarta `MasterKey` (store) e passphrase Passbolt, tiene la sessione; `NeedUnlock` se qualcosa va sbloccato, altrimenti niente.

- [ ] **Step 1:** Implementa `worker.rs` (I/O: coperto dai test dei moduli e dalla verifica manuale del Task 8).
- [ ] **Step 2:** `cargo build` senza errori né warning; `cargo test` → tutti i precedenti passano.
- [ ] **Step 3: Commit** `feat: background worker`

---

### Task 8: Interfaccia, README e verifica completa

**Files:**
- Create: `src/ui.rs`, `README.md`
- Modify: `src/main.rs`

**Interfaces:**
- Consumes: T7 `spawn`, `Cmd`, `Event`; T6 `is_session_locked`; T3 `Connection`, `Source`, `validate`
- Produces: `pub fn filter<'a>(conns: &'a [Connection], query: &str) -> Vec<&'a Connection>` (sottostringa senza maiuscole su `name`, `address`, `username`; vuota → tutte); `pub struct App` che implementa `eframe::App`

Schermate (titolo "RDP Launcher", circa 520×560), testi esatti:
- **Welcome:** "Protect local connections with:" → opzioni "Windows account (DPAPI)" e "Master password"; con la seconda, campi "Master password" e "Confirm" (devono coincidere) e l'avviso "If you forget it, local connections cannot be recovered."; pulsante "Continue".
- **Unlock:** campi presenti solo se servono, "Master password" e "Passbolt passphrase"; pulsante "Unlock" (anche Invio).
- **Mfa:** "Authentication code" con focus, pulsante "Verify" (anche Invio).
- **List:** ricerca con focus; righe con nome, indirizzo, fonte (`Local`/`Passbolt`); frecce, Invio e doppio clic connettono; pulsanti "Add" (`Ctrl+N`), "Edit" e "Delete" (solo righe locali; Delete chiede "Delete {name}?"), "Refresh" (`F5`), "Settings"; elenco vuoto → "No connections yet. Add one, or connect Passbolt in Settings."
- **Editor:** "Name", "Address", "Username", "Password" (mascherata; in modifica placeholder "Leave empty to keep the current password" e casella "Clear password"); `validate` prima dell'invio, errore sotto il modulo; "Save" / "Cancel".
- **Settings:** senza Passbolt: "URL", "Private key file (.asc)", "Passphrase", "Connect Passbolt"; con Passbolt: "Connected to {url}" e "Disconnect Passbolt" (con conferma). Nota: "RDP options can be changed in config.toml (see README)." Pulsante "Back".
- Riga di stato per `Status` ed `Error`; "Working…" e pulsanti disabilitati mentre un comando è in corso; campi segreti svuotati subito dopo l'invio.
- Ogni frame `try_recv` degli eventi; ogni 2 secondi `is_session_locked()` → `Cmd::Lock` una volta per blocco; `ctx.request_repaint_after(Duration::from_secs(2))`.

README (inglese): cosa fa, screenshot facoltativo, build (`cargo build --release`), primo avvio e due modi di protezione, connessioni locali, Passbolt (risorse con URI `rdp://host[:port]`, chiave privata `.asc`, MFA TOTP), `config.toml` con `rdp_options`, modello di sicurezza (cosa è cifrato e come, file `.rdp` temporaneo cancellato dopo 10 s, blocco su `Win+L`), licenza.

- [ ] **Step 1: Test che fallisce** in `src/ui.rs`:

```rust
#[test]
fn filter_matches_name_address_username_case_insensitive() {
    let c = |n: &str, a: &str, u: &str| Connection { id: n.into(), source: Source::Local, name: n.into(), address: a.into(), username: u.into() };
    let all = vec![c("Server A", "10.0.0.3", "alice"), c("Other", "srv2", "admin")];
    assert_eq!(filter(&all, "SERVER").len(), 1);
    assert_eq!(filter(&all, "0.0.3").len(), 1);
    assert_eq!(filter(&all, "admin")[0].name, "Other");
    assert_eq!(filter(&all, "").len(), 2);
}
```

- [ ] **Step 2:** `cargo test ui` → FAIL.
- [ ] **Step 3:** Implementa `ui.rs`, `main.rs` (`eframe::run_native`) e `README.md`.
- [ ] **Step 4:** `cargo test` → tutti passati; `cargo build --release` → nessun warning.
- [ ] **Step 5:** Chiedi all'utente le parole da cercare (nome dell'azienda, domini, IP interni, nomi di server) e lancia `git grep -i -E "<parole>"` su tutto il repository e `git log -p | grep -i -E "<parole>"` sulla storia → nessun risultato. Le parole non vanno scritte in nessun file del repository.
- [ ] **Step 6: Verifica manuale con l'utente** (passphrase, password e codici li digita l'utente, mai l'agente):
  1. Rinomina `%APPDATA%\rdp-launcher` se esiste; avvia → Welcome; scegli DPAPI → elenco vuoto.
  2. Aggiungi una connessione locale verso un server di test con utente e password → Invio → consenso mstsc → accesso senza richiesta password; dopo 10 s nessun `rdp-launcher-*.rdp` in `%TEMP%`, `cmdkey /list` senza `TERMSRV`.
  3. Modifica (password vuota = invariata, poi "Clear password" → mstsc chiede la password), elimina con conferma.
  4. Settings → Connect Passbolt (URL, `.asc`, passphrase) → codice MFA → compaiono le risorse `rdp://` con fonte `Passbolt`; connettine una.
  5. Chiudi e riapri → Unlock con la sola passphrase Passbolt → niente codice MFA (verifica "remember"; se lo chiede, annotalo).
  6. Passphrase Passbolt sbagliata → "Wrong Passbolt passphrase" e connessioni locali visibili. Con il server irraggiungibile (URL modificato in `config.toml`) → errore chiaro, locali utilizzabili.
  7. `Win+L` e rientro → Unlock; dopo lo sblocco, nessun codice MFA.
  8. Lascia l'app aperta oltre la scadenza della sessione Passbolt → "Refresh" funziona.
  9. Disconnect Passbolt → spariscono le risorse Passbolt, `key.bin` e `mfa.bin` cancellati.
  10. Ripeti il punto 1 con "Master password": riavvio → richiesta della master password; password sbagliata → "Wrong master password".
  11. `config.toml` senza segreti; `connections.bin`, `key.bin`, `mfa.bin` non leggibili come testo.
- [ ] **Step 7: Commit** `feat: egui interface and README`
