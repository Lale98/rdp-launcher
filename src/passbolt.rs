// Passbolt client: GPGAuth login, TOTP MFA, rdp/ssh/http(s) resources, secret decryption.
// Ported from the spike verified against a real Passbolt 5.18 server.
// Never put passwords, passphrases, tokens, cookies or secret plaintext in errors or output.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use pgp::composed::{Deserializable, Message, SignedSecretKey};
use pgp::types::{KeyDetails, Password, SecretParams};
use reqwest::blocking::{Client, Response};
use reqwest::cookie::{CookieStore, Jar};
use reqwest::Url;
use serde_json::{json, Value};

use crate::connection::{parse_uri, Connection, Kind, Source};

/// Not an `std::error::Error` on purpose: it would conflict with the blanket `From<E: Error>` below.
pub enum PbError {
    MfaRequired,
    Fail(String),
}

pub type PbResult<T> = Result<T, PbError>;

impl fmt::Display for PbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PbError::MfaRequired => f.write_str("Passbolt requires MFA verification"),
            PbError::Fail(msg) => f.write_str(msg),
        }
    }
}

impl fmt::Debug for PbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<E: std::error::Error> From<E> for PbError {
    fn from(e: E) -> Self {
        PbError::Fail(e.to_string())
    }
}

fn fail<T>(msg: &str) -> PbResult<T> {
    Err(PbError::Fail(msg.into()))
}

/// PHP urlencode: '+' stands for space, then %XX; the server also writes "\ " in place of spaces.
pub fn decode_token_header(raw: &str) -> String {
    let plus_decoded = raw.replace('+', " ");
    match urlencoding::decode(&plus_decoded) {
        Ok(s) => s.replace("\\ ", " "),
        Err(_) => plus_decoded.replace("\\ ", " "),
    }
}

/// Builds a connection from decrypted (v5) or plain (v4) resource metadata. Without a usable URI it is
/// `Kind::Other`, with its first URI as the address. With several URIs the kind wins in the order
/// rdp > ssh > web. A user embedded in an ssh URI fills in `username` only when the resource has none.
pub fn to_connection(id: &str, meta: &Value) -> Connection {
    let uris: Vec<&str> = match meta.get("uris").and_then(Value::as_array) {
        Some(list) => list.iter().filter_map(Value::as_str).collect(),
        None => meta["uri"].as_str().into_iter().collect(),
    };
    let rank = |k: Kind| match k {
        Kind::Rdp => 0,
        Kind::Ssh => 1,
        Kind::Web => 2,
        Kind::Other => 3,
    };
    let other = || (Kind::Other, uris.first().map_or("", |u| u.trim()).to_string(), None);
    let (kind, address, uri_user) = uris.iter().copied().filter_map(parse_uri).min_by_key(|(k, ..)| rank(*k)).unwrap_or_else(other);
    let username = Some(meta["username"].as_str().unwrap_or("")).filter(|u| !u.is_empty()).map(String::from).or(uri_user).unwrap_or_default();
    Connection {
        id: id.into(),
        source: Source::Passbolt,
        kind,
        name: meta["name"].as_str().unwrap_or("?").into(),
        address,
        username,
        folder: String::new(),
        description: meta["description"].as_str().unwrap_or("").into(),
        last_used: None,
    }
}

/// The `description` of a JSON secret (v4 "password-and-description", v5 "v5-default"). A bare-string secret
/// is the password itself and never counts as notes.
pub fn secret_notes(plain: &str) -> String {
    match serde_json::from_str::<Value>(plain) {
        Ok(v) if v.is_object() => v["description"].as_str().unwrap_or_default().into(),
        _ => String::new(),
    }
}

/// Full path of each folder from the `/folders.json` body, walking `folder_parent_id` upwards.
/// A folder without a readable name (v5 encrypted metadata) is skipped and ends the walk for its children;
/// more than 32 levels (a cycle) drops the folder.
fn folder_paths(folders: &Value) -> HashMap<String, String> {
    let mut info: HashMap<&str, (String, Option<&str>)> = HashMap::new();
    for f in folders.as_array().into_iter().flatten() {
        let name = f["name"].as_str().map(|n| n.replace('/', "-").chars().filter(|c| !c.is_control()).take(64).collect::<String>()).filter(|n| !n.trim().is_empty());
        if let (Some(id), Some(name)) = (f["id"].as_str(), name) {
            info.insert(id, (name.trim().into(), f["folder_parent_id"].as_str()));
        }
    }
    let mut out = HashMap::new();
    for (&id, (name, parent)) in &info {
        let mut parts = vec![name.as_str()];
        let mut next = *parent;
        let mut depth = 0;
        while let Some((n, p)) = next.and_then(|p| info.get(p)) {
            parts.push(n);
            next = *p;
            depth += 1;
            if depth > 32 {
                break;
            }
        }
        if depth <= 32 {
            parts.reverse();
            out.insert(id.to_string(), parts.join("/"));
        }
    }
    out
}

pub fn read_key(armored: &str) -> PbResult<SignedSecretKey> {
    let key = SignedSecretKey::from_string(armored)?.0;
    if matches!(key.primary_key.secret_params(), SecretParams::Plain(_)) {
        return fail("The private key must be protected by a passphrase");
    }
    Ok(key)
}

/// Offline check: unlocks the primary secret key. A wrong passphrase returns false.
pub fn check_passphrase(key: &SignedSecretKey, pw: &Password) -> bool {
    matches!(key.primary_key.unlock(pw, |_, _| Ok(())), Ok(Ok(())))
}

fn decrypt(armored: &str, key: &SignedSecretKey, pw: &Password) -> PbResult<String> {
    let (msg, _) = Message::from_string(armored)?;
    let mut msg = msg.decrypt(pw, key)?;
    if msg.is_compressed() {
        msg = msg.decompress()?;
    }
    Ok(msg.as_data_string()?)
}

/// A 403 is an MFA challenge if the body has `mfa_providers` or the header URL points to the MFA verify error
/// (language independent); the message check is only a last fallback.
fn is_mfa_required(status: u16, body: &Value) -> bool {
    if status != 403 {
        return false;
    }
    body["body"].get("mfa_providers").is_some()
        || body["header"]["url"].as_str().is_some_and(|u| u.ends_with("/mfa/verify/error.json"))
        || body["header"]["message"].as_str().is_some_and(|m| m.to_lowercase().contains("mfa"))
}

/// Non-2xx: HTTP status and Passbolt's `header.message`; an MFA challenge becomes `MfaRequired`.
fn check(resp: Response) -> PbResult<Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let body = resp.json::<Value>().unwrap_or_default();
    if is_mfa_required(status.as_u16(), &body) {
        return Err(PbError::MfaRequired);
    }
    let message = body["header"]["message"].as_str().unwrap_or_default();
    Err(PbError::Fail(format!("HTTP {status}: {message}")))
}

pub struct Session {
    http: Client,
    jar: Arc<Jar>,
    base: String,
    url: Url,
    key: SignedSecretKey,
    fingerprint: String,
}

impl Session {
    pub fn new(base_url: &str, key: SignedSecretKey) -> PbResult<Session> {
        let base = base_url.trim_end_matches('/').to_string();
        let url = Url::parse(&base)?;
        let jar = Arc::new(Jar::default());
        let http = Client::builder().cookie_provider(jar.clone()).connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15)).build()?;
        let fingerprint = format!("{:X}", key.fingerprint());
        Ok(Session { http, jar, base, url, key, fingerprint })
    }

    /// The server key fingerprint, for pinning.
    // The field name `body.fingerprint` is unverified: check it on a real server.
    pub fn server_fingerprint(&self) -> PbResult<String> {
        let body: Value = check(self.http.get(format!("{}/auth/verify.json", self.base)).send()?)?.json()?;
        match body["body"]["fingerprint"].as_str() {
            Some(f) => Ok(f.to_string()),
            None => fail("fingerprint missing in /auth/verify.json"),
        }
    }

    /// GPGAuth phases 1 and 2, then `/users/me.json` (403 MFA -> `MfaRequired`).
    pub fn login(&mut self, pw: &Password) -> PbResult<()> {
        let url = format!("{}/auth/login.json", self.base);
        let resp = check(self.http.post(&url).json(&json!({ "gpg_auth": { "keyid": self.fingerprint } })).send()?)?;
        let raw = match resp.headers().get("X-GPGAuth-User-Auth-Token").map(|v| v.to_str()) {
            Some(Ok(raw)) => raw.to_string(),
            _ => return fail("X-GPGAuth-User-Auth-Token header missing"),
        };
        let token = decrypt(&decode_token_header(&raw), &self.key, pw)?;
        if !token.starts_with("gpgauthv1.3.0|") {
            return fail("unexpected GPGAuth token format");
        }
        let body = json!({ "gpg_auth": { "keyid": self.fingerprint, "user_token_result": token } });
        check(self.http.post(&url).json(&body).send()?)?;
        check(self.http.get(format!("{}/users/me.json", self.base)).send()?)?;
        Ok(())
    }

    fn cookie(&self, name: &str) -> Option<String> {
        let header = self.jar.cookies(&self.url)?;
        let prefix = format!("{name}=");
        header.to_str().ok()?.split("; ").find_map(|p| p.strip_prefix(prefix.as_str()).map(String::from))
    }

    pub fn verify_totp(&mut self, code: &str) -> PbResult<()> {
        let Some(csrf) = self.cookie("csrfToken") else { return fail("csrfToken cookie missing") };
        // `remember` is unverified: check on a real server that it yields a long-lived MFA cookie.
        let body = json!({ "totp": code, "remember": 1 });
        check(self.http.post(format!("{}/mfa/verify/totp.json", self.base)).header("X-CSRF-Token", csrf).json(&body).send()?)?;
        Ok(())
    }

    /// The "remember me" MFA cookie. The name `passbolt_mfa` is unverified: adjust if the server uses another.
    pub fn mfa_cookie(&self) -> Option<String> {
        self.cookie("passbolt_mfa")
    }

    pub fn set_mfa_cookie(&self, value: &str) {
        self.jar.add_cookie_str(&format!("passbolt_mfa={value}; Path=/"), &self.url);
    }

    /// Authenticated GET returning `body`; on 401 logs in again once and repeats.
    fn get(&mut self, path: &str, pw: &Password) -> PbResult<Value> {
        let url = format!("{}{path}", self.base);
        let mut resp = self.http.get(&url).send()?;
        if resp.status().as_u16() == 401 {
            self.login(pw)?;
            resp = self.http.get(&url).send()?;
        }
        let body: Value = check(resp)?.json()?;
        Ok(body["body"].clone())
    }

    pub fn list(&mut self, pw: &Password) -> PbResult<Vec<Connection>> {
        let resources = self.get("/resources.json", pw)?;
        let Some(resources) = resources.as_array() else { return fail("/resources.json body is not an array") };
        // Folders are optional: if the request fails, connections are listed in the root.
        let paths = self.get("/folders.json", pw).map(|f| folder_paths(&f)).unwrap_or_default();
        let mut shared_key: Option<PbResult<SignedSecretKey>> = None;
        let mut out = Vec::new();
        let mut first_err = None;
        for res in resources {
            // A resource that fails is skipped; the others stay usable.
            match self.resource_meta(res, &mut shared_key, pw) {
                Ok(meta) => {
                    let mut c = to_connection(res["id"].as_str().unwrap_or_default(), &meta);
                    c.folder = res["folder_parent_id"].as_str().and_then(|f| paths.get(f)).cloned().unwrap_or_default();
                    out.push(c);
                }
                Err(e) => first_err = first_err.or(Some(e)),
            }
        }
        match first_err {
            Some(e) if out.is_empty() => Err(e),
            _ => Ok(out),
        }
    }

    fn resource_meta(&mut self, res: &Value, shared_key: &mut Option<PbResult<SignedSecretKey>>, pw: &Password) -> PbResult<Value> {
        let Some(enc) = res["metadata"].as_str() else { return Ok(res.clone()) }; // v4: plain metadata
        // untested: v5 metadata encrypted with the user key or the organization shared key
        let plain = if res["metadata_key_type"] == "shared_key" {
            if shared_key.is_none() {
                *shared_key = Some(self.load_shared_key(pw)); // cached, failure included: one fetch per listing
            }
            match shared_key.as_ref() {
                Some(Ok(key)) => decrypt(enc, key, &Password::empty())?,
                Some(Err(e)) => return fail(&e.to_string()),
                None => unreachable!(),
            }
        } else {
            decrypt(enc, &self.key, pw)?
        };
        Ok(serde_json::from_str(&plain)?)
    }

    /// The shared metadata private key (v5) is encrypted for each user with their key.
    fn load_shared_key(&mut self, pw: &Password) -> PbResult<SignedSecretKey> {
        let keys = self.get("/metadata/keys.json?contain%5Bmetadata_private_keys%5D=1", pw)?;
        let enc = keys
            .as_array()
            .and_then(|list| list.iter().find_map(|k| k.pointer("/metadata_private_keys/0/data")?.as_str()));
        let Some(enc) = enc else { return fail("no metadata private key for this user") };
        let plain: Value = serde_json::from_str(&decrypt(enc, &self.key, pw)?)?;
        match plain["armored_key"].as_str() {
            Some(armored) => Ok(SignedSecretKey::from_string(armored)?.0), // not passphrase-protected
            None => fail("armored_key missing in the metadata key"),
        }
    }

    /// The decrypted secret of a resource: JSON, or the bare password for the "password-string" type.
    fn secret(&mut self, id: &str, pw: &Password) -> PbResult<String> {
        let secret = self.get(&format!("/secrets/resource/{id}.json"), pw)?;
        let Some(data) = secret["data"].as_str() else { return fail("data field missing in the secret") };
        decrypt(data, &self.key, pw)
    }

    /// The encrypted notes of a resource; empty when there are none.
    pub fn notes(&mut self, id: &str, pw: &Password) -> PbResult<String> {
        Ok(secret_notes(&self.secret(id, pw)?))
    }

    /// The resource password; an empty secret gives `None`.
    pub fn password(&mut self, id: &str, pw: &Password) -> PbResult<Option<String>> {
        let plain = self.secret(id, pw)?;
        let password = match serde_json::from_str::<Value>(&plain) {
            Ok(v) if v.get("password").is_some() => v["password"].as_str().unwrap_or_default().to_string(),
            _ => plain, // "password-string" type: the secret is the password itself
        };
        Ok(Some(password).filter(|p| !p.is_empty()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use pgp::composed::{KeyType, SecretKeyParamsBuilder};

    use super::*;
    use crate::connection::{Connection, Kind, Source};

    #[test]
    fn decodes_php_urlencoded_armor() {
        let raw = "-----BEGIN+PGP+MESSAGE-----%0A%0AhQEMA%2Bab%2F%3D%0A-----END\\+PGP+MESSAGE-----";
        assert_eq!(decode_token_header(raw), "-----BEGIN PGP MESSAGE-----\n\nhQEMA+ab/=\n-----END PGP MESSAGE-----");
    }

    #[test]
    fn secret_notes_only_from_json_objects() {
        assert_eq!(secret_notes(r#"{"password":"p","description":"VPN first"}"#), "VPN first");
        assert_eq!(secret_notes(r#"{"object_type":"PASSBOLT_SECRET_DATA","password":"p","description":null}"#), "");
        assert_eq!(secret_notes("plain-password"), "");
        assert_eq!(secret_notes("12345"), ""); // a numeric password parses as JSON, still not notes
    }

    #[test]
    fn to_connection_v4_and_v5_shapes() {
        let v4 = json!({"name": "Server A", "username": "alice", "uri": "rdp://10.0.0.3"});
        assert_eq!(to_connection("1", &v4), Connection { id: "1".into(), source: Source::Passbolt, kind: Kind::Rdp, name: "Server A".into(), address: "10.0.0.3".into(), username: "alice".into(), folder: String::new(), description: String::new(), last_used: None });
        let v5 = json!({"name": "SQL", "uris": ["https://x.example.com", "RDP://sql:3390"], "description": "VPN first"});
        let c = to_connection("2", &v5);
        assert_eq!((c.address.as_str(), c.username.as_str(), c.description.as_str()), ("sql:3390", "", "VPN first"));
        let web = to_connection("3", &json!({"name": "Web", "uri": "https://web.example.com"}));
        assert_eq!((web.kind, web.address.as_str()), (Kind::Web, "https://web.example.com"));
        assert_eq!(c.kind, Kind::Rdp); // rdp wins over the earlier https URI
        let ssh = to_connection("4", &json!({"name": "S", "username": "", "uri": "ssh://root@srv"}));
        assert_eq!((ssh.kind, ssh.address.as_str(), ssh.username.as_str()), (Kind::Ssh, "srv", "root"));
        let ssh = to_connection("5", &json!({"name": "S", "username": "alice", "uri": "ssh://root@srv"}));
        assert_eq!(ssh.username, "alice");
        let other = to_connection("6", &json!({"name": "N", "username": "bob", "uri": " grafana.example.com "}));
        assert_eq!((other.kind, other.address.as_str(), other.username.as_str()), (Kind::Other, "grafana.example.com", "bob"));
        let bare = to_connection("7", &json!({"name": "DB password"}));
        assert_eq!((bare.kind, bare.address.as_str()), (Kind::Other, ""));
    }

    #[test]
    fn mfa_detected_from_body_not_message() {
        let real = json!({"header": {"message": "È richiesta l'autenticazione MFA.", "url": "/mfa/verify/error.json"},
            "body": {"mfa_providers": ["totp"], "providers": {}}});
        assert!(is_mfa_required(403, &real));
        let by_body = json!({"header": {"message": "x"}, "body": {"mfa_providers": ["totp"]}});
        assert!(is_mfa_required(403, &by_body));
        let denied = json!({"header": {"message": "Accesso negato", "url": "/resources.json"}, "body": ""});
        assert!(!is_mfa_required(403, &denied));
        assert!(!is_mfa_required(401, &real));
    }

    fn gen_key(passphrase: Option<&str>) -> SignedSecretKey {
        let mut b = SecretKeyParamsBuilder::default();
        b.key_type(KeyType::Ed25519Legacy).can_certify(true).primary_user_id("alice <alice@example.com>".into());
        b.passphrase(passphrase.map(String::from));
        b.build().unwrap().generate(rand::thread_rng()).unwrap()
    }

    fn armor(key: &SignedSecretKey) -> String {
        key.to_armored_string(Default::default()).unwrap()
    }

    #[test]
    fn check_passphrase_and_read_key() {
        let key = read_key(&armor(&gen_key(Some("right")))).unwrap();
        assert!(check_passphrase(&key, &Password::from("right")));
        assert!(!check_passphrase(&key, &Password::from("wrong")));
        let err = read_key(&armor(&gen_key(None))).unwrap_err();
        assert_eq!(err.to_string(), "The private key must be protected by a passphrase");
    }

    #[test]
    fn folder_paths_nested_missing_parent_and_cycle() {
        let folders = json!([
            {"id": "a", "name": "Customers", "folder_parent_id": null},
            {"id": "b", "name": "Acme", "folder_parent_id": "a"},
            {"id": "c", "name": "Orphan", "folder_parent_id": "gone"},
            {"id": "d", "name": "Loop1", "folder_parent_id": "e"},
            {"id": "e", "name": "Loop2", "folder_parent_id": "d"},
            {"id": "f", "folder_parent_id": null},
            {"id": "g", "name": "a/b", "folder_parent_id": "a"},
            {"id": "h", "name": format!("x\u{7}{}", "y".repeat(80)), "folder_parent_id": null}
        ]);
        let paths = folder_paths(&folders);
        assert_eq!(paths["a"], "Customers");
        assert_eq!(paths["b"], "Customers/Acme");
        assert_eq!(paths["c"], "Orphan");
        assert!(!paths.contains_key("d") && !paths.contains_key("e") && !paths.contains_key("f"));
        assert_eq!(paths["g"], "Customers/a-b");
        assert_eq!(paths["h"], format!("x{}", "y".repeat(63)));
        assert!(paths.values().all(|p| crate::local::normalize_folder(p).as_ref() == Ok(p)));
    }
}
