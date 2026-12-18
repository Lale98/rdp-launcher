use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Generate, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
#[cfg(windows)]
use windows::Win32::Foundation::{HLOCAL, LocalFree};
#[cfg(windows)]
use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData};
#[cfg(windows)]
use windows::core::PCWSTR;

use crate::{R, data_dir};

const MAGIC: &[u8; 4] = b"RLV1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Runs a DPAPI call (current user, no entropy) and frees the output with `LocalFree`.
#[cfg(windows)]
fn dpapi(data: &[u8], encrypt: bool) -> R<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` points to `data`, which outlives the call; `output` is freed below.
    unsafe {
        if encrypt {
            CryptProtectData(&input, PCWSTR::null(), None, None, None, 0, &mut output)?;
        } else {
            CryptUnprotectData(&input, None, None, None, None, 0, &mut output)?;
        }
        let out = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(out)
    }
}

#[cfg(windows)]
pub fn protect(data: &[u8]) -> R<Vec<u8>> { dpapi(data, true) }

#[cfg(windows)]
pub fn unprotect(blob: &[u8]) -> R<Vec<u8>> { dpapi(blob, false) }

/// The macOS counterpart of DPAPI: encrypts with a random key kept in the user's login keychain.
#[cfg(target_os = "macos")]
pub fn protect(data: &[u8]) -> R<Vec<u8>> { seal(&keychain_key(true)?, data) }

#[cfg(target_os = "macos")]
pub fn unprotect(blob: &[u8]) -> R<Vec<u8>> {
    open(&keychain_key(false)?, blob).map_err(|_| "The data cannot be read with the key in the keychain".into())
}

/// The key used by `protect`, read from the keychain once per run. Only `create` may make a new one, and only when the
/// keychain has none: after a refused access or any other error a new key would make the existing files unreadable.
#[cfg(target_os = "macos")]
fn keychain_key(create: bool) -> R<MasterKey> {
    static KEY: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);
    let mut cached = KEY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = match *cached {
        Some(key) => key,
        None => load_keychain_key(create)?,
    };
    *cached = Some(key);
    Ok(MasterKey { key, salt: [0; SALT_LEN] }) // the key is already random: the salt is only part of the file layout
}

#[cfg(all(target_os = "macos", not(test)))]
fn load_keychain_key(create: bool) -> R<[u8; 32]> {
    use security_framework::passwords::{get_generic_password, set_generic_password};
    const SERVICE: &str = "rdp-launcher";
    const ACCOUNT: &str = "data-key";
    const NOT_FOUND: i32 = -25300; // errSecItemNotFound
    match get_generic_password(SERVICE, ACCOUNT) {
        Ok(key) => key.try_into().map_err(|_| "The rdp-launcher key in the keychain is not valid".into()),
        Err(e) if e.code() == NOT_FOUND && create => {
            let key = <[u8; 32]>::try_generate()?;
            set_generic_password(SERVICE, ACCOUNT, &key).map_err(|e| format!("Cannot save the key in the keychain: {e}"))?;
            Ok(key)
        }
        Err(e) => Err(format!("Cannot read the rdp-launcher key from the keychain: {e}").into()),
    }
}

/// Tests stay out of the real keychain: every new test binary would make macOS ask for access.
#[cfg(all(target_os = "macos", test))]
fn load_keychain_key(_create: bool) -> R<[u8; 32]> { Ok(<[u8; 32]>::try_generate()?) }

/// Same output as PowerShell `ConvertFrom-SecureString`: DPAPI blob of the UTF-16LE password, lowercase hex.
#[cfg(windows)]
pub fn rdp_password_blob(password: &str) -> R<String> {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    Ok(protect(&utf16)?.iter().map(|b| format!("{b:02x}")).collect())
}

pub struct MasterKey {
    key: [u8; 32],
    salt: [u8; SALT_LEN],
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("MasterKey(<redacted>)") }
}

impl MasterKey {
    pub fn derive(password: &str, salt: [u8; SALT_LEN]) -> R<MasterKey> {
        let mut key = [0u8; 32];
        // The "RLV1" format is bound to these exact parameters: changing them breaks existing files.
        let params = Params::new(19456, 2, 1, Some(32)).map_err(|e| e.to_string())?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), &salt, &mut key).map_err(|e| e.to_string())?;
        Ok(MasterKey { key, salt })
    }

    pub fn generate(password: &str) -> R<MasterKey> { Self::derive(password, <[u8; SALT_LEN]>::try_generate()?) }
}

/// Layout: `RLV1` + salt + nonce + ciphertext.
pub fn seal(key: &MasterKey, plaintext: &[u8]) -> R<Vec<u8>> {
    let nonce = XNonce::try_generate()?;
    let ciphertext = XChaCha20Poly1305::new((&key.key).into()).encrypt(&nonce, plaintext).map_err(|_| "Encryption failed")?;
    let mut out = [MAGIC.as_slice(), &key.salt, &nonce].concat();
    out.extend(ciphertext);
    Ok(out)
}

pub fn read_salt(blob: &[u8]) -> R<[u8; SALT_LEN]> {
    if blob.len() < MAGIC.len() + SALT_LEN + NONCE_LEN + TAG_LEN || &blob[..MAGIC.len()] != MAGIC {
        return Err("Not a valid encrypted file".into());
    }
    Ok(blob[MAGIC.len()..MAGIC.len() + SALT_LEN].try_into()?)
}

pub fn open(key: &MasterKey, blob: &[u8]) -> R<Vec<u8>> {
    read_salt(blob)?;
    let rest = &blob[MAGIC.len() + SALT_LEN..];
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce: &[u8; NONCE_LEN] = nonce.try_into()?;
    XChaCha20Poly1305::new((&key.key).into())
        .decrypt(nonce.into(), ciphertext)
        .map_err(|_| "Wrong master password".into())
}

pub fn write_atomic(path: &Path, data: &[u8]) -> R<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn save_secret(name: &str, data: &[u8]) -> R<()> { write_atomic(&data_dir().join(name), &protect(data)?) }

pub fn load_secret(name: &str) -> R<Option<Vec<u8>>> {
    match std::fs::read(data_dir().join(name)) {
        Ok(blob) => Ok(Some(unprotect(&blob)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn delete_secret(name: &str) -> R<()> {
    match std::fs::remove_file(data_dir().join(name)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_roundtrips() { assert_eq!(unprotect(&protect(b"secret").unwrap()).unwrap(), b"secret"); }

    #[cfg(windows)]
    #[test]
    fn password_blob_has_dpapi_header() { assert!(rdp_password_blob("x").unwrap().starts_with("01000000d08c9ddf")); }

    #[cfg(windows)]
    #[test]
    fn password_blob_roundtrips_unicode() {
        let pw = "pàss; \"è\" 1";
        let hex = rdp_password_blob(pw).unwrap();
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let utf16: Vec<u16> = unprotect(&bytes).unwrap().chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(String::from_utf16(&utf16).unwrap(), pw);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn protected_data_is_encrypted_and_authenticated() {
        let mut blob = protect(b"secret").unwrap();
        assert!(!blob.windows(6).any(|w| w == b"secret"));
        *blob.last_mut().unwrap() ^= 1;
        assert_eq!(unprotect(&blob).unwrap_err().to_string(), "The data cannot be read with the key in the keychain");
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

    #[test]
    fn read_salt_rejects_bad_input() {
        let blob = seal(&MasterKey::generate("pw").unwrap(), b"data").unwrap();
        let mut bad_magic = blob.clone();
        bad_magic[0] = b'X';
        let short = &blob[..4 + 16 + 24 + 15];
        for bad in [&bad_magic[..], short] {
            assert_eq!(read_salt(bad).unwrap_err().to_string(), "Not a valid encrypted file");
        }
    }

    #[test]
    fn write_atomic_overwrites_existing_file() {
        let path = std::env::temp_dir().join("rdp-launcher-test-atomic.bin");
        write_atomic(&path, b"first").unwrap();
        write_atomic(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(!path.with_extension("bin.tmp").exists());
        std::fs::remove_file(&path).unwrap();
    }
}
