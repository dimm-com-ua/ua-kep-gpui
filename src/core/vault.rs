//! Encrypted storage for keys and certificates.
//!
//! One file holds everything. The master password goes through Argon2id, the result
//! encrypts the contents with XChaCha20-Poly1305. The header is authenticated too, so
//! changed parameters are noticed. The password itself is never stored anywhere.
//!
//! Key containers are kept as they came from the provider, still protected by their own
//! password. That password is stored only if the user asks for it.
use super::{
    Error, Result,
    crypto::{Key, cipher, random},
    discovery::{self, Answer, Query},
    files,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XNonce,
    aead::{Aead, Payload},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};
use ua_kep::{Certificate, Decode, PureRust, asice::trust::CaDirectory, keys::KeyStore};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const FORMAT: &str = "ua-kep-vault";
pub const MIN_PASSWORD: usize = 10;

/// Bytes stored as Base64 in JSON and wiped when dropped.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&Zeroizing::new(STANDARD.encode(&self.0)))
    }
}
impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        STANDARD.decode(&*text).map(Self).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeyEntry {
    pub id: Uuid,
    pub file_name: String,
    /// Shown while no certificate is known, for example "DSTU 4145, 257".
    pub algorithm: String,
    pub added: Timestamp,
    container: Secret,
    password: Option<Secret>,
    /// The container has no password of its own.
    #[serde(default)]
    unprotected: bool,
    /// DER of the certificate that this key signs with, once it is found.
    pub certificate: Option<Vec<u8>>,
}

impl KeyEntry {
    /// Whether the user has to type the password to sign.
    pub fn needs_password(&self) -> bool {
        self.password.is_none() && !self.unprotected
    }
    pub fn is_unprotected(&self) -> bool {
        self.unprotected
    }
    pub fn remembers_password(&self) -> bool {
        self.password.is_some()
    }

    /// Open the container. `password` is needed unless the vault remembers it.
    fn open(&self, password: Option<&str>) -> Result<Vec<KeyStore>> {
        let saved = match &self.password {
            Some(p) => Some(std::str::from_utf8(p.expose()).map_err(|_| Error::KeyPassword)?),
            None => None,
        };
        open_container(self.container.expose(), saved.or(password))
    }

    /// Pick the certificate and get a key that is ready to sign.
    pub fn signer(&self, password: Option<&str>, known: &[Certificate]) -> Result<PureRust> {
        select(&self.open(password)?, known)
    }

    /// Ask the providers about this key. Blocking, uses the network.
    pub fn discover(&self, password: Option<&str>, directory: &CaDirectory) -> Result<Answer> {
        let keys = self.open(password)?;
        let mut requests = vec![];
        for pair in keys.chunks(2) {
            requests.extend(KeyStore::cmp_requests(pair)?);
        }
        requests.dedup();
        let embedded = keys.first().map_or(&[][..], |k| k.certificates());
        let current = self.certificate.as_deref().and_then(|der| Certificate::from_der(der).ok());
        let issuers = embedded
            .iter()
            .chain(&current)
            .filter_map(|c| CaDirectory::issuer_cn(c).map(str::to_owned))
            .collect();
        Ok(discovery::find(directory, &Query { requests, issuers }, |c| belongs(&keys, c)))
    }
}

/// Whether a certificate is for one of the keys and can be used to sign now.
fn belongs(keys: &[KeyStore], certificate: &Certificate) -> bool {
    KeyStore::select_signer(keys, std::slice::from_ref(certificate), None, |_| true).is_ok()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CertificateEntry {
    pub id: Uuid,
    pub der: Vec<u8>,
    pub added: Timestamp,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Contents {
    keys: Vec<KeyEntry>,
    certificates: Vec<CertificateEntry>,
    /// Encrypts the documents. It never changes, so a new password does not require
    /// encrypting them again. Absent in vaults of the first version of the app.
    #[serde(default)]
    library_key: Option<Secret>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Kdf {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u32,
    kdf: Kdf,
    nonce: String,
    data: String,
}

pub struct Vault {
    path: PathBuf,
    kdf: Kdf,
    key: Key,
    contents: Contents,
    /// Hash of the file as this program last saw it.
    seen: [u8; 32],
}

impl Kdf {
    fn fresh() -> Result<Self> {
        Ok(Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
            salt: STANDARD.encode(random::<16>()?),
        })
    }

    fn derive(&self, password: &str) -> Result<Key> {
        // Bounds keep a planted file from exhausting memory or weakening the hash.
        if !(19 * 1024..=1024 * 1024).contains(&self.memory_kib)
            || !(1..=16).contains(&self.iterations)
            || !(1..=16).contains(&self.parallelism)
        {
            return Err(Error::Damaged("параметри сховища".into()));
        }
        let salt = STANDARD.decode(&self.salt).map_err(|_| Error::VaultPassword)?;
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| Error::Crypto)?;
        let mut key = Zeroizing::new([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, &mut *key)
            .map_err(|_| Error::Crypto)?;
        Ok(key)
    }

    fn header(&self) -> Vec<u8> {
        format!("{FORMAT}|1|{}|{}|{}|{}", self.memory_kib, self.iterations, self.parallelism, self.salt)
            .into_bytes()
    }
}

fn check_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(Error::WeakPassword(MIN_PASSWORD));
    }
    Ok(())
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}
fn new_library_key() -> Result<Secret> {
    Ok(Secret::new(random::<32>()?.to_vec()))
}
fn damaged() -> Error {
    Error::Damaged("сховище ключів".into())
}
fn read_envelope(bytes: &[u8]) -> Result<Envelope> {
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| damaged())?;
    if envelope.format != FORMAT || envelope.version != 1 {
        return Err(damaged());
    }
    Ok(envelope)
}

impl Vault {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Slow on purpose, call it off the UI thread. Never overwrites an existing vault.
    pub fn create(path: &Path, password: &str) -> Result<Self> {
        check_password(password)?;
        if Self::exists(path) {
            return Err(Error::Damaged("сховище вже існує".into()));
        }
        let kdf = Kdf::fresh()?;
        let contents = Contents { library_key: Some(new_library_key()?), ..Contents::default() };
        let mut vault = Self { path: path.into(), key: kdf.derive(password)?, kdf, contents, seen: [0; 32] };
        vault.save()?;
        Ok(vault)
    }

    /// Slow on purpose, call it off the UI thread.
    pub fn unlock(path: &Path, password: &str) -> Result<Self> {
        let mut vault = Self::unlock_with(path, |kdf| kdf.derive(password))?;
        if vault.contents.library_key.is_none() {
            let key = new_library_key()?;
            vault.update(|c| c.library_key = Some(key))?;
        }
        Ok(vault)
    }

    /// Open with a key kept by the system instead of the password.
    pub fn unlock_with_key(path: &Path, key: Key) -> Result<Self> {
        Self::unlock_with(path, |_| Ok(key))
    }

    /// Changes with every new password. Tells whether a key kept elsewhere still fits.
    pub fn salt(path: &Path) -> Result<String> {
        Ok(read_envelope(&fs::read(path)?)?.kdf.salt)
    }

    fn unlock_with(path: &Path, key: impl FnOnce(&Kdf) -> Result<Key>) -> Result<Self> {
        let bytes = fs::read(path)?;
        let envelope = read_envelope(&bytes)?;
        let key = key(&envelope.kdf)?;
        let decode = |text: &str| STANDARD.decode(text).map_err(|_| Error::VaultPassword);
        let nonce: [u8; 24] = decode(&envelope.nonce)?.try_into().map_err(|_| Error::VaultPassword)?;
        let plain = cipher(&key)
            .decrypt(
                &XNonce::from(nonce),
                Payload { msg: &decode(&envelope.data)?, aad: &envelope.kdf.header() },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::VaultPassword)?;
        let contents = serde_json::from_slice(&plain).map_err(|_| damaged())?;
        Ok(Self { path: path.into(), kdf: envelope.kdf, key, contents, seen: hash(&bytes) })
    }

    /// The key of the vault itself, to be kept by the system, with the salt it belongs to.
    pub fn system_key(&self) -> (&Key, &str) {
        (&self.key, &self.kdf.salt)
    }

    pub fn library_key(&self) -> Result<Key> {
        let key = self.contents.library_key.as_ref().ok_or(Error::Crypto)?;
        Ok(Key::new(key.expose().try_into().map_err(|_| Error::Crypto)?))
    }

    fn save(&mut self) -> Result<()> {
        // The folder may be shared by several computers through a cloud.
        match fs::read(&self.path) {
            Ok(bytes) if hash(&bytes) != self.seen => {
                return Err(Error::Unavailable(
                    "Сховище змінилося на диску, можливо, на іншому комп'ютері. Заблокуйте його, відкрийте знову і повторіть дію",
                ));
            }
            _ => {}
        }
        // Reserve enough space so that the buffer is not copied while it grows.
        let size: usize = self.contents.keys.iter().map(|k| k.container.0.len() * 2 + 8192).sum();
        let certs: usize = self.contents.certificates.iter().map(|c| c.der.len() * 4 + 256).sum();
        let mut plain = Zeroizing::new(Vec::with_capacity(size + certs + 1024));
        serde_json::to_writer(&mut *plain, &self.contents).map_err(|_| Error::Crypto)?;
        let nonce: [u8; 24] = random()?;
        let data = cipher(&self.key)
            .encrypt(&XNonce::from(nonce), Payload { msg: &plain, aad: &self.kdf.header() })
            .map_err(|_| Error::Crypto)?;
        let envelope = Envelope {
            format: FORMAT.into(),
            version: 1,
            kdf: self.kdf.clone(),
            nonce: STANDARD.encode(nonce),
            data: STANDARD.encode(data),
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|_| Error::Crypto)?;
        files::write(&self.path, &bytes)?;
        self.seen = hash(&bytes);
        Ok(())
    }

    /// Apply a change in memory only if it also reached the disk.
    fn update(&mut self, change: impl FnOnce(&mut Contents)) -> Result<()> {
        let before = self.contents.clone();
        change(&mut self.contents);
        self.save().inspect_err(|_| self.contents = before)
    }

    /// Slow on purpose, call it off the UI thread. Other methods keep working meanwhile
    /// because the new key is applied by [`Self::rekey`].
    pub fn derive_new(path: &Path, current: &str, new: &str) -> Result<NewPassword> {
        check_password(new)?;
        Self::unlock(path, current)?;
        let kdf = Kdf::fresh()?;
        Ok(NewPassword { key: kdf.derive(new)?, kdf })
    }

    pub fn rekey(&mut self, new: NewPassword) -> Result<()> {
        let old = (std::mem::replace(&mut self.key, new.key), std::mem::replace(&mut self.kdf, new.kdf));
        self.save().inspect_err(|_| (self.key, self.kdf) = old)
    }

    pub fn keys(&self) -> &[KeyEntry] {
        &self.contents.keys
    }
    pub fn key(&self, id: Uuid) -> Result<&KeyEntry> {
        self.keys().iter().find(|k| k.id == id).ok_or(Error::NoKey)
    }
    pub fn certificates(&self) -> &[CertificateEntry] {
        &self.contents.certificates
    }
    pub fn parsed_certificates(&self) -> Vec<Certificate> {
        self.certificates().iter().filter_map(|c| Certificate::from_der(&c.der).ok()).collect()
    }

    pub fn add_key(&mut self, key: KeyEntry) -> Result<()> {
        if self.keys().iter().any(|k| k.container == key.container) {
            return Err(Error::DuplicateKey);
        }
        self.update(|c| c.keys.push(key))
    }

    /// Returns how many certificates were new.
    pub fn add_certificates(&mut self, certificates: Vec<Vec<u8>>) -> Result<usize> {
        let mut fresh: Vec<Vec<u8>> = vec![];
        for der in certificates {
            if !fresh.contains(&der) && !self.certificates().iter().any(|c| c.der == der) {
                fresh.push(der);
            }
        }
        let count = fresh.len();
        if count > 0 {
            self.update(|c| {
                c.certificates.extend(fresh.into_iter().map(|der| CertificateEntry {
                    id: Uuid::new_v4(),
                    der,
                    added: Timestamp::now(),
                }))
            })?;
        }
        Ok(count)
    }

    pub fn remove_certificate(&mut self, id: Uuid) -> Result<()> {
        self.update(|c| c.certificates.retain(|c| c.id != id))
    }
    pub fn remove_key(&mut self, id: Uuid) -> Result<()> {
        self.update(|c| c.keys.retain(|k| k.id != id))
    }

    /// Remember which certificate a key signs with, to show its owner in the list.
    pub fn link(&mut self, id: Uuid, certificate: Vec<u8>) -> Result<()> {
        if self.key(id)?.certificate.as_ref() == Some(&certificate) {
            return Ok(());
        }
        self.update(|c| {
            if let Some(key) = c.keys.iter_mut().find(|k| k.id == id) {
                key.certificate = Some(certificate);
            }
        })
    }
}

pub struct NewPassword {
    key: Key,
    kdf: Kdf,
}

/// Check that the container opens and describe it. Certificates found in `extra` or in
/// the container are used to find the signing one, a missing certificate is not an error.
pub fn prepare_key(
    file_name: &str,
    container: Vec<u8>,
    password: Option<&str>,
    remember: bool,
    extra: &[Certificate],
) -> Result<KeyEntry> {
    let container = Secret::new(container);
    let password = password.filter(|p| !p.is_empty());
    let keys = open_container(container.expose(), password)?;
    let unprotected = KeyStore::open_all(container.expose(), None).is_ok();
    let algorithm =
        keys.iter().map(|k| format!("{:?}, {} біт", k.algorithm(), k.bits())).collect::<Vec<_>>().join(" + ");
    let certificate = match select(&keys, extra) {
        Ok(signer) => Some(super::certs::to_der(signer.certificate())?),
        Err(_) => None,
    };
    Ok(KeyEntry {
        id: Uuid::new_v4(),
        file_name: files::safe_name(file_name),
        algorithm,
        added: Timestamp::now(),
        unprotected,
        password: password.filter(|_| remember && !unprotected).map(|p| Secret::new(p.as_bytes().to_vec())),
        container,
        certificate,
    })
}

fn open_container(bytes: &[u8], password: Option<&str>) -> Result<Vec<KeyStore>> {
    match (KeyStore::open_all(bytes, password), password) {
        (Err(ua_kep::Error::Key), None) => Err(Error::KeyPassword),
        // An unprotected key refuses any password, so try it without one.
        (Err(ua_kep::Error::Key), Some(_)) => {
            KeyStore::open_all(bytes, None).map_err(|_| ua_kep::Error::Key.into())
        }
        (result, _) => Ok(result?),
    }
}

/// Try certificates one by one: a renewed certificate for the same key is normal,
/// the one that is valid for longer wins.
fn select(keys: &[KeyStore], known: &[Certificate]) -> Result<PureRust> {
    let embedded = keys.first().map_or(&[][..], |k| k.certificates());
    let mut best: Option<PureRust> = None;
    let mut failure = ua_kep::Error::MissingCertificate;
    for certificate in embedded.iter().chain(known) {
        match KeyStore::select_signer(keys, std::slice::from_ref(certificate), None, |_| true) {
            Ok(signer) => {
                let end =
                    |s: &PureRust| s.certificate().tbs_certificate.validity.not_after.to_unix_duration();
                if best.as_ref().is_none_or(|b| end(&signer) > end(b)) {
                    best = Some(signer);
                }
            }
            // This one matches the key but has a problem worth telling about.
            Err(e @ (ua_kep::Error::ExpiredCertificate | ua_kep::Error::NotYetValid)) => failure = e,
            Err(_) => {}
        }
    }
    best.ok_or(failure.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;

    const PASSWORD: &str = "correct horse battery";

    #[test]
    fn survives_reopening_and_hides_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut vault = Vault::create(&path, PASSWORD).unwrap();
        let key =
            prepare_key("Key.p12", testing::P12.to_vec(), Some("example"), true, &[testing::leaf()]).unwrap();
        assert!(key.certificate.is_some());
        let id = key.id;
        vault.add_key(key.clone()).unwrap();
        assert!(matches!(vault.add_key(key), Err(Error::DuplicateKey)));
        assert_eq!(vault.add_certificates(vec![testing::leaf_der(), testing::leaf_der()]).unwrap(), 1);
        drop(vault);

        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("Key.p12") && !raw.contains("example"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        assert!(matches!(Vault::unlock(&path, "wrong password"), Err(Error::VaultPassword)));
        let vault = Vault::unlock(&path, PASSWORD).unwrap();
        // The remembered password is enough to sign.
        vault.key(id).unwrap().signer(None, &vault.parsed_certificates()).unwrap();
    }

    #[test]
    fn notices_a_changed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        Vault::create(&path, PASSWORD).unwrap();
        let good = fs::read_to_string(&path).unwrap();
        for (from, to) in [("\"iterations\":3", "\"iterations\":2"), ("65536", "65537")] {
            let bad = good.replace(from, to);
            assert_ne!(bad, good);
            fs::write(&path, bad).unwrap();
            assert!(Vault::unlock(&path, PASSWORD).is_err());
        }
        fs::write(&path, good.replace("65536", "4294967295")).unwrap();
        assert!(matches!(Vault::unlock(&path, PASSWORD), Err(Error::Damaged(_))));
    }

    #[test]
    fn a_key_kept_by_the_system_opens_until_the_password_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut vault = Vault::create(&path, PASSWORD).unwrap();
        let (key, salt) = vault.system_key();
        let (key, salt) = (key.clone(), salt.to_owned());
        let library = vault.library_key().unwrap();
        assert_eq!(Vault::unlock_with_key(&path, key.clone()).unwrap().library_key().unwrap(), library);
        assert_eq!(Vault::salt(&path).unwrap(), salt);

        vault.rekey(Vault::derive_new(&path, PASSWORD, "another password").unwrap()).unwrap();
        assert_ne!(Vault::salt(&path).unwrap(), salt);
        assert!(Vault::unlock_with_key(&path, key).is_err());
        // Documents stay readable with the new password.
        assert_eq!(Vault::unlock(&path, "another password").unwrap().library_key().unwrap(), library);
    }

    #[test]
    fn a_change_made_elsewhere_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut here = Vault::create(&path, PASSWORD).unwrap();
        let mut there = Vault::unlock(&path, PASSWORD).unwrap();
        there.add_certificates(vec![testing::leaf_der()]).unwrap();
        assert!(here.add_certificates(vec![testing::BUYER_CER.to_vec()]).is_err());
        assert!(here.certificates().is_empty());
        assert_eq!(Vault::unlock(&path, PASSWORD).unwrap().certificates().len(), 1);
    }

    #[test]
    fn a_vault_of_the_first_version_gets_a_library_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        Vault::create(&path, PASSWORD).unwrap().update(|c| c.library_key = None).unwrap();
        let key = Vault::unlock(&path, PASSWORD).unwrap().library_key().unwrap();
        assert_eq!(Vault::unlock(&path, PASSWORD).unwrap().library_key().unwrap(), key);
    }

    #[test]
    fn password_rules_and_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        assert!(matches!(Vault::create(&path, "short"), Err(Error::WeakPassword(_))));
        let mut vault = Vault::create(&path, PASSWORD).unwrap();
        assert!(Vault::create(&path, PASSWORD).is_err(), "must not overwrite");
        assert!(Vault::derive_new(&path, "not the password", "another password").is_err());
        let new = Vault::derive_new(&path, PASSWORD, "another password").unwrap();
        vault.rekey(new).unwrap();
        assert!(Vault::unlock(&path, PASSWORD).is_err());
        Vault::unlock(&path, "another password").unwrap();
    }

    #[test]
    fn key_password_is_asked_when_not_remembered() {
        let key = prepare_key("k", testing::P12.to_vec(), Some("example"), false, &[]).unwrap();
        assert!(!key.remembers_password() && key.needs_password());
        let known = [testing::leaf()];
        assert!(matches!(key.signer(None, &known), Err(Error::KeyPassword)));
        assert!(key.signer(Some("wrong"), &known).is_err());
        key.signer(Some("example"), &known).unwrap();
        assert!(prepare_key("k", testing::P12.to_vec(), Some("wrong"), false, &[]).is_err());
    }

    #[test]
    fn missing_certificate_is_not_fatal() {
        let key = prepare_key("k.pk8", testing::PK8.to_vec(), None, false, &[]).unwrap();
        assert!(key.certificate.is_none());
        assert!(key.is_unprotected() && !key.needs_password());
        assert!(key.signer(None, &[]).is_err());
        key.signer(None, &[testing::leaf()]).unwrap();
    }
}
