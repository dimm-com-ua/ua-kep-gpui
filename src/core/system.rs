//! Opening the vault with the means of the system: Touch ID or the password of the Mac.
//!
//! The vault key is encrypted to a key in the Secure Enclave of this Mac, which works only
//! after macOS has checked the user. The result is useless on another computer, so it stays
//! in the local data folder and never goes to the storage folder. The password of the vault
//! keeps working. Other systems are not supported yet.
use super::{Error, Result, crypto::Key, files};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Unavailable,
    /// Only the password of the Mac, for example with the lid closed.
    Password,
    TouchId,
}

const FILE: &str = "system-unlock.json";

#[derive(Serialize, Deserialize)]
struct Saved {
    /// Salt of the vault this key belongs to.
    salt: String,
    data: String,
}

fn load(home: &Path) -> Option<Saved> {
    serde_json::from_slice(&std::fs::read(home.join(FILE)).ok()?).ok()
}

/// Whether the user turned this on, for any vault.
pub fn is_enabled(home: &Path) -> bool {
    home.join(FILE).exists()
}

/// Whether the saved key opens the vault with this salt.
pub fn fits(home: &Path, salt: &str) -> bool {
    load(home).is_some_and(|saved| saved.salt == salt)
}

/// Needs no confirmation: only opening does.
pub fn enable(home: &Path, key: &Key, salt: &str) -> Result<()> {
    let saved = Saved { salt: salt.into(), data: STANDARD.encode(native::seal(&**key)?) };
    files::write(&home.join(FILE), &serde_json::to_vec(&saved).map_err(|_| Error::Crypto)?)
}

pub fn disable(home: &Path) -> Result<()> {
    match std::fs::remove_file(home.join(FILE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Shows the system prompt and waits for it. `None` means the user cancelled. Blocking.
pub fn unlock(home: &Path) -> Result<Option<Key>> {
    let saved = load(home).ok_or(Error::SystemUnlock)?;
    let data = STANDARD.decode(saved.data).map_err(|_| Error::SystemUnlock)?;
    native::open(&data, true)
}

pub use native::{kind, open_files_with, opens_files, set_icon, watch};

#[cfg(target_os = "macos")]
mod native {
    use super::{Error, Key, Kind, Result};
    use std::{
        ffi::{CStr, CString, c_char, c_int},
        path::Path,
        sync::OnceLock,
    };

    // See native/system.swift. Swift `Int` is `isize`.
    unsafe extern "C" {
        fn kep_system_kind() -> c_int;
        fn kep_system_seal(secret: *const u8, length: isize, out: *mut u8, capacity: isize) -> c_int;
        fn kep_system_open(
            blob: *const u8,
            length: isize,
            reason: *const c_char,
            interactive: bool,
            out: *mut u8,
            capacity: isize,
        ) -> c_int;
        fn kep_system_set_icon(data: *const u8, length: isize);
        fn kep_system_watch(callback: extern "C" fn());
        fn kep_system_open_files_with(bundle: *const c_char, extensions: *const c_char) -> c_int;
        fn kep_system_opens_files(bundle: *const c_char, extensions: *const c_char) -> bool;
    }

    const CANCELLED: c_int = -2;
    /// macOS puts the name of the program before it.
    const REASON: &CStr = c"відкрити сховище ключів і документів";

    pub fn kind() -> Kind {
        // SAFETY: takes nothing and only returns a number.
        match unsafe { kep_system_kind() } {
            2 => Kind::TouchId,
            1 => Kind::Password,
            _ => Kind::Unavailable,
        }
    }

    pub fn set_icon(data: &[u8]) {
        // SAFETY: the buffer is valid for the given length and is copied during the call.
        unsafe { kep_system_set_icon(data.as_ptr(), data.len() as isize) }
    }

    pub fn seal(secret: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0; 4096];
        // SAFETY: both buffers are valid for the given lengths during the call.
        let length = unsafe {
            kep_system_seal(secret.as_ptr(), secret.len() as isize, out.as_mut_ptr(), out.len() as isize)
        };
        out.truncate(usize::try_from(length).map_err(|_| Error::SystemUnlock)?);
        Ok(out)
    }

    pub fn open(blob: &[u8], interactive: bool) -> Result<Option<Key>> {
        let mut key = Key::new([0; 32]);
        // SAFETY: both buffers are valid for the given lengths, the text ends with a zero.
        let length = unsafe {
            kep_system_open(
                blob.as_ptr(),
                blob.len() as isize,
                REASON.as_ptr(),
                interactive,
                key.as_mut_ptr(),
                key.len() as isize,
            )
        };
        match length {
            32 => Ok(Some(key)),
            CANCELLED => Ok(None),
            _ => Err(Error::SystemUnlock),
        }
    }

    fn text(text: &str) -> Result<CString> {
        CString::new(text).map_err(|_| Error::NoHome)
    }

    /// Make an application open files with these extensions. Not for the main thread.
    pub fn open_files_with(bundle: &Path, extensions: &[&str]) -> Result<()> {
        let (bundle, extensions) =
            (text(bundle.to_str().ok_or(Error::NoHome)?)?, text(&extensions.join(","))?);
        // SAFETY: both texts end with a zero and live until the call returns.
        match unsafe { kep_system_open_files_with(bundle.as_ptr(), extensions.as_ptr()) } {
            0 => Ok(()),
            CANCELLED => {
                Err(Error::Unavailable("Система не отримала вашої згоди, файли відкриватимуться як раніше"))
            }
            _ => Err(Error::Unavailable("Системі не вдалося призначити програму для цих файлів")),
        }
    }

    pub fn opens_files(bundle: &Path, extensions: &[&str]) -> bool {
        let Some((bundle, extensions)) =
            bundle.to_str().and_then(|b| Some((text(b).ok()?, text(&extensions.join(",")).ok()?)))
        else {
            return false;
        };
        // SAFETY: both texts end with a zero and live until the call returns.
        unsafe { kep_system_opens_files(bundle.as_ptr(), extensions.as_ptr()) }
    }

    type Callback = Box<dyn Fn() + Send + Sync>;
    static CALLBACK: OnceLock<Callback> = OnceLock::new();

    /// Tells when the screen is locked, the Mac falls asleep or another user takes over.
    pub fn watch(callback: impl Fn() + Send + Sync + 'static) {
        extern "C" fn call() {
            if let Some(callback) = CALLBACK.get() {
                callback();
            }
        }
        if CALLBACK.set(Box::new(callback)).is_ok() {
            // SAFETY: the function stays valid for the whole life of the program.
            unsafe { kep_system_watch(call) }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::{Error, Key, Kind, Result};

    pub fn kind() -> Kind {
        Kind::Unavailable
    }
    pub fn seal(_: &[u8]) -> Result<Vec<u8>> {
        Err(Error::SystemUnlock)
    }
    pub fn open(_: &[u8], _: bool) -> Result<Option<Key>> {
        Err(Error::SystemUnlock)
    }
    pub fn set_icon(_: &[u8]) {}
    pub fn watch(_: impl Fn() + Send + Sync + 'static) {}
    pub fn open_files_with(_: &std::path::Path, _: &[&str]) -> Result<()> {
        Err(Error::Unavailable("На цій системі поки не підтримується"))
    }
    pub fn opens_files(_: &std::path::Path, _: &[&str]) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_key_belongs_to_one_vault_and_needs_the_user() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_enabled(dir.path()) && !fits(dir.path(), "salt"));
        let key = Key::new([5; 32]);
        // Machines without a Secure Enclave, such as CI, cannot go further.
        if kind() == Kind::Unavailable {
            assert!(enable(dir.path(), &key, "salt").is_err());
            return;
        }
        enable(dir.path(), &key, "salt").unwrap();
        assert!(is_enabled(dir.path()) && fits(dir.path(), "salt") && !fits(dir.path(), "other"));
        let data = STANDARD.decode(load(dir.path()).unwrap().data).unwrap();
        // The key is not inside, and nobody gets it without the prompt.
        assert!(!data.windows(8).any(|w| w == [5; 8]));
        assert!(!matches!(native::open(&data, false), Ok(Some(_))));
        disable(dir.path()).unwrap();
        disable(dir.path()).unwrap();
        assert!(!is_enabled(dir.path()));
    }
}
