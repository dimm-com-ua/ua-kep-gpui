//! Authenticated encryption of files in the document library.
use super::{Error, Result};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

const MAGIC: &[u8] = b"UAKEPDOC\x01";
const NONCE: usize = 24;
/// How much longer an encrypted file is.
pub const OVERHEAD: u64 = (MAGIC.len() + NONCE + 16) as u64;

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Crypto)?;
    Ok(bytes)
}

pub fn cipher(key: &Key) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new((&**key).into())
}

/// `place` ties the contents to where they belong, so files cannot be swapped.
pub fn seal(key: &Key, place: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let nonce: [u8; NONCE] = random()?;
    let payload = Payload { msg: plain, aad: place.as_bytes() };
    let data = cipher(key).encrypt(&XNonce::from(nonce), payload).map_err(|_| Error::Crypto)?;
    Ok([MAGIC, &nonce, &data].concat())
}

pub fn open(key: &Key, place: &str, sealed: &[u8]) -> Result<Vec<u8>> {
    let damaged = || Error::Damaged("файл документа не вдалося розшифрувати".into());
    let rest = sealed.strip_prefix(MAGIC).ok_or_else(damaged)?;
    let (nonce, data) = rest.split_first_chunk::<NONCE>().ok_or_else(damaged)?;
    let payload = Payload { msg: data, aad: place.as_bytes() };
    cipher(key).decrypt(&XNonce::from(*nonce), payload).map_err(|_| damaged())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_in_its_place_with_its_key() {
        let key = Key::new([1; 32]);
        let sealed = seal(&key, "a", b"text").unwrap();
        assert_eq!(sealed.len() as u64, 4 + OVERHEAD);
        assert_eq!(open(&key, "a", &sealed).unwrap(), b"text");
        assert!(open(&key, "b", &sealed).is_err());
        assert!(open(&Key::new([2; 32]), "a", &sealed).is_err());
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(open(&key, "a", &changed).is_err());
        assert!(open(&key, "a", &sealed[..10]).is_err());
    }
}
