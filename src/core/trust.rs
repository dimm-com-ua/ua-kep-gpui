//! Root certificates and the directory of providers from the Central Certification
//! Authority (ЦЗО).
//!
//! The library compares the roots with built-in fingerprints, so a substituted bundle is
//! rejected. The directory only tells where to ask, it never makes anything trusted.
use super::{Error, Result, files};
use std::{
    path::Path,
    time::{Duration, SystemTime},
};
use ua_kep::asice::trust::{CaDirectory, TrustStore};

const BUNDLE: &str = "czo.p7b";
const DIRECTORY: &str = "CAs.json";
const DIRECTORY_URL: &str = "https://czo.gov.ua/download/certificates/CAs.json";
/// New providers and certificates appear rarely, once a week is enough.
const FRESH: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Files saved earlier in the data folder, if any.
pub fn load(home: &Path) -> Result<Option<TrustStore>> {
    let bundle = home.join(BUNDLE);
    if !bundle.exists() {
        return Ok(None);
    }
    let store = TrustStore::czo(&files::read(&bundle)?)?;
    // Without the directory signatures can still be checked.
    let directory = files::read(&home.join(DIRECTORY)).ok().and_then(|b| CaDirectory::from_json(&b).ok());
    Ok(Some(store.with_directory(directory.unwrap_or_default())))
}

/// Whether it is time to download the files again.
pub fn is_stale(home: &Path) -> bool {
    [BUNDLE, DIRECTORY].iter().any(|name| {
        let changed = std::fs::metadata(home.join(name)).and_then(|m| m.modified());
        // A time in the future means the clock was moved, better download again.
        changed.ok().and_then(|t| SystemTime::now().duration_since(t).ok()).is_none_or(|age| age > FRESH)
    })
}

/// Download and check both files, then replace the saved ones. Blocking.
pub fn download(home: &Path) -> Result<TrustStore> {
    let agent = agent(Duration::from_secs(30));
    let get = |url: &str, limit: u64| {
        let failed = |e: ureq::Error| Error::Download(e.to_string());
        let mut response = agent.get(url).call().map_err(failed)?;
        // Redirects are not followed, so anything else is not the file.
        if response.status() != 200 {
            return Err(Error::Download(response.status().to_string()));
        }
        response.body_mut().with_config().limit(limit).read_to_vec().map_err(failed)
    };
    let directory = get(DIRECTORY_URL, 1024 * 1024)?;
    let bundle = get(TrustStore::CZO_BUNDLE_URL, 16 * 1024 * 1024)?;
    let store = TrustStore::czo(&bundle)?.with_directory(CaDirectory::from_json(&directory)?);
    files::write(&home.join(BUNDLE), &bundle)?;
    files::write(&home.join(DIRECTORY), &directory)?;
    Ok(store)
}

/// HTTPS only and without redirects: requests go exactly where intended.
pub(super) fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(timeout))
        .build()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_foreign_bundle() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path()).unwrap().is_none());
        std::fs::write(dir.path().join(BUNDLE), crate::core::testing::BUNDLE).unwrap();
        assert!(load(dir.path()).is_err());
    }

    #[test]
    fn old_and_missing_files_are_stale() {
        let dir = tempfile::tempdir().unwrap();
        assert!(is_stale(dir.path()));
        for name in [BUNDLE, DIRECTORY] {
            std::fs::write(dir.path().join(name), "x").unwrap();
        }
        assert!(!is_stale(dir.path()));
        let old = SystemTime::now() - FRESH - Duration::from_secs(60);
        std::fs::File::open(dir.path().join(BUNDLE)).unwrap().set_modified(old).unwrap();
        assert!(is_stale(dir.path()));
    }

    #[test]
    #[ignore = "needs the network"]
    fn official_files_match_built_in_roots() {
        let dir = tempfile::tempdir().unwrap();
        download(dir.path()).unwrap();
        let store = load(dir.path()).unwrap().unwrap();
        assert!(store.directory().by_edrpou("43005393").is_some());
        assert!(!is_stale(dir.path()));
    }
}
