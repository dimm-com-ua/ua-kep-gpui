use super::{Result, files, level::Level};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Lock the vault after this many idle minutes.
    pub lock_after: u32,
    /// Level of new signatures offered first.
    pub level: Level,
    /// Before there were levels: ask for a timestamp. Only read.
    #[serde(skip_serializing)]
    timestamp: bool,
    /// Keep the certificates of ЦЗО and the list of providers up to date.
    pub update_roots: bool,
    /// Offer to ask providers for the certificates of a new key.
    pub find_certificates: bool,
    /// Lock the vault together with the screen and before sleep.
    pub lock_with_system: bool,
    /// Where the vault and the documents are, if not in the data folder.
    pub storage: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            lock_after: 10,
            level: Level::B,
            timestamp: false,
            update_roots: true,
            find_certificates: true,
            lock_with_system: true,
            storage: None,
        }
    }
}

impl Settings {
    /// Settings hold nothing valuable, so a damaged file means the defaults.
    pub fn load(path: &Path) -> Self {
        let read = std::fs::read(path).ok();
        let mut settings: Self = read.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if std::mem::take(&mut settings.timestamp) {
            settings.level = settings.level.max(Level::Lt);
        }
        if !Level::OFFERED.contains(&settings.level) {
            settings.level = Level::B;
        }
        settings.lock_after = settings.lock_after.clamp(1, 60);
        settings
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        files::write(path, &serde_json::to_vec_pretty(self).map_err(std::io::Error::from)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_old_timestamp_switch_becomes_a_level() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs_write(&path, r#"{"timestamp":true,"lock_after":30}"#);
        let settings = Settings::load(&path);
        assert_eq!((settings.level, settings.lock_after), (Level::Lt, 30));
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path), settings);
        fs_write(&path, r#"{"timestamp":false,"level":"Xl"}"#);
        assert_eq!(Settings::load(&path).level, Level::Xl);
    }

    fn fs_write(path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
    }
}
