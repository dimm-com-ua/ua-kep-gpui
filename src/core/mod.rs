pub mod archive;
pub mod associate;
pub mod certs;
pub mod crypto;
pub mod discovery;
pub mod error;
pub mod files;
pub mod level;
pub mod library;
pub mod organize;
pub mod preview;
pub mod settings;
pub mod signing;
pub mod storage;
pub mod system;
pub mod trust;
pub mod vault;
pub mod verify;

#[cfg(test)]
pub mod testing;

pub use error::{Error, Result};

use std::path::PathBuf;

/// Where the app keeps its data. `UA_KEP_GPUI_HOME` moves it, for tests and demos.
pub fn home() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("UA_KEP_GPUI_HOME") {
        return Ok(path.into());
    }
    directories::ProjectDirs::from("ua", "kep", "ua-kep-gpui")
        .map(|dirs| dirs.data_dir().to_owned())
        .ok_or(Error::NoHome)
}
