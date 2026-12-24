//! The storage folder: the vault and the documents. It can be moved anywhere, for example
//! to iCloud Drive, because everything inside is encrypted.
use super::{Error, Result, files, library::sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub const VAULT: &str = "vault.json";
pub const DOCUMENTS: &str = "documents";
/// Folder created inside the one the user picked.
const NAME: &str = "КЕП Документи";

/// What choosing a folder leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The folder already holds a storage, for example from another computer.
    Existing(PathBuf),
    /// The current storage will be moved to this new folder.
    New(PathBuf),
}

pub fn choose(picked: &Path) -> Result<Choice> {
    let inner = picked.join(NAME);
    for folder in [picked, &inner] {
        if folder.join(VAULT).exists() {
            return Ok(Choice::Existing(folder.into()));
        }
    }
    if inner.exists() && fs::read_dir(&inner)?.next().is_some() {
        return Err(Error::Unavailable("У вибраній теці вже є тека «КЕП Документи» з іншими файлами"));
    }
    Ok(Choice::New(inner))
}

/// Copy the storage and compare every file. The old one is not touched. Blocking.
pub fn copy(from: &Path, to: &Path) -> Result<()> {
    if to.starts_with(from.join(DOCUMENTS)) {
        return Err(Error::Unavailable("Оберіть теку поза теперішнім сховищем"));
    }
    files::create_private_dir(to)?;
    let result = copy_file(&from.join(VAULT), &to.join(VAULT))
        .and_then(|()| copy_dir(&from.join(DOCUMENTS), &to.join(DOCUMENTS)));
    if result.is_err() {
        // Only what was created above, the folder was new.
        fs::remove_file(to.join(VAULT)).ok();
        fs::remove_dir_all(to.join(DOCUMENTS)).ok();
        fs::remove_dir(to).ok();
    }
    result
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    files::create_private_dir(to)?;
    if !from.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else if kind.is_file() {
            copy_file(&entry.path(), &target)?;
        }
    }
    Ok(())
}

fn copy_file(from: &Path, to: &Path) -> Result<()> {
    let bytes = fs::read(from)?;
    files::write(to, &bytes)?;
    if sha256(&fs::read(to)?) != sha256(&bytes) {
        return Err(Error::Damaged(to.display().to_string()));
    }
    Ok(())
}

/// Put the old copy into the system trash after a move. Other files in the folder stay.
pub fn discard(folder: &Path) -> Result<()> {
    for name in [VAULT, DOCUMENTS] {
        let path = folder.join(name);
        if path.exists() {
            files::trash(&path)?;
        }
    }
    // Succeeds only if nothing else is inside. The home folder has settings in it.
    fs::remove_dir(folder).ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_everything_or_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("from");
        fs::create_dir_all(from.join("documents/a")).unwrap();
        fs::write(from.join("vault.json"), "vault").unwrap();
        fs::write(from.join("documents/a/x.bin"), "file").unwrap();
        fs::write(from.join("settings.json"), "local").unwrap();

        let Choice::New(to) = choose(dir.path()).unwrap() else { panic!() };
        copy(&from, &to).unwrap();
        assert_eq!(fs::read(to.join("documents/a/x.bin")).unwrap(), b"file");
        assert!(!to.join("settings.json").exists() && from.join("vault.json").exists());
        // Both ways of pointing at a storage find it.
        assert_eq!(choose(dir.path()).unwrap(), Choice::Existing(to.clone()));
        assert_eq!(choose(&to).unwrap(), Choice::Existing(to));

        assert!(copy(&from, &from.join("documents/inside")).is_err());
        let missing = dir.path().join("missing");
        let target = dir.path().join("target");
        assert!(copy(&missing, &target).is_err());
        assert!(!target.exists());
    }

    #[test]
    fn does_not_mix_with_other_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(NAME)).unwrap();
        assert!(matches!(choose(dir.path()).unwrap(), Choice::New(_)));
        fs::write(dir.path().join(NAME).join("photo.jpg"), "x").unwrap();
        assert!(choose(dir.path()).is_err());
    }
}
