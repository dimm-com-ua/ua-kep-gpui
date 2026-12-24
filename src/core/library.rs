//! Local document storage.
//!
//! Every document is a folder named by a stable UUID. Inside are the encrypted manifest
//! `document.bin` and one encrypted file for the original and for every signature. Names,
//! roles and hashes are only in the manifest, so the folder can lie in somebody's cloud.
//! The key comes from the vault, see [`super::vault`].
//!
//! The ids and SHA-256 hashes are what a future sync with a cloud (Izvora) needs to
//! compare copies: it can work on top of this folder without changing the format.
//!
//! The first version of the app kept plain files next to `document.json`.
//! [`Library::encrypt_plain`] converts them.
use super::{
    Error, Result,
    crypto::{self, Key},
    files,
    organize::{self, Folder, Folders},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};
use uuid::Uuid;

const MANIFEST: &str = "document.bin";
const PLAIN_MANIFEST: &str = "document.json";
/// Encrypted list of folders, next to the documents.
const FOLDERS: &str = "folders.bin";
const VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The file the user added.
    Original,
    /// A detached signature of the original.
    Signature,
    /// A signed copy: PDF, ASiC-E or CMS with the document inside.
    Signed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFile {
    pub name: String,
    pub role: Role,
    pub size: u64,
    pub sha256: String,
    pub added: Timestamp,
    /// Name of the encrypted file on disk. Nil in the plain format.
    #[serde(default)]
    pub blob: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    pub version: u32,
    pub id: Uuid,
    pub name: String,
    pub created: Timestamp,
    pub updated: Timestamp,
    pub files: Vec<StoredFile>,
    /// The folder it is shown in, absent at the top.
    #[serde(default)]
    pub folder: Option<Uuid>,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl Document {
    pub fn original(&self) -> Option<&StoredFile> {
        self.files.iter().find(|f| f.role == Role::Original)
    }
    pub fn is_signed(&self) -> bool {
        self.files.iter().any(|f| f.role != Role::Original)
    }
}

pub struct Library {
    root: PathBuf,
    /// Absent while the vault is locked.
    key: Option<Key>,
}

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

impl Library {
    pub fn open(root: PathBuf, key: Key) -> Result<Self> {
        files::create_private_dir(&root)?;
        Ok(Self { root, key: Some(key) })
    }

    /// Stands in while the vault is locked, every operation fails.
    pub fn locked() -> Self {
        Self { root: PathBuf::new(), key: None }
    }

    fn key(&self) -> Result<&Key> {
        self.key.as_ref().ok_or(Error::Unavailable("Сховище заблоковано"))
    }

    fn dir(&self, id: Uuid) -> PathBuf {
        self.root.join(id.to_string())
    }
    fn blob(&self, id: Uuid, file: &StoredFile) -> PathBuf {
        self.dir(id).join(format!("{}.bin", file.blob))
    }

    fn ids(&self) -> Result<Vec<Uuid>> {
        self.key()?;
        let mut ids = vec![];
        for entry in fs::read_dir(&self.root)? {
            ids.extend(entry?.file_name().to_str().and_then(|n| Uuid::parse_str(n).ok()));
        }
        Ok(ids)
    }

    /// Newest first. Folders that cannot be read are counted, not hidden.
    pub fn list(&self) -> Result<(Vec<Document>, usize)> {
        let (mut documents, mut damaged) = (vec![], 0);
        for id in self.ids()? {
            match self.get(id) {
                Ok(document) => documents.push(document),
                Err(_) => damaged += 1,
            }
        }
        documents.sort_by(|a, b| b.updated.cmp(&a.updated).then(a.id.cmp(&b.id)));
        Ok((documents, damaged))
    }

    pub fn get(&self, id: Uuid) -> Result<Document> {
        let key = self.key()?;
        let sealed = fs::read(self.dir(id).join(MANIFEST)).map_err(not_found)?;
        parse(&crypto::open(key, &manifest_place(id), &sealed)?, id, VERSION)
    }

    pub fn add(&self, name: &str, bytes: &[u8]) -> Result<Document> {
        self.key()?;
        let now = Timestamp::now();
        let name = files::safe_name(name);
        let mut document = Document {
            version: VERSION,
            id: Uuid::new_v4(),
            name: name.clone(),
            created: now,
            updated: now,
            files: vec![],
            folder: None,
            tags: vec![],
        };
        files::create_private_dir(&self.dir(document.id))?;
        self.store(&mut document, &name, Role::Original, bytes)?;
        Ok(document)
    }

    /// Put the document into a folder, `None` is the top.
    pub fn place(&self, id: Uuid, folder: Option<Uuid>) -> Result<()> {
        if folder.is_some_and(|f| !self.folders().is_ok_and(|all| all.get(f).is_some())) {
            return Err(Error::NoFolder);
        }
        let mut document = self.get(id)?;
        document.folder = folder;
        self.write_manifest(&document)
    }

    pub fn set_tags(&self, id: Uuid, tags: Vec<String>) -> Result<()> {
        let mut document = self.get(id)?;
        document.tags = tags;
        self.write_manifest(&document)
    }

    /// The document that already has this file, as the original or as a signature.
    pub fn find(&self, bytes: &[u8]) -> Result<Option<Uuid>> {
        let hash = sha256(bytes);
        let has = |d: &Document| d.files.iter().any(|f| f.sha256 == hash);
        Ok(self.list()?.0.iter().find(|d| has(d)).map(|d| d.id))
    }

    pub fn folders(&self) -> Result<Folders> {
        let key = self.key()?;
        match fs::read(self.root.join(FOLDERS)) {
            Ok(sealed) => serde_json::from_slice(&crypto::open(key, FOLDERS, &sealed)?)
                .map_err(|e| Error::Damaged(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Folders::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Always starts from what is on disk now. A damaged list is never overwritten.
    fn change_folders<T>(&self, change: impl FnOnce(&mut Folders) -> Result<T>) -> Result<T> {
        let mut folders = self.folders()?;
        let result = change(&mut folders)?;
        let plain = serde_json::to_vec(&folders).map_err(|e| Error::Damaged(e.to_string()))?;
        files::write(&self.root.join(FOLDERS), &crypto::seal(self.key()?, FOLDERS, &plain)?)?;
        Ok(result)
    }

    pub fn add_folder(&self, name: &str, parent: Option<Uuid>) -> Result<Uuid> {
        self.change_folders(|folders| {
            let folder =
                Folder { id: Uuid::new_v4(), name: free_folder(folders, name, parent, None)?, parent };
            let id = folder.id;
            folders.0.push(folder);
            Ok(id)
        })
    }

    pub fn rename_folder(&self, id: Uuid, name: &str) -> Result<()> {
        self.change_folders(|folders| {
            let parent = folders.parent(folders.get(id).ok_or(Error::NoFolder)?);
            let name = free_folder(folders, name, parent, Some(id))?;
            folders.0.iter_mut().filter(|f| f.id == id).for_each(|f| f.name = name.clone());
            Ok(())
        })
    }

    pub fn move_folder(&self, id: Uuid, parent: Option<Uuid>) -> Result<()> {
        self.change_folders(|folders| {
            let name = folders.get(id).ok_or(Error::NoFolder)?.name.clone();
            if parent.is_some_and(|p| folders.is_inside(p, id)) {
                return Err(Error::Unavailable("Теку не можна перемістити в неї саму"));
            }
            free_folder(folders, &name, parent, Some(id))?;
            folders.0.iter_mut().filter(|f| f.id == id).for_each(|f| f.parent = parent);
            Ok(())
        })
    }

    /// Remove only the folder: documents and folders in it move one level up.
    pub fn remove_folder(&self, id: Uuid) -> Result<()> {
        let folders = self.folders()?;
        let parent = folders.parent(folders.get(id).ok_or(Error::NoFolder)?);
        // Documents first: if this is interrupted, the folder is still there.
        for document in self.list()?.0.iter().filter(|d| d.folder == Some(id)) {
            self.place(document.id, parent)?;
        }
        self.change_folders(|folders| {
            folders.0.retain(|f| f.id != id);
            folders.0.iter_mut().filter(|f| f.parent == Some(id)).for_each(|f| f.parent = parent);
            Ok(())
        })
    }

    /// Add a file, or replace the one named `replace` by a version with more signatures.
    pub fn attach(
        &self,
        id: Uuid,
        name: &str,
        role: Role,
        bytes: &[u8],
        replace: Option<&str>,
    ) -> Result<Document> {
        let mut document = self.get(id)?;
        match replace {
            Some(old) => {
                let at = document.files.iter().position(|f| f.name == old && f.role != Role::Original);
                let replaced = document.files.remove(at.ok_or(Error::NoDocument)?);
                self.store(&mut document, old, role, bytes)?;
                // Nothing refers to it any more, a leftover would do no harm.
                fs::remove_file(self.blob(id, &replaced)).ok();
            }
            None => {
                let name = free_name(&document, &files::safe_name(name));
                self.store(&mut document, &name, role, bytes)?;
            }
        }
        Ok(document)
    }

    /// The user supplied the document that a lone detached signature belongs to.
    pub fn supply_original(&self, id: Uuid, name: &str, bytes: &[u8]) -> Result<Document> {
        let mut document = self.get(id)?;
        for file in &mut document.files {
            file.role = Role::Signature;
        }
        let name = free_name(&document, &files::safe_name(name));
        document.name = name.clone();
        self.store(&mut document, &name, Role::Original, bytes)?;
        Ok(document)
    }

    /// The document changes only when its manifest is replaced, which is the last step.
    fn store(&self, document: &mut Document, name: &str, role: Role, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 > files::MAX_FILE {
            return Err(Error::TooLarge);
        }
        let now = Timestamp::now();
        let file = StoredFile {
            name: name.into(),
            role,
            size: bytes.len() as u64,
            sha256: sha256(bytes),
            added: now,
            blob: Uuid::new_v4(),
        };
        self.write_blob(document.id, &file, bytes)?;
        document.files.push(file);
        document.updated = now;
        self.write_manifest(document)
    }

    fn write_blob(&self, id: Uuid, file: &StoredFile, bytes: &[u8]) -> Result<()> {
        files::write(&self.blob(id, file), &crypto::seal(self.key()?, &file_place(id, file), bytes)?)
    }
    fn write_manifest(&self, document: &Document) -> Result<()> {
        let manifest = serde_json::to_vec(document).map_err(|e| Error::Damaged(e.to_string()))?;
        let sealed = crypto::seal(self.key()?, &manifest_place(document.id), &manifest)?;
        files::write(&self.dir(document.id).join(MANIFEST), &sealed)
    }

    /// Decrypt a file and make sure it is the one from the manifest.
    pub fn read(&self, id: Uuid, file: &StoredFile) -> Result<Vec<u8>> {
        let sealed = files::read_up_to(&self.blob(id, file), files::MAX_FILE + crypto::OVERHEAD)?;
        let bytes = crypto::open(self.key()?, &file_place(id, file), &sealed)?;
        if sha256(&bytes) != file.sha256 {
            return Err(Error::Damaged(file.name.clone()));
        }
        Ok(bytes)
    }

    /// Move the document to the system trash. It stays encrypted there, and comes back
    /// if its folder is put back.
    pub fn trash(&self, id: Uuid) -> Result<()> {
        self.key()?;
        files::trash(&self.dir(id))
    }

    /// Encrypt documents of the first version of the app and remove their plain files.
    /// A document that cannot be converted stays as it was. Safe to interrupt: plain files
    /// go only after the encrypted copy has been read back. Returns converted and failed.
    pub fn encrypt_plain(&self) -> Result<(usize, usize)> {
        let (mut converted, mut failed) = (0, 0);
        for id in self.ids()? {
            if self.dir(id).join(PLAIN_MANIFEST).exists() {
                match self.encrypt_one(id) {
                    Ok(()) => converted += 1,
                    Err(_) => failed += 1,
                }
            }
        }
        Ok((converted, failed))
    }

    fn encrypt_one(&self, id: Uuid) -> Result<()> {
        let dir = self.dir(id);
        let plain = parse(&fs::read(dir.join(PLAIN_MANIFEST))?, id, 1)?;
        // Otherwise an earlier run was interrupted after the encrypted copy was complete.
        if !dir.join(MANIFEST).exists() {
            let mut document = Document { version: VERSION, ..plain.clone() };
            for file in &mut document.files {
                let bytes = files::read(&dir.join(&file.name))?;
                if sha256(&bytes) != file.sha256 {
                    return Err(Error::Damaged(file.name.clone()));
                }
                file.blob = Uuid::new_v4();
                self.write_blob(id, file, &bytes)?;
            }
            self.write_manifest(&document)?;
        }
        let document = self.get(id)?;
        for file in &document.files {
            self.read(id, file)?;
        }
        for file in &plain.files {
            match fs::remove_file(dir.join(&file.name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(fs::remove_file(dir.join(PLAIN_MANIFEST))?)
    }
}

/// Check the name of a folder. Two folders in one place cannot have the same name.
fn free_folder(folders: &Folders, name: &str, parent: Option<Uuid>, own: Option<Uuid>) -> Result<String> {
    let name = organize::clean(name);
    if name.is_empty() {
        return Err(Error::Unavailable("Введіть назву теки"));
    }
    if parent.is_some_and(|p| folders.get(p).is_none()) {
        return Err(Error::NoFolder);
    }
    let same = |f: &&Folder| Some(f.id) != own && f.name.to_lowercase() == name.to_lowercase();
    match folders.children(parent).iter().any(same) {
        true => Err(Error::Unavailable("Тека з такою назвою тут уже є")),
        false => Ok(name),
    }
}

fn manifest_place(id: Uuid) -> String {
    format!("document|{id}")
}
fn file_place(id: Uuid, file: &StoredFile) -> String {
    format!("file|{id}|{}", file.blob)
}

fn not_found(e: std::io::Error) -> Error {
    match e.kind() {
        std::io::ErrorKind::NotFound => Error::NoDocument,
        _ => e.into(),
    }
}

fn parse(manifest: &[u8], id: Uuid, version: u32) -> Result<Document> {
    let document: Document = serde_json::from_slice(manifest).map_err(|e| Error::Damaged(e.to_string()))?;
    let plain = |name: &str| files::safe_name(name) == name && name != PLAIN_MANIFEST;
    let valid = document.version == version
        && document.id == id
        // In the plain format names were paths, so they must not lead anywhere else.
        && (version != 1 || document.files.iter().all(|f| plain(&f.name)));
    if valid { Ok(document) } else { Err(Error::Damaged(id.to_string())) }
}

fn free_name(document: &Document, name: &str) -> String {
    let taken = |name: &str| document.files.iter().any(|f| f.name.eq_ignore_ascii_case(name));
    if !taken(name) {
        return name.into();
    }
    let (stem, extension) = match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    };
    (2..)
        .map(|n| format!("{stem} ({n}){extension}"))
        .find(|name| !taken(name))
        .expect("an unused number exists")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn library() -> (tempfile::TempDir, Library) {
        let dir = tempfile::tempdir().unwrap();
        let library = Library::open(dir.path().join("documents"), Key::new([7; 32])).unwrap();
        (dir, library)
    }

    #[test]
    fn keeps_documents_and_signatures_together() {
        let (_dir, library) = library();
        let doc = library.add("Договір.pdf", b"one").unwrap();
        let doc = library.attach(doc.id, "Договір.pdf.p7s", Role::Signature, b"sig", None).unwrap();
        let doc = library.attach(doc.id, "Договір.pdf.p7s", Role::Signature, b"other", None).unwrap();
        let names: Vec<_> = doc.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Договір.pdf", "Договір.pdf.p7s", "Договір.pdf (2).p7s"]);

        let doc =
            library.attach(doc.id, "ignored", Role::Signature, b"both", Some("Договір.pdf.p7s")).unwrap();
        assert_eq!(doc.files.len(), 3);
        // Three files and the manifest, the replaced one is gone.
        assert_eq!(fs::read_dir(library.dir(doc.id)).unwrap().count(), 4);
        let (list, damaged) = library.list().unwrap();
        assert_eq!((list.len(), damaged), (1, 0));
        assert!(list[0].is_signed());
        assert_eq!(library.read(doc.id, doc.files.last().unwrap()).unwrap(), b"both");
        // The original can never be replaced.
        assert!(library.attach(doc.id, "x", Role::Signed, b"x", Some("Договір.pdf")).is_err());
    }

    /// Every byte the library leaves on disk, with file names.
    fn everything(dir: &Path) -> Vec<u8> {
        let mut all = vec![];
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            all.extend(path.file_name().unwrap().as_encoded_bytes());
            all.extend(if path.is_dir() { everything(&path) } else { fs::read(&path).unwrap() });
        }
        all
    }
    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn folders_hold_documents_and_never_delete_them() {
        let (dir, library) = library();
        let work = library.add_folder(" Робота ", None).unwrap();
        let year = library.add_folder("2026", Some(work)).unwrap();
        assert!(library.add_folder("робота", None).is_err() && library.add_folder("  ", None).is_err());
        let doc = library.add("a.txt", b"one").unwrap();
        library.place(doc.id, Some(year)).unwrap();
        library.set_tags(doc.id, vec!["Офіс".into()]).unwrap();
        assert!(library.place(doc.id, Some(Uuid::new_v4())).is_err());
        assert!(
            library.move_folder(work, Some(year)).is_err() && library.move_folder(work, Some(work)).is_err()
        );
        // Signing keeps the place and the tags.
        let doc = library.attach(doc.id, "a.p7s", Role::Signature, b"sig", None).unwrap();
        assert_eq!((doc.folder, doc.tags), (Some(year), vec!["Офіс".to_string()]));
        library.rename_folder(work, "Архів").unwrap();
        assert_eq!(library.folders().unwrap().path(year), "Архів / 2026");
        assert!(!contains(&everything(dir.path()), "Архів".as_bytes()));

        library.remove_folder(year).unwrap();
        assert_eq!(library.get(doc.id).unwrap().folder, Some(work));
        library.remove_folder(work).unwrap();
        assert_eq!(library.get(doc.id).unwrap().folder, None);
        assert_eq!(library.folders().unwrap(), Folders::default());
        assert_eq!(library.find(b"sig").unwrap(), Some(doc.id));
        assert_eq!(library.find(b"other").unwrap(), None);
    }

    #[test]
    fn a_damaged_folder_list_is_not_overwritten() {
        let (_dir, library) = library();
        fs::write(library.root.join(FOLDERS), b"damaged").unwrap();
        assert!(library.folders().is_err() && library.add_folder("a", None).is_err());
        assert_eq!(fs::read(library.root.join(FOLDERS)).unwrap(), b"damaged");
    }

    #[test]
    fn documents_saved_before_folders_and_tags_still_open() {
        let (_dir, library) = library();
        let doc = library.add("a.txt", b"one").unwrap();
        let mut old = serde_json::to_value(&doc).unwrap();
        old.as_object_mut().unwrap().retain(|k, _| k != "folder" && k != "tags");
        let sealed =
            crypto::seal(library.key().unwrap(), &manifest_place(doc.id), old.to_string().as_bytes())
                .unwrap();
        files::write(&library.dir(doc.id).join(MANIFEST), &sealed).unwrap();
        assert_eq!(library.get(doc.id).unwrap(), doc);
    }

    #[test]
    fn nothing_readable_is_left_on_disk() {
        let (dir, library) = library();
        library.add("Secret name.txt", b"secret contents").unwrap();
        let all = everything(dir.path());
        assert!(!contains(&all, b"Secret name") && !contains(&all, b"secret contents"));
        assert!(!contains(&all, sha256(b"secret contents").as_bytes()));
    }

    #[test]
    fn notices_outside_changes() {
        let (_dir, library) = library();
        let doc = library.add("a.txt", b"one").unwrap();
        let other = library.add("b.txt", b"two").unwrap();
        // A file of another document in its place.
        let (from, to) = (library.blob(other.id, &other.files[0]), library.blob(doc.id, &doc.files[0]));
        fs::copy(from, to).unwrap();
        assert!(matches!(library.read(doc.id, &doc.files[0]), Err(Error::Damaged(_))));
        fs::copy(library.dir(other.id).join(MANIFEST), library.dir(doc.id).join(MANIFEST)).unwrap();
        assert_eq!(library.list().unwrap().1, 1);
    }

    #[test]
    fn a_locked_library_refuses_everything() {
        let library = Library::locked();
        assert!(library.list().is_err() && library.add("a", b"b").is_err());
        assert!(library.get(Uuid::new_v4()).is_err() && library.trash(Uuid::new_v4()).is_err());
    }

    /// Documents the way the first version of the app wrote them.
    fn plain(library: &Library, id: Uuid, name: &str, bytes: &[u8]) {
        let dir = library.dir(id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(files::safe_name(name)), bytes).unwrap();
        let manifest = format!(
            r#"{{"version":1,"id":"{id}","name":"{name}","created":"2026-12-24T15:00:00Z",
                "updated":"2026-12-24T15:00:00Z","files":[{{"name":"{name}","role":"original",
                "size":{},"sha256":"{}","added":"2026-12-24T15:00:00Z"}}]}}"#,
            bytes.len(),
            sha256(bytes)
        );
        fs::write(dir.join(PLAIN_MANIFEST), manifest).unwrap();
    }

    #[test]
    fn plain_documents_are_encrypted_once() {
        let (dir, library) = library();
        let id = Uuid::new_v4();
        plain(&library, id, "Old name.txt", b"old contents");
        assert_eq!(library.encrypt_plain().unwrap(), (1, 0));
        let doc = library.get(id).unwrap();
        assert_eq!(doc.name, "Old name.txt");
        assert_eq!(library.read(id, &doc.files[0]).unwrap(), b"old contents");
        let all = everything(dir.path());
        assert!(!contains(&all, b"Old name") && !contains(&all, b"old contents"));
        assert_eq!(library.encrypt_plain().unwrap(), (0, 0));

        // Interrupted before the plain files were removed: later changes must survive.
        library.attach(id, "s.p7s", Role::Signature, b"sig", None).unwrap();
        plain(&library, id, "Old name.txt", b"old contents");
        assert_eq!(library.encrypt_plain().unwrap(), (1, 0));
        assert_eq!(library.get(id).unwrap().files.len(), 2);
        assert!(!library.dir(id).join("Old name.txt").exists());
    }

    #[test]
    fn plain_documents_that_cannot_be_converted_stay() {
        let (_dir, library) = library();
        let (changed, outside) = (Uuid::new_v4(), Uuid::new_v4());
        plain(&library, changed, "a.txt", b"one");
        fs::write(library.dir(changed).join("a.txt"), b"two").unwrap();
        plain(&library, outside, "../a.txt", b"one");
        assert_eq!(library.encrypt_plain().unwrap(), (0, 2));
        assert_eq!(fs::read(library.dir(changed).join("a.txt")).unwrap(), b"two");
        assert!(library.dir(outside).join(PLAIN_MANIFEST).exists());
        assert_eq!(library.list().unwrap(), (vec![], 2));
    }
}
