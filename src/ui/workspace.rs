//! Application state and everything that changes it.
use super::{
    AddFiles, Data, LockVault,
    import_key::{ImportKey, Lookup, Outcome},
    unlock::Unlock,
    widgets,
};
use crate::core::{
    Error, Result,
    archive::{self, Node},
    associate, certs, files, level,
    library::{Document, Library, Role, StoredFile},
    organize::Folders,
    preview::{self, Content, ImageKind},
    settings::Settings,
    storage::{self, Choice},
    system, trust,
    vault::{KeyEntry, Vault},
    verify::{self, Check, Inner},
};
use gpui_kit::{
    assets::IconName,
    component::{
        ActiveTheme, Icon, Selectable, TitleBar, WindowExt,
        button::{Button, ButtonVariants},
        h_flex,
        input::{InputEvent, InputState, TextareaState},
        notification::Notification,
        spinner::Spinner,
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use ua_kep::{
    Certificate, DigestAlgorithm, Format, Status, VerificationReport,
    asice::trust::{Https, TrustStore},
};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Documents,
    Keys,
    Settings,
}

pub enum VaultState {
    /// Nothing is stored yet.
    Missing,
    /// The folder the user has chosen is not available now.
    Lost,
    Locked,
    Unlocked(Box<Vault>),
}

/// What is shown for the selected document.
pub enum View {
    Loading,
    Text { state: Entity<TextareaState>, cut: bool },
    Image(Arc<Image>),
    Pdf { bytes: Arc<Vec<u8>>, pages: usize, page: usize, image: Option<Arc<RenderImage>>, failed: bool },
    Message(SharedString),
}

pub struct Opened {
    pub document: Document,
    /// Signed files of the document in the order they were added.
    pub checks: Vec<(String, Check)>,
    /// Some signatures are still being checked, the document is already on screen.
    pub checking: bool,
    /// Documents found inside a signed container.
    pub inner: Vec<Inner>,
    /// The container whose files are shown as a tree.
    pub archive: Option<Archive>,
    pub view: View,
}

pub struct Archive {
    pub name: String,
    pub nodes: Vec<Node>,
    /// Lines whose files are hidden, by index.
    pub closed: HashSet<usize>,
    pub shown: Option<usize>,
    /// The container was made by signing, the document itself is another file.
    pub is_copy: bool,
}

impl Archive {
    fn new(name: String, nodes: Vec<Node>, is_copy: bool) -> Self {
        let shown = archive::first_document(&nodes);
        // Signatures are described on the right, their files are rarely needed.
        let all = archive::lines(&nodes, &|_| false);
        let closed =
            all.iter().filter(|l| l.node.service && l.node.data.is_none()).map(|l| l.index).collect();
        Self { name, nodes, closed, shown, is_copy }
    }

    fn entry(&self, index: usize) -> Option<&Node> {
        archive::lines(&self.nodes, &|_| false).into_iter().find(|l| l.index == index).map(|l| l.node)
    }

    fn content(&self) -> Option<Shown> {
        let node = self.entry(self.shown?)?;
        let bytes = node.data.as_ref()?.to_vec();
        let content =
            if node.children.is_empty() { preview::content(&node.name, &bytes) } else { Content::Container };
        Some(Shown { content, bytes })
    }
}

/// The original file of a document with its name.
type Original = Result<(String, Arc<Vec<u8>>)>;

/// What is needed to show a document, without checking its signatures.
struct Loaded {
    inner: Vec<Inner>,
    archive: Option<Archive>,
    /// Or why there is nothing to show.
    shown: std::result::Result<Shown, String>,
}
struct Shown {
    bytes: Vec<u8>,
    content: Content,
}

pub struct Workspace {
    data: Data,
    pub(super) page: Page,
    pub(super) library: Arc<Library>,
    pub(super) settings: Settings,
    pub(super) documents: Vec<Document>,
    pub(super) damaged: usize,
    pub(super) folders: Folders,
    /// New files and folders go here.
    pub(super) folder: Option<Uuid>,
    pub(super) closed_folders: HashSet<Uuid>,
    /// Only documents with all these tags are listed.
    pub(super) chosen_tags: HashSet<String>,
    pub(super) search: Entity<InputState>,
    pub(super) opened: Option<Opened>,
    /// Grows with every opening, so late results of an earlier one are dropped.
    generation: usize,
    /// The same for the signatures: files of an archive are shown without checking again.
    opening: usize,
    /// Results for the current certificates, by hashes of the signed file and its document.
    known_checks: HashMap<(String, String), Check>,
    pub(super) vault: VaultState,
    /// How the system can open this vault, if the user allowed it.
    pub(super) system: system::Kind,
    /// Folder with the vault and the documents.
    pub(super) storage: PathBuf,
    pub(super) moving: bool,
    /// Whether signed files are opened with this program. Unknown until checked.
    pub(super) association: Option<associate::State>,
    pub(super) associating: bool,
    /// The file whose signature is being checked over the network.
    pub(super) checking: Option<String>,
    /// The key whose certificate is being looked for.
    pub(super) searching: Option<Uuid>,
    pub(super) unlock: Entity<Unlock>,
    pub(super) store: Option<Arc<TrustStore>>,
    pub(super) downloading: bool,
    pub(super) focus: FocusHandle,
    /// Files the user added while the vault was locked.
    pending: Vec<PathBuf>,
    last_activity: Instant,
    _subscriptions: Vec<Subscription>,
    _tasks: Vec<Task<()>>,
}

impl Workspace {
    pub fn new(data: Data, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let home = data.home.clone();
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Назва або #тег"));
        let workspace = cx.entity().downgrade();
        let unlock = cx.new(|cx| Unlock::new(workspace, window, cx));
        let changed = cx.subscribe(&search, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        let store = trust::load(&home).unwrap_or_else(|_| {
            let text = "Збережені сертифікати ЦЗО застаріли або пошкоджені. Програма завантажить їх знову";
            window.push_notification(Notification::warning(text), cx);
            None
        });
        let settings = Settings::load(&home.join(SETTINGS));
        let mut this = Self {
            storage: settings.storage.clone().unwrap_or(home),
            settings,
            data,
            page: Page::Documents,
            library: Arc::new(Library::locked()),
            documents: vec![],
            damaged: 0,
            folders: Folders::default(),
            folder: None,
            closed_folders: HashSet::new(),
            chosen_tags: HashSet::new(),
            search,
            opened: None,
            generation: 0,
            opening: 0,
            known_checks: HashMap::new(),
            vault: VaultState::Locked,
            system: system::Kind::Unavailable,
            unlock,
            store: store.map(Arc::new),
            downloading: false,
            searching: None,
            moving: false,
            association: None,
            associating: false,
            checking: None,
            focus: cx.focus_handle(),
            pending: vec![],
            last_activity: Instant::now(),
            _subscriptions: vec![changed],
            _tasks: vec![
                Self::lock_when_idle(window, cx),
                Self::lock_with_screen(window, cx),
                Self::keep_roots_fresh(window, cx),
            ],
        };
        this.look_for_vault(cx);
        this.focus.focus(window, cx);
        // Ask at once, the user has just opened the program.
        if this.system != system::Kind::Unavailable {
            this.unlock.update(cx, |_, cx| {
                cx.defer_in(window, |unlock, window, cx| unlock.ask_system(window, cx));
            });
        }
        this
    }

    fn lock_when_idle(window: &mut Window, cx: &mut Context<Self>) -> Task<()> {
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(5)).await;
                if this.update_in(cx, |this, window, cx| this.lock_if_idle(window, cx)).is_err() {
                    break;
                }
            }
        })
    }

    fn lock_with_screen(window: &mut Window, cx: &mut Context<Self>) -> Task<()> {
        let (send, receive) = async_channel::unbounded();
        // Tests run without the main loop of the system.
        if !cfg!(test) {
            system::watch(move || {
                send.try_send(()).ok();
            });
        }
        cx.spawn_in(window, async move |this, cx| {
            while receive.recv().await.is_ok() {
                let lock = |this: &mut Self, window: &mut Window, cx: &mut Context<Self>| {
                    if this.settings.lock_with_system {
                        this.lock(window, cx);
                    }
                };
                if this.update_in(cx, lock).is_err() {
                    break;
                }
            }
        })
    }

    /// Download the files of ЦЗО when they are missing or old, then check every hour.
    fn keep_roots_fresh(window: &mut Window, cx: &mut Context<Self>) -> Task<()> {
        if cfg!(test) {
            return Task::ready(());
        }
        cx.spawn_in(window, async move |this, cx| {
            loop {
                let update = |this: &mut Self, window: &mut Window, cx: &mut Context<Self>| {
                    if this.settings.update_roots && !this.downloading && trust::is_stale(this.home()) {
                        this.download_roots(false, window, cx);
                    }
                };
                if this.update_in(cx, update).is_err() {
                    break;
                }
                cx.background_executor().timer(Duration::from_secs(60 * 60)).await;
            }
        })
    }

    /// Find out what is in the storage folder. The vault becomes locked or missing.
    pub(super) fn look_for_vault(&mut self, cx: &mut Context<Self>) {
        let path = self.vault_path();
        self.vault = if Vault::exists(&path) {
            VaultState::Locked
        } else if self.settings.storage.is_some() {
            VaultState::Lost
        } else {
            VaultState::Missing
        };
        let salt = Vault::salt(&path).ok();
        self.system = match salt.is_some_and(|salt| system::fits(self.home(), &salt)) {
            true => system::kind(),
            false => system::Kind::Unavailable,
        };
        cx.notify();
    }

    pub(super) fn vault_path(&self) -> PathBuf {
        self.storage.join(storage::VAULT)
    }
    /// Settings and other files that belong to this computer only.
    pub(super) fn home(&self) -> &Path {
        &self.data.home
    }

    pub(super) fn show_error(&self, error: &Error, window: &mut Window, cx: &mut Context<Self>) {
        window.push_notification(Notification::error(error.to_string()).autohide(false), cx);
    }

    pub(super) fn go(&mut self, page: Page, cx: &mut Context<Self>) {
        self.page = page;
        if page == Page::Settings {
            self.check_association(cx);
        }
        cx.notify();
    }

    // Documents

    pub(super) fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.library.list() {
            Ok((documents, damaged)) => (self.documents, self.damaged) = (documents, damaged),
            Err(e) => self.show_error(&e, window, cx),
        }
        match self.library.folders() {
            Ok(folders) => self.folders = folders,
            Err(e) => self.show_error(&e, window, cx),
        }
        cx.notify();
    }

    /// Ask for files with the system dialog.
    pub(super) fn pick(
        &mut self,
        prompt: &'static str,
        multiple: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, Vec<PathBuf>, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let options =
            PathPromptOptions { files: true, directories: false, multiple, prompt: Some(prompt.into()) };
        let paths = cx.prompt_for_paths(options);
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = paths.await {
                this.update_in(cx, |this, window, cx| then(this, paths, window, cx)).ok();
            }
        })
        .detach();
    }

    /// Sort files by what they are: documents, certificates or keys.
    pub fn open_paths(&mut self, paths: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) {
        if self.unlocked().is_none() {
            self.pending.extend(paths);
            if self.page == Page::Settings {
                self.page = Page::Documents;
            }
            return cx.notify();
        }
        let (secrets, mut documents): (Vec<_>, Vec<_>) =
            paths.into_iter().partition(|p| is_key_file(p) || is_certificate_file(p));
        if !documents.is_empty() {
            // Signatures go last, so they find documents added together with them.
            documents.sort_by_key(|p| has_extension(p, &["p7s", "p7m", "sig"]));
            self.page = Page::Documents;
            self.import_documents(documents, window, cx);
        }
        if !secrets.is_empty() {
            self.page = Page::Keys;
            self.import_secrets(secrets, window, cx);
        }
        cx.notify();
    }

    fn import_documents(&mut self, paths: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) {
        let (library, folder) = (self.library.clone(), self.folder);
        cx.spawn_in(window, async move |this, cx| {
            let results = cx
                .background_spawn(async move {
                    let import = |path: PathBuf| (file_name(&path), import(&library, &path, folder));
                    paths.into_iter().map(import).collect::<Vec<_>>()
                })
                .await;
            this.update_in(cx, |this, window, cx| {
                this.refresh(window, cx);
                let (mut last, mut known) = (None, 0);
                for (name, result) in results {
                    match result {
                        Ok((id, new)) => {
                            last = Some(id);
                            known += usize::from(!new);
                        }
                        Err(e) => {
                            let note = Notification::error(e.to_string()).title(name).autohide(false);
                            window.push_notification(note, cx);
                        }
                    }
                }
                if known > 0 {
                    let text = if known == 1 {
                        "Цей файл уже є у сховищі".into()
                    } else {
                        format!("Уже є у сховищі файлів: {known}")
                    };
                    window.push_notification(Notification::info(text), cx);
                }
                if let Some(id) = last {
                    this.open_document(id, window, cx);
                }
            })
            .ok();
        })
        .detach();
    }

    pub(super) fn open_document(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let document = match self.library.get(id) {
            Ok(document) => document,
            Err(e) => {
                self.show_error(&e, window, cx);
                return self.refresh(window, cx);
            }
        };
        self.generation += 1;
        self.opening += 1;
        let (generation, opening) = (self.generation, self.opening);
        self.close_document(window, cx);
        self.opened = Some(Opened {
            document: document.clone(),
            checks: vec![],
            checking: true,
            inner: vec![],
            archive: None,
            view: View::Loading,
        });
        // Show where the document is.
        self.folder = document.folder.filter(|f| self.folders.get(*f).is_some());
        if let Some(folder) = self.folder {
            let folders = &self.folders;
            self.closed_folders.retain(|closed| !folders.is_inside(folder, *closed));
        }
        cx.notify();
        let (library, store) = (self.library.clone(), self.store.clone());
        let original_hash = document.original().map_or(String::new(), |f| f.sha256.clone());
        let files: Vec<_> = document
            .files
            .iter()
            .map(|file| {
                let key = (file.sha256.clone(), original_hash.clone());
                let known = self.known_checks.get(&key).cloned();
                (file.clone(), key, known)
            })
            .collect();
        cx.spawn_in(window, async move |this, cx| {
            let reading = (library.clone(), document.clone());
            let original =
                Arc::new(cx.background_spawn(async move { read_original(&reading.0, &reading.1) }).await);
            // Checking a big file takes seconds, so the document does not wait for it.
            let checks: Vec<_> = files
                .into_iter()
                .map(|(file, key, known)| {
                    let (library, store, original) = (library.clone(), store.clone(), original.clone());
                    let (id, name) = (document.id, file.name.clone());
                    let task = cx.background_spawn(async move {
                        check_file(&library, id, &file, &original, store.as_deref(), known)
                    });
                    (name, key, task)
                })
                .collect();
            let loaded = cx.background_spawn(async move { load(&original) }).await;
            let shown = this.update_in(cx, |this, window, cx| {
                if this.generation == generation {
                    this.show(loaded, window, cx);
                }
            });
            if shown.is_err() {
                return;
            }
            for (name, key, task) in checks {
                let check = task.await;
                let current = this.update(cx, |this, cx| {
                    let Some(opened) = this.opened.as_mut().filter(|_| this.opening == opening) else {
                        return false;
                    };
                    if let Some((check, readable)) = check {
                        let same = store.as_ref().map(Arc::as_ptr) == this.store.as_ref().map(Arc::as_ptr);
                        if same && readable {
                            this.known_checks.insert(key, check.clone());
                        }
                        opened.checks.push((name, check));
                        cx.notify();
                    }
                    true
                });
                // Another document was opened: the rest is dropped and not even started.
                if !current.unwrap_or(false) {
                    return;
                }
            }
            this.update(cx, |this, cx| {
                if let Some(opened) = this.opened.as_mut().filter(|_| this.opening == opening) {
                    opened.checking = false;
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    fn show(&mut self, loaded: Loaded, window: &mut Window, cx: &mut Context<Self>) {
        let Some(opened) = &mut self.opened else { return };
        opened.inner = loaded.inner;
        opened.archive = loaded.archive;
        opened.view = match loaded.shown {
            Ok(shown) => view(shown, window, cx),
            Err(e) => View::Message(e.into()),
        };
        self.draw_page(0, window, cx);
        cx.notify();
    }

    /// A click in the tree: show a file, open or close a folder.
    pub(super) fn show_entry(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(archive) = self.opened.as_mut().and_then(|o| o.archive.as_mut()) else { return };
        let Some(node) = archive.entry(index) else { return };
        let (is_file, has_files) = (node.data.is_some(), !node.children.is_empty());
        let repeated = !is_file || archive.shown == Some(index);
        if has_files && !archive.closed.remove(&index) && repeated {
            archive.closed.insert(index);
        }
        if is_file && !repeated {
            archive.shown = Some(index);
            self.show_archive_content(window, cx);
        }
        cx.notify();
    }

    fn show_archive_content(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Late pages of the previous file must not replace this one.
        self.generation += 1;
        let Some(opened) = &mut self.opened else { return };
        if let Some(shown) = opened.archive.as_ref().and_then(Archive::content) {
            opened.view = view(shown, window, cx);
        }
        self.draw_page(0, window, cx);
        cx.notify();
    }

    pub(super) fn save_entry(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let archive = self.opened.as_ref().and_then(|o| o.archive.as_ref());
        let node = archive.and_then(|a| a.entry(index));
        if let Some((name, data)) = node.and_then(|n| Some((n.name.clone(), n.data.clone()?))) {
            self.save_copy(name, data.to_vec(), window, cx);
        }
    }

    /// Show the files of a container that was made by signing this document.
    pub(super) fn show_archive(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(document) = self.opened.as_ref().map(|o| &o.document) else { return };
        let Some(file) = document.files.iter().find(|f| f.name == name).cloned() else { return };
        let (library, id, opening) = (self.library.clone(), document.id, self.opening);
        cx.spawn_in(window, async move |this, cx| {
            let nodes = cx
                .background_spawn(async move { library.read(id, &file).and_then(|b| archive::read(&b)) })
                .await;
            this.update_in(cx, |this, window, cx| {
                let Some(opened) = this.opened.as_mut().filter(|_| this.opening == opening) else { return };
                match nodes {
                    Ok(nodes) => {
                        opened.archive = Some(Archive::new(name, nodes, true));
                        this.show_archive_content(window, cx);
                    }
                    Err(e) => this.show_error(&e, window, cx),
                }
            })
            .ok();
        })
        .detach();
    }

    /// Download what the signature lacks and check it again. The provider sees the request.
    pub(super) fn check_online(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(document) = self.opened.as_ref().map(|o| o.document.clone()) else { return };
        let (library, store) = (self.library.clone(), self.store.clone());
        self.checking = Some(name.clone());
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let (id, file_name) = (document.id, name.clone());
            let task = cx.background_spawn(async move {
                let file = document.files.iter().find(|f| f.name == file_name).ok_or(Error::NoDocument)?;
                let bytes = library.read(id, file)?;
                let original = match document.original().filter(|_| file.role == Role::Signature) {
                    Some(original) => Some(library.read(id, original)?),
                    None => None,
                };
                let https = Https::ukraine()?;
                Ok(verify::check_with(&bytes, original.as_deref(), store.as_deref(), Some(&https)))
            });
            let result: Result<Check> = task.await;
            this.update_in(cx, |this, window, cx| {
                this.checking = None;
                match result {
                    Ok(check) => {
                        let opened = this.opened.as_mut().filter(|o| o.document.id == id);
                        let mut checks = opened.into_iter().flat_map(|o| &mut o.checks);
                        if let Some(entry) = checks.find(|(file, _)| *file == name) {
                            entry.1 = check;
                        }
                    }
                    Err(e) => this.show_error(&e, window, cx),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub(super) fn draw_page(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let generation = self.generation;
        let Some(Opened { view: View::Pdf { bytes, pages, page, failed, .. }, .. }) = &mut self.opened else {
            return;
        };
        if index >= *pages {
            return;
        }
        (*page, *failed) = (index, false);
        let bytes = bytes.clone();
        let source = Arc::as_ptr(&bytes);
        let source = source as usize;
        // Sharp on high-density screens at the usual width of the preview.
        let scale = window.scale_factor().clamp(1., 2.) * 1.25;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let drawn = cx
                .background_spawn(async move { preview::page(&bytes, index, scale).and_then(render_image) })
                .await;
            this.update(cx, |this, cx| {
                let current = this.generation == generation;
                if let Some(Opened { view: View::Pdf { bytes, page, image, failed, .. }, .. }) =
                    &mut this.opened
                    && current
                    && *page == index
                    && Arc::as_ptr(bytes) as usize == source
                {
                    *failed = drawn.is_none();
                    if let Some(old) = std::mem::replace(image, drawn) {
                        cx.drop_image(old, None);
                    }
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    /// Reload after a signature was added.
    pub(super) fn document_changed(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
        self.open_document(id, window, cx);
    }

    pub(super) fn supply_original(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        self.pick("Обрати", false, window, cx, move |this, paths, window, cx| {
            let Some(path) = paths.first() else { return };
            let result = files::read(path)
                .and_then(|bytes| this.library.supply_original(id, &file_name(path), &bytes));
            match result {
                Ok(_) => this.document_changed(id, window, cx),
                Err(e) => this.show_error(&e, window, cx),
            }
        });
    }

    pub(super) fn save_copy(
        &mut self,
        name: String,
        bytes: Vec<u8>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let directory = directories::UserDirs::new()
            .and_then(|d| d.download_dir().map(Path::to_owned))
            .unwrap_or_else(|| self.home().to_owned());
        let target = cx.prompt_for_new_path(&directory, Some(&files::safe_name(&name)));
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(path))) = target.await else { return };
            // The system dialog already asked about replacing an existing file.
            let result = std::fs::write(&path, bytes).map_err(Error::from);
            this.update_in(cx, |this, window, cx| match result {
                Ok(()) => window.push_notification(Notification::success("Копію збережено"), cx),
                Err(e) => this.show_error(&e, window, cx),
            })
            .ok();
        })
        .detach();
    }

    pub(super) fn save_stored(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(document) = self.opened.as_ref().map(|o| &o.document) else { return };
        let Some(file) = document.files.iter().find(|f| f.name == name) else { return };
        match self.library.read(document.id, file) {
            Ok(bytes) => self.save_copy(name.to_owned(), bytes, window, cx),
            Err(e) => self.show_error(&e, window, cx),
        }
    }

    pub(super) fn trash_document(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        match self.library.trash(id) {
            Ok(()) => {
                self.generation += 1;
                self.close_document(window, cx);
                window.push_notification(Notification::info("Документ переміщено до кошика системи"), cx);
            }
            Err(e) => self.show_error(&e, window, cx),
        }
        self.refresh(window, cx);
    }

    // Keys

    pub(super) fn unlocked(&self) -> Option<&Vault> {
        match &self.vault {
            VaultState::Unlocked(vault) => Some(vault),
            _ => None,
        }
    }
    pub(super) fn unlocked_mut(&mut self) -> Option<&mut Vault> {
        match &mut self.vault {
            VaultState::Unlocked(vault) => Some(vault),
            _ => None,
        }
    }

    pub(super) fn vault_opened(&mut self, vault: Vault, window: &mut Window, cx: &mut Context<Self>) {
        let library =
            vault.library_key().and_then(|key| Library::open(self.storage.join(storage::DOCUMENTS), key));
        let library = match library {
            Ok(library) => Arc::new(library),
            Err(e) => return self.show_error(&e, window, cx),
        };
        // The user may have changed the password on another computer.
        let (key, salt) = vault.system_key();
        if system::is_enabled(self.home()) && !system::fits(self.home(), salt) {
            system::enable(self.home(), key, salt).ok();
        }
        self.library = library.clone();
        self.vault = VaultState::Unlocked(Box::new(vault));
        self.last_activity = Instant::now();
        // A new vault was created in the folder chosen before.
        if self.settings.storage.is_none() && self.storage != self.data.home {
            let storage = self.storage.clone();
            self.change_settings(|s| s.storage = Some(storage), window, cx);
        }
        self.refresh(window, cx);
        self.open_pending(window, cx);
        cx.spawn_in(window, async move |this, cx| {
            let result = cx.background_spawn(async move { library.encrypt_plain() }).await;
            this.update_in(cx, |this, window, cx| {
                match result {
                    Ok((0, 0)) => return,
                    Ok((_, 0)) => {
                        let text = "Раніше додані документи тепер зашифровано";
                        window.push_notification(Notification::success(text), cx)
                    }
                    Ok((_, failed)) => {
                        let text = format!(
                            "Не вдалося зашифрувати документів: {failed}. Їхні файли залишилися без змін"
                        );
                        window.push_notification(Notification::error(text).autohide(false), cx)
                    }
                    Err(e) => this.show_error(&e, window, cx),
                }
                if this.unlocked().is_some() {
                    this.refresh(window, cx);
                }
            })
            .ok();
        })
        .detach();
    }

    fn open_pending(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pending = std::mem::take(&mut self.pending);
        if !pending.is_empty() {
            self.open_paths(pending, window, cx);
        }
    }

    /// Forget the keys and everything that was decrypted.
    pub(super) fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.unlocked().is_none() {
            return;
        }
        self.library = Arc::new(Library::locked());
        self.generation += 1;
        self.opening += 1;
        self.known_checks.clear();
        self.close_document(window, cx);
        self.documents.clear();
        self.damaged = 0;
        self.folders = Folders::default();
        self.folder = None;
        self.closed_folders.clear();
        self.chosen_tags.clear();
        self.searching = None;
        self.search.update(cx, |search, cx| search.set_value("", window, cx));
        self.look_for_vault(cx);
        // Dialogs show names of documents and hold passwords.
        window.defer(cx, |window, cx| window.close_all_dialogs(cx));
    }

    fn close_document(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(Opened { view: View::Pdf { image: Some(image), .. }, .. }) = self.opened.take() {
            cx.drop_image(image, None);
        }
    }

    fn lock_if_idle(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let limit = Duration::from_secs(u64::from(self.settings.lock_after) * 60);
        if self.last_activity.elapsed() >= limit {
            self.lock(window, cx);
        }
    }

    /// Turn opening with Touch ID or the password of the Mac on or off.
    pub(super) fn set_system_unlock(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        let result = match (on, self.unlocked()) {
            (false, _) => system::disable(self.home()),
            (true, Some(vault)) => {
                let (key, salt) = vault.system_key();
                system::enable(self.home(), key, salt)
            }
            (true, None) => Err(Error::Unavailable("Спочатку відкрийте сховище паролем")),
        };
        if let Err(e) = result {
            self.show_error(&e, window, cx);
        }
        cx.notify();
    }

    /// Look for the certificate of a stored key, asking for its password if needed.
    pub(super) fn find_certificate(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(key) = self.unlocked().and_then(|v| v.key(id).ok()).cloned() else { return };
        if key.needs_password() {
            let workspace = cx.entity().downgrade();
            return window.defer(cx, move |window, cx| ImportKey::find(workspace, key, window, cx));
        }
        self.searching = Some(id);
        cx.notify();
        let lookup = Lookup { store: self.store.clone(), home: self.home().to_owned() };
        cx.spawn_in(window, async move |this, cx| {
            let result = cx.background_spawn(async move { lookup.run(&key, None) }).await;
            this.update_in(cx, |this, window, cx| {
                this.searching = None;
                match result {
                    Ok(outcome) => {
                        let note = this.certificates_found(id, outcome, window, cx);
                        window.push_notification(note, cx);
                    }
                    Err(e) => this.show_error(&e, window, cx),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Save what the providers answered about a key that is already in the vault.
    pub(super) fn certificates_found(
        &mut self,
        id: Uuid,
        outcome: Outcome,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Notification {
        if let Some(store) = outcome.store {
            self.store = Some(store);
            self.known_checks.clear();
        }
        cx.notify();
        let Some(found) = outcome.found else {
            let mut text = String::from("Жоден надавач не знайшов сертифіката цього ключа.");
            if !outcome.silent.is_empty() {
                text += &format!(" Не відповіли: {}.", outcome.silent.join(", "));
            }
            if !outcome.without_search.is_empty() {
                text += &format!(" Не мають пошуку за ключем: {}.", outcome.without_search.join(", "));
            }
            text += " Додайте файл .cer або .p7b вручну.";
            return Notification::warning(text).autohide(false);
        };
        let saved = self.unlocked_mut().ok_or(Error::NoKey).and_then(|vault| {
            vault.add_certificates(found.certificates)?;
            vault.link(id, found.signing)
        });
        match saved {
            Ok(()) => Notification::success(format!("Сертифікат отримано. Надавач: {}", found.provider)),
            Err(e) => {
                self.show_error(&e, window, cx);
                Notification::warning("Сертифікат не збережено")
            }
        }
    }

    // Storage folder

    /// Use another folder: move the storage there or open the one that is already in it.
    pub(super) fn use_folder(&mut self, picked: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        let choice = match storage::choose(&picked) {
            Ok(choice) => choice,
            Err(e) => return self.show_error(&e, window, cx),
        };
        match (choice, &self.vault) {
            (Choice::Existing(folder), _) if folder == self.storage => {
                window.push_notification(Notification::info("Сховище вже в цій теці"), cx);
            }
            (Choice::Existing(folder), VaultState::Missing | VaultState::Lost) => {
                self.switch_to(folder, window, cx);
            }
            (Choice::Existing(_), _) => self.show_error(
                &Error::Unavailable("У цій теці вже є інше сховище. Оберіть іншу теку"),
                window,
                cx,
            ),
            // Nothing to move yet, the vault will be created there.
            (Choice::New(folder), VaultState::Missing) => {
                self.storage = folder;
                cx.notify();
            }
            (Choice::New(_), VaultState::Lost) => {
                self.show_error(&Error::Unavailable("У цій теці немає сховища"), window, cx)
            }
            (Choice::New(folder), _) => self.move_storage(folder, window, cx),
        }
    }

    pub(super) fn is_moved(&self) -> bool {
        self.storage != self.data.home
    }

    /// Bring the storage back to the data folder of the program.
    pub(super) fn move_home(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let home = self.data.home.clone();
        if Vault::exists(&home.join(storage::VAULT)) {
            let error = Error::Unavailable("У теці програми вже є інше сховище");
            return self.show_error(&error, window, cx);
        }
        self.move_storage(home, window, cx);
    }

    fn switch_to(&mut self, folder: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        let setting = (folder != self.data.home).then(|| folder.clone());
        self.storage = folder;
        self.change_settings(|s| s.storage = setting, window, cx);
        self.look_for_vault(cx);
    }

    fn move_storage(&mut self, to: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        // Someone is still reading or writing a document.
        if self.moving || Arc::strong_count(&self.library) > 1 {
            let error = Error::Unavailable("Дочекайтеся завершення інших дій і повторіть");
            return self.show_error(&error, window, cx);
        }
        // While it is locked nothing can change it.
        self.lock(window, cx);
        self.moving = true;
        cx.notify();
        let from = self.storage.clone();
        cx.spawn_in(window, async move |this, cx| {
            let (source, target) = (from.clone(), to.clone());
            let copied = cx.background_spawn(async move { storage::copy(&source, &target) }).await;
            this.update_in(cx, |this, window, cx| {
                this.moving = false;
                if let Err(e) = copied {
                    this.show_error(&e, window, cx);
                    return cx.notify();
                }
                this.switch_to(to, window, cx);
                // The old copy goes only when the new place is remembered.
                let remembered = Settings::load(&this.home().join(SETTINGS)).storage == this.settings.storage;
                if remembered && storage::discard(&from).is_ok() {
                    let text = "Сховище перенесено. Попередня копія лежить у кошику системи";
                    window.push_notification(Notification::success(text), cx);
                } else {
                    let text =
                        format!("Сховище перенесено, але попередня копія залишилася: {}", from.display());
                    window.push_notification(Notification::warning(text).autohide(false), cx);
                }
            })
            .ok();
        })
        .detach();
    }

    /// Add certificates right away and ask for the password of a key.
    pub fn import_secrets(&mut self, paths: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) {
        if self.unlocked().is_none() {
            self.pending.extend(paths);
            return cx.notify();
        }
        let mut found: Vec<Certificate> = vec![];
        let mut keys = vec![];
        for path in paths {
            let bytes = match files::read(&path) {
                Ok(bytes) => bytes,
                Err(e) => return self.show_error(&e, window, cx),
            };
            match certs::read_file(&bytes) {
                Ok(certificates) => found.extend(certificates),
                Err(e) if is_certificate_file(&path) => return self.show_error(&e, window, cx),
                Err(_) => keys.push((file_name(&path), bytes)),
            }
        }
        if !found.is_empty() {
            self.add_certificates(&found, window, cx);
        }
        // The dialog reads the settings, so it has to wait for this update to end.
        let workspace = cx.entity().downgrade();
        window.defer(cx, move |window, cx| ImportKey::open(workspace, keys.into(), window, cx));
    }

    fn add_certificates(&mut self, found: &[Certificate], window: &mut Window, cx: &mut Context<Self>) {
        let Some(vault) = self.unlocked_mut() else { return };
        let ders = found.iter().map(certs::to_der).collect::<Result<Vec<_>>>();
        match ders.and_then(|ders| vault.add_certificates(ders)) {
            Ok(0) => window.push_notification(Notification::info("Ці сертифікати вже є у сховищі"), cx),
            Ok(n) => {
                window.push_notification(Notification::success(format!("Додано сертифікатів: {n}")), cx);
                self.find_missing_certificates(window, cx);
            }
            Err(e) => self.show_error(&e, window, cx),
        }
        cx.notify();
    }

    /// A new certificate may belong to a key added earlier. Only keys with a remembered
    /// password can be checked now, others are matched when they sign.
    fn find_missing_certificates(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(vault) = self.unlocked() else { return };
        let known = vault.parsed_certificates();
        let keys: Vec<KeyEntry> = vault.keys().iter().filter(|k| k.certificate.is_none()).cloned().collect();
        cx.spawn_in(window, async move |this, cx| {
            let found = cx
                .background_spawn(async move {
                    keys.iter()
                        .filter_map(|k| {
                            let signer = k.signer(None, &known).ok()?;
                            Some((k.id, certs::to_der(signer.certificate()).ok()?))
                        })
                        .collect::<Vec<_>>()
                })
                .await;
            this.update_in(cx, |this, window, cx| {
                for (id, certificate) in found {
                    let linked = this.unlocked_mut().map(|v| v.link(id, certificate));
                    if let Some(Err(e)) = linked {
                        this.show_error(&e, window, cx);
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    // Settings

    pub(super) fn change_settings(
        &mut self,
        change: impl FnOnce(&mut Settings),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        change(&mut self.settings);
        if let Err(e) = self.settings.save(&self.data.home.join(SETTINGS)) {
            self.show_error(&e, window, cx);
        }
        cx.notify();
    }

    pub(super) fn download_roots(&mut self, asked: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.downloading = true;
        cx.notify();
        let home = self.data.home.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx.background_spawn(async move { trust::download(&home) }).await;
            this.update_in(cx, |this, window, cx| {
                this.downloading = false;
                match result {
                    Ok(store) => {
                        this.store = Some(Arc::new(store));
                        this.known_checks.clear();
                        if asked {
                            window.push_notification(Notification::success("Сертифікати ЦЗО оновлено"), cx);
                        }
                        // Repeat the check of the open document with the new roots.
                        if let Some(id) = this.opened.as_ref().map(|o| o.document.id) {
                            this.open_document(id, window, cx);
                        }
                    }
                    Err(e) => this.show_error(&e, window, cx),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

const SETTINGS: &str = "settings.json";

fn has_extension(path: &Path, known: &[&str]) -> bool {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_lowercase();
    known.contains(&extension.as_str())
}
fn is_key_file(path: &Path) -> bool {
    has_extension(path, &["pfx", "p12", "pk8", "zs2", "zs3", "jks"])
        || path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            let n = n.to_lowercase();
            n.starts_with("key-6") || (n.ends_with(".pem") && n.contains("key"))
        })
}
fn is_certificate_file(path: &Path) -> bool {
    has_extension(path, &["cer", "crt", "p7b"])
}
pub(super) fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(|| "document".into(), |n| n.to_string_lossy().into_owned())
}

/// Add a file. A detached signature joins the document it belongs to, if it is here.
/// A file that is already stored is not added twice. Returns whether it is new.
fn import(library: &Library, path: &Path, folder: Option<Uuid>) -> Result<(Uuid, bool)> {
    let bytes = files::read(path)?;
    if let Some(id) = library.find(&bytes)? {
        return Ok((id, false));
    }
    let name = file_name(path);
    if verify::detect(&bytes) == Some(Format::DetachedCms)
        && let Some(document) = find_signed(library, &name, &bytes)?
    {
        return Ok((library.attach(document, &name, Role::Signature, &bytes, None)?.id, true));
    }
    let id = library.add(&name, &bytes)?.id;
    if folder.is_some() {
        // The folder may have been removed meanwhile, the document is safe anyway.
        library.place(id, folder).ok();
    }
    Ok((id, true))
}

/// The document of a detached signature. Contents decide: names are often changed on the way.
fn find_signed(library: &Library, name: &str, signature: &[u8]) -> Result<Option<Uuid>> {
    let mut documents = library.list()?.0;
    // Usually the name does fit, and then nothing else has to be read.
    documents.sort_by_key(|d| d.original().is_none_or(|f| !name.starts_with(f.name.as_str())));
    let hash = level::der(signature).and_then(|der| level::document_hash(&der));
    let fits = |document: &Document| {
        let Some(file) = document.original() else { return false };
        if let Some((DigestAlgorithm::Sha256, hash)) = &hash
            && !hash.iter().map(|b| format!("{b:02x}")).collect::<String>().eq_ignore_ascii_case(&file.sha256)
        {
            return false;
        }
        let Ok(original) = library.read(document.id, file) else { return false };
        if let Some((algorithm, hash)) = &hash
            && *algorithm != DigestAlgorithm::Sha256
            && algorithm.hash(&original) != *hash
        {
            return false;
        }
        VerificationReport::auto(signature, Some(&original)).integrity == Status::Valid
    };
    // National hashes are slow, so the rest is read by several threads.
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let (first, rest) = documents.split_at(documents.len().min(1));
    for part in std::iter::once(first).chain(rest.chunks(threads)) {
        let found = std::thread::scope(|scope| {
            let tasks: Vec<_> = part.iter().map(|d| (d.id, scope.spawn(|| fits(d)))).collect();
            // All are waited for, the first match in the list wins.
            let results: Vec<_> = tasks.into_iter().map(|(id, t)| (id, t.join().unwrap_or(false))).collect();
            results.into_iter().find(|(_, fits)| *fits).map(|(id, _)| id)
        });
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

fn read_original(library: &Library, document: &Document) -> Original {
    let file = document.original().ok_or(Error::NoDocument)?;
    Ok((file.name.clone(), Arc::new(library.read(document.id, file)?)))
}

/// Check one file of a document, or give nothing if it is not signed. The file is read even
/// if the result is known, to notice changes on disk. The second value tells if it was read.
fn check_file(
    library: &Library,
    id: Uuid,
    file: &StoredFile,
    original: &Original,
    store: Option<&TrustStore>,
    known: Option<Check>,
) -> Option<(Check, bool)> {
    let original = original.as_ref().ok().map(|(_, bytes)| bytes);
    let is_original = file.role == Role::Original;
    let bytes = match original.filter(|_| is_original) {
        Some(bytes) => Ok(bytes.clone()),
        None => library.read(id, file).map(Arc::new),
    };
    let Ok(bytes) = bytes else { return Some((Check::unreadable(), false)) };
    // Without its document the result is another one.
    if let Some(known) = known.filter(|_| original.is_some()) {
        return Some((known, true));
    }
    if is_original && verify::detect(&bytes).is_none() {
        return None;
    }
    let source = original.filter(|_| !is_original).map(|b| b.as_slice());
    Some((verify::check(&bytes, source, store), original.is_some()))
}

/// Prepare what is shown. Files of an archive can be seen before its signatures are checked.
fn load(original: &Original) -> Loaded {
    let (name, bytes) = match original {
        Ok((name, bytes)) => (name, bytes),
        Err(e) => {
            return Loaded { inner: vec![], archive: None, shown: Err(e.to_string()) };
        }
    };
    let format = verify::detect(bytes);
    let container = matches!(format, Some(Format::AsicE | Format::AsicS));
    let nodes = container.then(|| archive::read(bytes).ok()).flatten();
    let archive = nodes.map(|nodes| Archive::new(name.clone(), nodes, false));
    if let Some(shown) = archive.as_ref().and_then(Archive::content) {
        return Loaded { inner: vec![], archive, shown: Ok(shown) };
    }
    // Show what is inside a signed container, not its raw bytes.
    let inner = verify::unpack(name, bytes).unwrap_or_default();
    let shown = match inner.first() {
        Some(first) => {
            Shown { content: preview::content(&first.name, &first.data), bytes: first.data.clone() }
        }
        None if format.is_some_and(|f| !matches!(f, Format::Pades | Format::Xades)) => {
            Shown { content: Content::Unsupported, bytes: vec![] }
        }
        None => Shown { content: preview::content(name, bytes), bytes: bytes.to_vec() },
    };
    Loaded { inner, archive, shown: Ok(shown) }
}

fn view(shown: Shown, window: &mut Window, cx: &mut Context<Workspace>) -> View {
    match shown.content {
        Content::Text { text, cut } => {
            let state = cx.new(|cx| TextareaState::new(window, cx).default_value(text));
            View::Text { state, cut }
        }
        Content::Image(kind) => {
            let format = match kind {
                ImageKind::Png => ImageFormat::Png,
                ImageKind::Jpeg => ImageFormat::Jpeg,
                ImageKind::Gif => ImageFormat::Gif,
                ImageKind::Webp => ImageFormat::Webp,
            };
            View::Image(Arc::new(Image::from_bytes(format, shown.bytes)))
        }
        Content::Pdf(pages) => {
            View::Pdf { bytes: Arc::new(shown.bytes), pages, page: 0, image: None, failed: false }
        }
        Content::Container => {
            View::Message("Це вкладений архів. Його файли показано в дереві ліворуч".into())
        }
        Content::Unsupported => View::Message(
            "Перегляд цього типу файлів поки не підтримується. Збережіть копію, щоб відкрити її в іншій програмі".into(),
        ),
    }
}

fn render_image(page: preview::Page) -> Option<Arc<RenderImage>> {
    let buffer = image::RgbaImage::from_raw(page.width, page.height, page.bgra)?;
    Some(Arc::new(RenderImage::new([image::Frame::new(buffer)])))
}

impl Workspace {
    /// Shown instead of documents and keys while the vault is not open.
    fn gate(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let page = v_flex().size_full().items_center().justify_center();
        if self.moving {
            return page.gap_3().child(Spinner::new()).child(widgets::muted("Переношу сховище…", cx));
        }
        if !matches!(self.vault, VaultState::Lost) {
            return page.child(self.unlock.clone());
        }
        page.child(
            v_flex()
                .w(px(420.))
                .gap_3()
                .child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child("Теку сховища не знайдено"))
                .child(widgets::muted(self.storage.display().to_string(), cx))
                .child(widgets::muted(
                    "Можливо, диск не під'єднано або хмара ще не завантажила файли. Нове сховище програма не створює.",
                    cx,
                ))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("look-again")
                                .primary()
                                .label("Перевірити ще раз")
                                .on_click(cx.listener(|this, _, _, cx| this.look_for_vault(cx))),
                        )
                        .child(
                            Button::new("find-storage")
                                .outline()
                                .label("Вказати теку")
                                .on_click(cx.listener(|this, _, window, cx| this.pick_folder(window, cx))),
                        ),
                ),
        )
    }

    pub(super) fn pick_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let options = PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Обрати".into()),
        };
        let paths = cx.prompt_for_paths(options);
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = paths.await
                && let Some(path) = paths.into_iter().next()
            {
                this.update_in(cx, |this, window, cx| this.use_folder(path, window, cx)).ok();
            }
        })
        .detach();
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Only icons, their names are in the hints.
        let button = |id: &'static str, icon: IconName, hint: &'static str, active: bool| {
            Button::new(id).ghost().icon(Icon::new(icon)).tooltip(hint).selected(active)
        };
        let page = |id, icon, hint, page: Page| {
            button(id, icon, hint, self.page == page)
                .on_click(cx.listener(move |this, _, _, cx| this.go(page, cx)))
        };
        let open = self.unlocked().is_some();
        let (icon, hint) = if open {
            (IconName::LockOpen, "Заблокувати сховище")
        } else {
            (IconName::Lock, "Сховище заблоковано")
        };
        let lock = button("vault-state", icon, hint, false).on_click(cx.listener(|this, _, window, cx| {
            match this.unlocked() {
                Some(_) => this.lock(window, cx),
                None => this.go(Page::Keys, cx),
            }
        }));
        let navigation = v_flex()
            .id("navigation")
            .w(px(48.))
            .flex_none()
            .h_full()
            .py_2()
            .gap_1()
            .items_center()
            .border_r_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().sidebar)
            .child(page("page-documents", IconName::FileText, "Документи", Page::Documents))
            .child(page("page-keys", IconName::KeyRound, "Ключі та сертифікати", Page::Keys))
            .child(page("page-settings", IconName::Settings, "Налаштування", Page::Settings))
            .child(div().flex_1())
            .when(!matches!(self.vault, VaultState::Missing), |this| this.child(lock));
        let content = match self.page {
            Page::Documents | Page::Keys if !open => self.gate(cx).into_any_element(),
            Page::Documents => self.documents_page(window, cx).into_any_element(),
            Page::Keys => self.keys_page(cx).into_any_element(),
            Page::Settings => self.settings_page(cx).into_any_element(),
        };
        v_flex()
            .size_full()
            .track_focus(&self.focus)
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .capture_any_mouse_down(cx.listener(|this, _, _, _| this.last_activity = Instant::now()))
            // Reading a long document is an activity too.
            .on_scroll(cx.listener(|this, _, _, _| this.last_activity = Instant::now()))
            .on_mouse_move(cx.listener(|this, _, _, _| this.last_activity = Instant::now()))
            .capture_key_down(cx.listener(|this, _, _, _| this.last_activity = Instant::now()))
            .on_action(cx.listener(|this, _: &LockVault, window, cx| this.lock(window, cx)))
            .on_action(cx.listener(|this, _: &AddFiles, window, cx| {
                this.pick("Додати", true, window, cx, Self::open_paths)
            }))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                this.open_paths(paths.paths().to_vec(), window, cx)
            }))
            .drag_over::<ExternalPaths>(|style, _, _, cx| style.bg(cx.theme().drop_target))
            .child(TitleBar::new().child(div().text_sm().child("КЕП Документи")))
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .items_stretch()
                    .child(navigation)
                    .child(div().flex_1().min_w_0().h_full().child(content)),
            )
    }
}
