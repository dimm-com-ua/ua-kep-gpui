//! The interface. State lives in [`workspace::Workspace`], pages draw parts of it.
mod documents;
mod import_key;
mod keys;
mod organize;
mod settings;
mod sign;
#[cfg(test)]
mod tests;
mod unlock;
mod widgets;
pub mod workspace;

use crate::core::{self, Error, associate};
use gpui_kit::{
    assets::{Assets, icon_assets},
    component::{Theme, TitleBar},
    prelude::FluentBuilder,
    *,
};
use std::{borrow::Cow, path::PathBuf};
use workspace::Workspace;

icon_assets!(
    ExtraIcons,
    [
        BadgeCheck,
        Download,
        FileBadge,
        FileCheck,
        FileArchive,
        FilePlus,
        Folder,
        FolderOpen,
        FolderPlus,
        Inbox,
        KeyRound,
        Lock,
        LockOpen,
        PenLine,
        ShieldAlert,
        ShieldCheck,
        ShieldQuestionMark,
        ShieldX,
        Trash,
        Users
    ]
);

struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> gpui_kit::Result<Option<Cow<'static, [u8]>>> {
        match ExtraIcons.load(path)? {
            Some(bytes) => Ok(Some(bytes)),
            None => Assets.load(path),
        }
    }
    fn list(&self, path: &str) -> gpui_kit::Result<Vec<SharedString>> {
        let mut paths = Assets.list(path)?;
        paths.extend(ExtraIcons.list(path)?);
        Ok(paths)
    }
}

/// Command on macOS, Control elsewhere.
macro_rules! shortcut {
    ($key:literal) => {
        if cfg!(target_os = "macos") { concat!("cmd-", $key) } else { concat!("ctrl-", $key) }
    };
}

actions!(app, [Quit, AddFiles, LockVault]);

pub fn run() {
    // Files given on the command line or dropped on the program icon.
    let paths: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    // The system hands over files at start and later, always outside of any window.
    let (sender, opened) = async_channel::unbounded();
    let app = gpui_kit::application().with_assets(AppAssets);
    app.on_open_urls(move |urls| {
        let paths: Vec<PathBuf> = urls.iter().filter_map(|u| associate::path_from_url(u)).collect();
        sender.try_send(paths).ok();
    });
    app.run(move |cx| {
        gpui_kit::init(cx);
        associate::show_icon();
        gpui_kit::component::set_locale("en");
        cx.bind_keys([
            KeyBinding::new(shortcut!("q"), Quit, None),
            KeyBinding::new(shortcut!("o"), AddFiles, None),
            KeyBinding::new(shortcut!("l"), LockVault, None),
        ]);
        cx.on_action(|_: &Quit, cx| cx.quit());
        cx.set_menus([
            Menu::new("КЕП Документи").items([MenuItem::action("Завершити", Quit)]),
            Menu::new("Файл").items([
                MenuItem::action("Додати файли…", AddFiles),
                MenuItem::action("Заблокувати сховище ключів", LockVault),
            ]),
        ]);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(900.), px(560.))),
            ..TitleBar::window_options()
        };
        let open = gpui_kit::open_window(options, cx, move |window, cx| {
            window.set_window_title("КЕП Документи");
            window
                .observe_window_appearance(|window, cx| Theme::sync_system_appearance(Some(window), cx))
                .detach();
            Theme::sync_system_appearance(Some(window), cx);
            // Buttons of documents and dialogs are on the right.
            Theme::global_mut(cx).notification.placement = Anchor::BottomLeft;
            cx.new(|cx| Shell::new(paths, opened, window, cx))
        });
        cx.spawn(async move |cx| {
            if let Err(error) = open.await {
                eprintln!("Не вдалося відкрити вікно: {error}");
                cx.update(|cx| cx.quit());
            }
        })
        .detach();
        cx.activate(true);
    });
}

/// Shows the workspace, or the reason it cannot start.
struct Shell(std::result::Result<Entity<Workspace>, Error>);

impl Shell {
    fn new(
        paths: Vec<PathBuf>,
        opened: async_channel::Receiver<Vec<PathBuf>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let workspace = core::home().and_then(Data::open).map(|data| {
            let workspace = cx.new(|cx| Workspace::new(data, window, cx));
            if !paths.is_empty() {
                workspace.update(cx, |w, cx| w.open_paths(paths, window, cx));
            }
            workspace
        });
        if let Ok(workspace) = &workspace {
            let workspace = workspace.downgrade();
            cx.spawn_in(window, async move |_, cx| {
                while let Ok(paths) = opened.recv().await {
                    let shown = workspace.update_in(cx, |w, window, cx| {
                        cx.activate(true);
                        window.activate_window();
                        w.open_paths(paths, window, cx)
                    });
                    if shown.is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
        Self(workspace)
    }
}

impl Render for Shell {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div().size_full().map(|this| match &self.0 {
            Ok(workspace) => this.child(workspace.clone()),
            Err(error) => this.flex().items_center().justify_center().p_8().child(error.to_string()),
        })
    }
}

/// Files of the program, locked so that two running copies cannot overwrite each other.
pub struct Data {
    pub home: PathBuf,
    _lock: std::fs::File,
}

impl Data {
    pub fn open(home: PathBuf) -> core::Result<Self> {
        core::files::create_private_dir(&home)?;
        let lock = std::fs::File::create(home.join(".lock"))?;
        lock.try_lock().map_err(|_| Error::AlreadyRunning)?;
        Ok(Self { home, _lock: lock })
    }
}
