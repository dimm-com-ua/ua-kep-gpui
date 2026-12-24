//! Runs the window without a screen and goes through what a user does.
use super::{
    Data,
    import_key::ImportKey,
    organize::{Edit, Item},
    workspace::{Page, VaultState, View, Workspace},
};
use crate::core::{storage, testing, vault::Vault, verify::Verdict};
use gpui_kit::{
    AppContext, Entity, TestAppContext, VisualTestContext,
    component::{self, Root},
};
use std::{fs, path::Path};

const PASSWORD: &str = "correct horse battery";

fn start<'a>(home: &Path, cx: &'a mut TestAppContext) -> (Entity<Workspace>, &'a mut VisualTestContext) {
    // Real files and password hashing run on background threads.
    cx.executor().allow_parking();
    cx.update(component::init);
    let data = Data::open(home.to_owned()).unwrap();
    let mut workspace = None;
    let (_, cx) = cx.add_window_view(|window, cx| {
        let view = cx.new(|cx| Workspace::new(data, window, cx));
        workspace = Some(view.clone());
        Root::new(view, window, cx)
    });
    (workspace.unwrap(), cx)
}

fn unlock(workspace: &Entity<Workspace>, cx: &mut VisualTestContext) {
    let path = workspace.read_with(cx, |w, _| w.vault_path());
    let vault = if Vault::exists(&path) {
        Vault::unlock(&path, PASSWORD).unwrap()
    } else {
        Vault::create(&path, PASSWORD).unwrap()
    };
    workspace.update_in(cx, |w, window, cx| w.vault_opened(vault, window, cx));
    cx.run_until_parked();
}

fn names(workspace: &Entity<Workspace>, cx: &mut VisualTestContext) -> Vec<String> {
    workspace.read_with(cx, |w, _| w.documents.iter().map(|d| d.name.clone()).collect())
}

#[gpui_kit::test]
fn files_wait_for_the_vault_and_locking_hides_everything(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Договір.txt");
    fs::write(&file, "текст").unwrap();
    let (workspace, cx) = start(&dir.path().join("home"), cx);
    workspace.update_in(cx, |w, window, cx| w.open_paths(vec![file], window, cx));
    cx.run_until_parked();
    assert!(names(&workspace, cx).is_empty());

    unlock(&workspace, cx);
    assert_eq!(names(&workspace, cx), ["Договір.txt"]);
    assert!(workspace.read_with(cx, |w, _| w.opened.is_some()));

    workspace.update_in(cx, |w, window, cx| w.lock(window, cx));
    cx.run_until_parked();
    workspace.read_with(cx, |w, _| {
        assert!(matches!(w.vault, VaultState::Locked));
        assert!(w.documents.is_empty() && w.opened.is_none() && w.library.list().is_err());
    });
    unlock(&workspace, cx);
    assert_eq!(names(&workspace, cx), ["Договір.txt"]);
}

#[gpui_kit::test]
fn locking_closes_dialogs(cx: &mut TestAppContext) {
    use component::WindowExt;
    let dir = tempfile::tempdir().unwrap();
    let (workspace, cx) = start(dir.path(), cx);
    unlock(&workspace, cx);
    let keys = vec![("key.p12".to_owned(), testing::P12.to_vec()), ("key.pk8".into(), testing::PK8.to_vec())];
    cx.update(|window, cx| ImportKey::open(workspace.downgrade(), keys.into(), window, cx));
    cx.run_until_parked();
    assert!(cx.update(|window, cx| window.has_active_dialog(cx)));
    workspace.update_in(cx, |w, window, cx| w.lock(window, cx));
    cx.run_until_parked();
    cx.executor().advance_clock(std::time::Duration::from_secs(2));
    cx.run_until_parked();
    assert!(!cx.update(|window, cx| window.has_active_dialog(cx)));
}

#[gpui_kit::test]
fn the_storage_moves_and_is_found_again(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (home, cloud) = (dir.path().join("home"), dir.path().join("cloud"));
    fs::create_dir(&cloud).unwrap();
    let (workspace, cx) = start(&home, cx);
    unlock(&workspace, cx);
    let library = workspace.read_with(cx, |w, _| w.library.clone());
    library.add("a.txt", b"one").unwrap();
    // Somebody still works with the documents.
    workspace.update_in(cx, |w, window, cx| w.use_folder(cloud.clone(), window, cx));
    cx.run_until_parked();
    assert!(!workspace.read_with(cx, |w, _| w.is_moved()));
    drop(library);

    workspace.update_in(cx, |w, window, cx| w.use_folder(cloud.clone(), window, cx));
    cx.run_until_parked();
    let storage = workspace.read_with(cx, |w, _| {
        assert!(matches!(w.vault, VaultState::Locked) && w.is_moved() && !w.moving);
        w.storage.clone()
    });
    assert!(storage.starts_with(&cloud) && storage.join(storage::VAULT).exists());
    unlock(&workspace, cx);
    assert_eq!(names(&workspace, cx), ["a.txt"]);
    workspace.read_with(cx, |w, _| assert_eq!(w.settings.storage.as_ref(), Some(&storage)));

    // The disk is not connected: no new vault instead of the old one.
    let away = dir.path().join("away");
    fs::rename(&cloud, &away).unwrap();
    workspace.update_in(cx, |w, window, cx| {
        w.lock(window, cx);
        assert!(matches!(w.vault, VaultState::Lost));
        // The user shows where it is now.
        w.use_folder(away.clone(), window, cx);
        assert!(matches!(w.vault, VaultState::Locked));
        w.page = Page::Settings;
    });
    unlock(&workspace, cx);
    assert_eq!(names(&workspace, cx), ["a.txt"]);
}

#[gpui_kit::test]
fn a_key_added_before_unlocking_is_asked_about_after(cx: &mut TestAppContext) {
    use component::WindowExt;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Key-6.pk8");
    fs::write(&file, testing::PK8).unwrap();
    let (workspace, cx) = start(&dir.path().join("home"), cx);
    workspace.update_in(cx, |w, window, cx| w.open_paths(vec![file], window, cx));
    unlock(&workspace, cx);
    assert!(cx.update(|window, cx| window.has_active_dialog(cx)));
}

#[gpui_kit::test]
fn folders_tags_and_repeated_files(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Договір.txt");
    fs::write(&file, "текст").unwrap();
    let (workspace, cx) = start(&dir.path().join("home"), cx);
    unlock(&workspace, cx);
    let rent = workspace.update_in(cx, |w, window, cx| {
        w.apply(Edit::NewFolder { parent: None, document: None }, "Оренда", window, cx).unwrap();
        w.folder.unwrap()
    });
    // New files go to the chosen folder.
    workspace.update_in(cx, |w, window, cx| w.open_paths(vec![file.clone()], window, cx));
    cx.run_until_parked();
    let id = workspace.update_in(cx, |w, window, cx| {
        let document = w.documents[0].clone();
        assert_eq!(document.folder, Some(rent));
        w.apply(Edit::Tags(document.id), "договір, 2026", window, cx).unwrap();
        w.chosen_tags.insert("договір".into());
        document.id
    });
    workspace.read_with(cx, |w, _| assert_eq!(w.opened.as_ref().unwrap().document.tags.len(), 2));
    cx.run_until_parked();

    // The same file is opened, not added again, and stays where it was.
    workspace.update_in(cx, |w, window, cx| {
        w.folder = None;
        w.open_paths(vec![file], window, cx)
    });
    cx.run_until_parked();
    workspace.read_with(cx, |w, _| {
        assert_eq!(w.documents.len(), 1);
        assert_eq!((w.opened.as_ref().unwrap().document.id, w.folder), (id, Some(rent)));
    });

    workspace.update_in(cx, |w, window, cx| {
        w.move_item(Item::Folder(rent), Some(rent), window, cx);
        w.apply(Edit::Tags(id), "", window, cx).unwrap();
        assert!(w.chosen_tags.is_empty(), "a tag that is gone must not hide documents");
        w.remove_folder(rent, window, cx);
        assert!(w.folders.0.is_empty() && w.folder.is_none() && w.documents[0].folder.is_none());
        w.lock(window, cx);
        assert!(w.folders.0.is_empty());
    });
}

#[gpui_kit::test]
fn an_archive_opens_as_a_tree(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("two.asice");
    let part = |name: &str, data: &[u8]| ua_kep::asice::Document {
        name: name.into(),
        mime: "text/plain".into(),
        data: data.into(),
    };
    let parts = vec![part("a.txt", b"first"), part("b.txt", b"second")];
    let package = ua_kep::asice::Package::sign_many(parts, &testing::seller()).unwrap();
    fs::write(&file, package.to_bytes().unwrap()).unwrap();
    let (workspace, cx) = start(&dir.path().join("home"), cx);
    unlock(&workspace, cx);
    workspace.update_in(cx, |w, window, cx| w.open_paths(vec![file], window, cx));
    cx.run_until_parked();
    let text = |cx: &mut VisualTestContext| {
        workspace.read_with(cx, |w, cx| match &w.opened.as_ref().unwrap().view {
            View::Text { state, .. } => state.read(cx).value().to_string(),
            _ => panic!("no text"),
        })
    };
    assert_eq!(text(cx), "first");
    let second = workspace.read_with(cx, |w, _| {
        let archive = w.opened.as_ref().unwrap().archive.as_ref().unwrap();
        let lines = crate::core::archive::lines(&archive.nodes, &|_| false);
        lines.iter().find(|l| l.node.name == "b.txt").unwrap().index
    });
    workspace.update_in(cx, |w, window, cx| w.show_entry(second, window, cx));
    cx.run_until_parked();
    assert_eq!(text(cx), "second");
}

#[gpui_kit::test]
fn signatures_are_remembered_but_changes_on_disk_are_noticed(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (document, signature) = (dir.path().join("contract.txt"), dir.path().join("contract.txt.p7s"));
    fs::write(&document, testing::TEXT).unwrap();
    fs::write(&signature, testing::leveled("detached-t")).unwrap();
    let home = dir.path().join("home");
    let (workspace, cx) = start(&home, cx);
    unlock(&workspace, cx);
    workspace.update_in(cx, |w, window, cx| w.open_paths(vec![document, signature], window, cx));
    cx.run_until_parked();
    let state = |cx: &mut VisualTestContext| {
        workspace.read_with(cx, |w, _| {
            let opened = w.opened.as_ref().unwrap();
            assert!(!opened.checking);
            assert!(matches!(opened.view, View::Text { .. }));
            (opened.document.clone(), opened.checks.iter().map(|(_, c)| c.verdict).collect::<Vec<_>>())
        })
    };
    let (stored, verdicts) = state(cx);
    assert_eq!(verdicts, [Verdict::Intact]);
    let open = |cx: &mut VisualTestContext| {
        workspace.update_in(cx, |w, window, cx| w.open_document(stored.id, window, cx));
        cx.run_until_parked();
    };
    open(cx);
    assert_eq!(state(cx).1, [Verdict::Intact]);

    let file = stored.files.iter().find(|f| f.name.ends_with(".p7s")).unwrap();
    let folder = home.join("documents").join(stored.id.to_string());
    fs::write(folder.join(format!("{}.bin", file.blob)), "other").unwrap();
    open(cx);
    assert_eq!(state(cx).1, [Verdict::NotChecked]);

    // Going to another place while signatures are checked leaves nothing behind.
    workspace.update_in(cx, |w, window, cx| {
        w.open_document(stored.id, window, cx);
        w.lock(window, cx);
    });
    cx.run_until_parked();
    assert!(workspace.read_with(cx, |w, _| w.opened.is_none()));
}
