//! The list of documents: folders, tags and search.
use super::{widgets, workspace::Workspace};
use crate::core::{
    Error, Result,
    library::Document,
    organize::{self, Folder, Row},
};
use gpui_kit::{
    assets::IconName,
    component::{
        ActiveTheme, Icon, Selectable, Sizable, WindowExt,
        button::{Button, ButtonVariant, ButtonVariants},
        dialog::DialogButtonProps,
        h_flex,
        input::{Input, InputEvent, InputState},
        menu::{ContextMenuExt, DropdownMenu, PopupMenu, PopupMenuItem},
        scroll::ScrollableElement,
        tag::Tag,
        tooltip::Tooltip,
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use uuid::Uuid;

/// What is being dragged over the list.
#[derive(Clone)]
struct Dragged {
    item: Item,
    name: SharedString,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Item {
    Document(Uuid),
    Folder(Uuid),
}

impl Render for Dragged {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_3()
            .py_1()
            .text_sm()
            .rounded(cx.theme().radius)
            .bg(cx.theme().background)
            .border_1()
            .border_color(cx.theme().border)
            .shadow_md()
            .child(self.name.clone())
    }
}

/// What the dialog with one field changes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Edit {
    NewFolder { parent: Option<Uuid>, document: Option<Uuid> },
    RenameFolder(Uuid),
    Tags(Uuid),
}

impl Workspace {
    pub(super) fn document_list(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let query = self.search.read(cx).value().trim().to_owned();
        let filtered = !query.is_empty() || !self.chosen_tags.is_empty();
        let rows: Vec<AnyElement> = if filtered {
            let found = self.documents.iter().filter(|d| organize::matches(d, &query, &self.chosen_tags));
            found.enumerate().map(|(i, d)| self.document_row(i, d, 0, true, cx).into_any_element()).collect()
        } else {
            let mut index = 0;
            let mut element = |row: &Row| match row {
                Row::Folder { folder, depth, count, open } => {
                    self.folder_row(folder, *depth + 1, *count, *open, cx).into_any_element()
                }
                Row::Document { document, depth } => {
                    index += 1;
                    self.document_row(index - 1, document, *depth + 1, false, cx).into_any_element()
                }
            };
            let rows = organize::tree(&self.documents, &self.folders, &self.closed_folders);
            rows.iter().map(&mut element).collect()
        };
        let nothing = rows.is_empty();
        let parent = self.folder;
        v_flex()
            .w(px(260.))
            .flex_none()
            .h_full()
            .border_r_1()
            .border_color(cx.theme().border)
            .child(
                v_flex()
                    .p_2()
                    .gap_2()
                    .child(
                        h_flex()
                            .gap_1()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&self.search).id("search").small().cleanable(true)),
                            )
                            .child(
                                Button::new("add-files")
                                    .primary()
                                    .small()
                                    .icon(Icon::new(IconName::Plus))
                                    .tooltip("Додати файли")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.pick("Додати", true, window, cx, Self::open_paths)
                                    })),
                            )
                            .child(
                                Button::new("add-folder")
                                    .outline()
                                    .small()
                                    .icon(Icon::new(IconName::FolderPlus))
                                    .tooltip("Нова тека")
                                    .on_click(cx.listener(move |_, _, window, cx| {
                                        let edit = Edit::NewFolder { parent, document: None };
                                        EditDialog::open(cx.entity(), edit, window, cx)
                                    })),
                            ),
                    )
                    .children(self.tag_filter(cx)),
            )
            .when(!filtered && !nothing, |this| this.child(self.top_row(cx)))
            .child(
                div().flex_1().min_h_0().child(
                    v_flex()
                        .size_full()
                        .pb_3()
                        .children(rows)
                        .when(nothing, |this| {
                            let text = if filtered {
                                "Нічого не знайдено"
                            } else {
                                "Натисніть «+» або перетягніть файли у це вікно"
                            };
                            this.child(widgets::muted(text, cx).p_3())
                        })
                        .overflow_y_scrollbar(),
                ),
            )
            .when(self.damaged > 0, |this| {
                let text = format!("Не вдалося прочитати документів: {}", self.damaged);
                this.child(widgets::error_text(text, cx).p_3())
            })
    }

    /// Tags in use. A click leaves only documents that have all the chosen ones.
    fn tag_filter(&self, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        let tags = organize::tags(&self.documents);
        (!tags.is_empty()).then(|| {
            h_flex().id("tags").gap_1().flex_wrap().max_h(px(84.)).overflow_y_scroll().children(
                tags.into_iter().enumerate().map(|(index, (tag, count))| {
                    let chosen = self.chosen_tags.contains(&tag);
                    Button::new(("tag", index))
                        .xsmall()
                        .map(|b| if chosen { b.primary() } else { b.outline() })
                        .selected(chosen)
                        .label(format!("#{tag} {count}"))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if !this.chosen_tags.remove(&tag) {
                                this.chosen_tags.insert(tag.clone());
                            }
                            cx.notify();
                        }))
                }),
            )
        })
    }

    /// Leads out of all folders, for new files and for dropping.
    fn top_row(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let row = widgets::tree_row("all-documents", 0, self.folder.is_none(), cx)
            .on_click(cx.listener(|this, _, _, cx| {
                this.folder = None;
                cx.notify();
            }))
            .child(Icon::new(IconName::Inbox).small().text_color(cx.theme().muted_foreground).flex_none())
            .child(widgets::tree_name("Усі документи"))
            .child(widgets::muted(self.documents.len().to_string(), cx).text_xs());
        self.accept(row, None, cx).test_support()
    }

    /// Let a row take files, documents and folders dropped on it.
    fn accept(&self, row: Stateful<Div>, folder: Option<Uuid>, cx: &mut Context<Self>) -> Stateful<Div> {
        row.drag_over::<Dragged>(|style, _, _, cx| style.bg(cx.theme().drop_target))
            .drag_over::<ExternalPaths>(|style, _, _, cx| style.bg(cx.theme().drop_target))
            .on_drop(cx.listener(move |this, dragged: &Dragged, window, cx| {
                this.move_item(dragged.item, folder, window, cx)
            }))
            .on_drop(cx.listener(move |this, paths: &ExternalPaths, window, cx| {
                cx.stop_propagation();
                this.folder = folder;
                this.open_paths(paths.paths().to_vec(), window, cx)
            }))
    }

    fn folder_row(
        &self,
        folder: &Folder,
        depth: usize,
        count: usize,
        open: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let id = folder.id;
        let theme = cx.theme();
        let workspace = cx.entity();
        let name = SharedString::from(folder.name.clone());
        let dragged = Dragged { item: Item::Folder(id), name: name.clone() };
        let row_id = ElementId::Name(format!("folder-{}", folder.name).into());
        let row = widgets::tree_row(row_id, depth, self.folder == Some(id), cx)
            .on_click(cx.listener(move |this, _, _, cx| {
                // The first click chooses the folder, the next ones open and close it.
                let chosen = this.folder == Some(id);
                this.folder = Some(id);
                if !this.closed_folders.remove(&id) && chosen {
                    this.closed_folders.insert(id);
                }
                cx.notify();
            }))
            .on_drag(dragged, |dragged, _, _, cx| cx.new(|_| dragged.clone()))
            .child(Icon::new(if open { IconName::FolderOpen } else { IconName::Folder }).small().flex_none())
            .child(widgets::tree_name(name))
            .child(div().text_xs().text_color(theme.muted_foreground).child(count.to_string()));
        self.accept(row, Some(id), cx).test_support().context_menu(move |menu, _, _| {
            let edit = |edit: Edit| {
                let workspace = workspace.clone();
                move |_: &ClickEvent, window: &mut Window, cx: &mut App| {
                    EditDialog::open(workspace.clone(), edit, window, cx)
                }
            };
            let remove = workspace.clone();
            menu.item(
                PopupMenuItem::new("Нова тека всередині…")
                    .on_click(edit(Edit::NewFolder { parent: Some(id), document: None })),
            )
            .item(PopupMenuItem::new("Перейменувати…").on_click(edit(Edit::RenameFolder(id))))
            .separator()
            .item(PopupMenuItem::new("Видалити теку…").danger().on_click(
                move |_, window, cx| remove.update(cx, |w, cx| w.confirm_remove_folder(id, window, cx)),
            ))
        })
    }

    fn document_row(
        &self,
        index: usize,
        document: &Document,
        depth: usize,
        with_path: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let id = document.id;
        let theme = cx.theme();
        let (icon, color) = if document.is_signed() {
            (IconName::FileCheck, theme.success)
        } else {
            (IconName::FileText, theme.muted_foreground)
        };
        let path = document.folder.map(|f| self.folders.path(f)).filter(|p| with_path && !p.is_empty());
        let selected = self.opened.as_ref().is_some_and(|o| o.document.id == id);
        let name = SharedString::from(document.name.clone());
        let dragged = Dragged { item: Item::Document(id), name: name.clone() };
        let workspace = cx.entity();
        let tags = document.tags.iter().map(|t| format!("#{t}")).collect::<Vec<_>>().join(" ");
        // While searching it matters more where the document is.
        let aside = path.unwrap_or_else(|| tags.clone());
        let mut hint = format!("{name}\nЗмінено {}", widgets::date_time(document.updated));
        if !tags.is_empty() {
            hint = format!("{hint}\n{tags}");
        }
        widgets::tree_row(("document", index), depth, selected, cx)
            .test_support()
            .tooltip(move |window, cx| Tooltip::new(hint.clone()).build(window, cx))
            .on_click(cx.listener(move |this, _, window, cx| this.open_document(id, window, cx)))
            .on_drag(dragged, |dragged, _, _, cx| cx.new(|_| dragged.clone()))
            .child(Icon::new(icon).small().text_color(color).flex_none())
            .child(widgets::tree_name(name))
            .when(!aside.is_empty(), |this| {
                this.child(
                    div()
                        .max_w(px(96.))
                        .flex_none()
                        .truncate()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(aside),
                )
            })
            .context_menu(move |menu, window, cx| {
                let tags = workspace.clone();
                let menu = menu.item(PopupMenuItem::new("Теги…").on_click(move |_, window, cx| {
                    EditDialog::open(tags.clone(), Edit::Tags(id), window, cx)
                }));
                let workspace = workspace.clone();
                menu.submenu("Перемістити до", window, cx, move |menu, _, cx| {
                    folder_menu(menu, &workspace, id, cx)
                })
            })
    }

    /// Place and tags of the open document, under its name.
    pub(super) fn document_place(
        &self,
        document: &Document,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let id = document.id;
        let workspace = cx.entity();
        let path = document.folder.map(|f| self.folders.path(f)).filter(|p| !p.is_empty());
        h_flex()
            .gap_1()
            .flex_wrap()
            .child(
                Button::new("move-document")
                    .ghost()
                    .xsmall()
                    .icon(Icon::new(IconName::Folder))
                    .label(path.unwrap_or_else(|| "Без теки".into()))
                    .tooltip("Перемістити до іншої теки")
                    .dropdown_menu(move |menu, _, cx| folder_menu(menu, &workspace, id, cx)),
            )
            .children(document.tags.iter().map(|tag| Tag::secondary().small().child(format!("#{tag}"))))
            .child(
                Button::new("edit-tags")
                    .ghost()
                    .xsmall()
                    .icon(Icon::new(IconName::Plus))
                    .label(if document.tags.is_empty() { "Додати теги" } else { "Теги" })
                    .on_click(cx.listener(move |_, _, window, cx| {
                        EditDialog::open(cx.entity(), Edit::Tags(id), window, cx)
                    })),
            )
    }

    pub(super) fn move_item(
        &mut self,
        item: Item,
        folder: Option<Uuid>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let result = match item {
            Item::Document(id) => self.library.place(id, folder),
            // Dropped on itself: the user has changed their mind.
            Item::Folder(id) if folder == Some(id) => return,
            Item::Folder(id) => self.library.move_folder(id, folder),
        };
        if let Err(e) = result {
            self.show_error(&e, window, cx);
        }
        self.arranged(window, cx);
    }

    /// Read the list again after folders or tags were changed. The preview stays.
    fn arranged(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
        if let Some(opened) = &mut self.opened
            && let Some(document) = self.documents.iter().find(|d| d.id == opened.document.id)
        {
            opened.document = document.clone();
        }
        let tags = organize::tags(&self.documents);
        self.chosen_tags.retain(|t| tags.contains_key(t));
        if self.folder.is_some_and(|f| self.folders.get(f).is_none()) {
            self.folder = None;
        }
        cx.notify();
    }

    pub(super) fn apply(
        &mut self,
        edit: Edit,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<()> {
        match edit {
            Edit::NewFolder { parent, document } => {
                let id = self.library.add_folder(text, parent)?;
                if let Some(parent) = parent {
                    self.closed_folders.remove(&parent);
                }
                match document {
                    Some(document) => self.library.place(document, Some(id))?,
                    None => self.folder = Some(id),
                }
            }
            Edit::RenameFolder(id) => self.library.rename_folder(id, text)?,
            Edit::Tags(id) => {
                let tags = organize::parse_tags(text, &organize::tags(&self.documents));
                self.library.set_tags(id, tags)?;
            }
        }
        self.arranged(window, cx);
        Ok(())
    }

    fn confirm_remove_folder(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.folders.get(id).map(|f| f.name.clone()) else { return };
        let workspace = cx.entity();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let workspace = workspace.clone();
            alert
                .title(format!("Видалити теку «{name}»?"))
                .description("Документи й теки з неї не зникнуть, вони перейдуть на рівень вище.")
                .button_props(
                    DialogButtonProps::default()
                        .ok_text("Видалити теку")
                        .ok_variant(ButtonVariant::Danger)
                        .cancel_text("Скасувати")
                        .show_cancel(true),
                )
                .on_ok(move |_, window, cx| {
                    workspace.update(cx, |w, cx| w.remove_folder(id, window, cx));
                    true
                })
        });
    }

    pub(super) fn remove_folder(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(e) = self.library.remove_folder(id) {
            self.show_error(&e, window, cx);
        }
        self.arranged(window, cx);
    }
}

/// Folders to put a document into.
fn folder_menu(mut menu: PopupMenu, workspace: &Entity<Workspace>, id: Uuid, cx: &App) -> PopupMenu {
    let state = workspace.read(cx);
    let current = state.documents.iter().find(|d| d.id == id).and_then(|d| d.folder);
    let mut places = vec![(None, "Без теки".to_owned())];
    places.extend(state.folders.paths().into_iter().map(|(id, path)| (Some(id), path)));
    for (folder, path) in places {
        let workspace = workspace.clone();
        menu =
            menu.item(PopupMenuItem::new(path).checked(folder == current).on_click(move |_, window, cx| {
                workspace.update(cx, |w, cx| w.move_item(Item::Document(id), folder, window, cx))
            }));
    }
    let workspace = workspace.clone();
    menu.scrollable(true).max_h(px(360.)).separator().item(PopupMenuItem::new("Нова тека…").on_click(
        move |_, window, cx| {
            let edit = Edit::NewFolder { parent: None, document: Some(id) };
            EditDialog::open(workspace.clone(), edit, window, cx)
        },
    ))
}

/// Dialog with one line of text.
struct EditDialog {
    workspace: Entity<Workspace>,
    dialog: Option<component::dialog::DialogId>,
    edit: Edit,
    text: Entity<InputState>,
    error: Option<SharedString>,
    _enter: Subscription,
}

impl EditDialog {
    /// The dialog reads the workspace, so it opens after the current update has ended.
    fn open(workspace: Entity<Workspace>, edit: Edit, window: &mut Window, cx: &mut App) {
        window.defer(cx, move |window, cx| Self::show(workspace, edit, window, cx));
    }

    fn show(workspace: Entity<Workspace>, edit: Edit, window: &mut Window, cx: &mut App) {
        let state = workspace.read(cx);
        let (title, hint, value) = match edit {
            Edit::NewFolder { parent: Some(parent), .. } => {
                let path = state.folders.path(parent);
                (format!("Нова тека в «{path}»"), "Назва теки", String::new())
            }
            Edit::NewFolder { .. } => ("Нова тека".into(), "Назва теки", String::new()),
            Edit::RenameFolder(id) => {
                let name = state.folders.get(id).map(|f| f.name.clone()).unwrap_or_default();
                ("Перейменувати теку".into(), "Назва теки", name)
            }
            Edit::Tags(id) => {
                let document = state.documents.iter().find(|d| d.id == id);
                let tags = document.map(|d| d.tags.join(", ")).unwrap_or_default();
                ("Теги документа".into(), "Наприклад: договір, оренда", tags)
            }
        };
        let view = cx.new(|cx| {
            let text = cx.new(|cx| InputState::new(window, cx).placeholder(hint).default_value(value));
            let enter =
                cx.subscribe_in(&text, window, |this: &mut Self, _, event: &InputEvent, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. }) {
                        this.submit(window, cx);
                    }
                });
            Self { workspace, dialog: None, edit, text, error: None, _enter: enter }
        });
        let content = view.clone();
        let id = window.open_dialog(cx, move |dialog, _, _| {
            let view = content.clone();
            dialog
                .title(title.clone())
                .w(px(420.))
                .on_ok(move |_, window, cx| {
                    view.update(cx, |this, cx| this.submit(window, cx));
                    false
                })
                .child(content.clone())
        });
        view.update(cx, |this, cx| {
            this.dialog = Some(id);
            this.text.update(cx, |text, cx| text.focus(window, cx));
        });
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.text.read(cx).value().to_string();
        let edit = self.edit;
        match self.workspace.update(cx, |w, cx| w.apply(edit, &text, window, cx)) {
            Ok(()) => self.close(window, cx),
            Err(e) => {
                self.error = Some(Error::to_string(&e).into());
                cx.notify();
            }
        }
    }

    fn close(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.dialog {
            window.close_dialog_by_id(id, cx);
        }
    }

    /// Tags used before that are not in the field yet.
    fn suggestions(&self, cx: &App) -> Vec<String> {
        if !matches!(self.edit, Edit::Tags(_)) {
            return vec![];
        }
        let known = organize::tags(&self.workspace.read(cx).documents);
        let typed = organize::parse_tags(&self.text.read(cx).value(), &known);
        known.into_keys().filter(|t| !typed.contains(t)).take(20).collect()
    }
}

impl Render for EditDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tags = matches!(self.edit, Edit::Tags(_));
        let suggestions = self.suggestions(cx);
        v_flex()
            .gap_3()
            .child(Input::new(&self.text).id("edit-text"))
            .when(tags, |this| this.child(widgets::muted("Кілька тегів розділяйте комами", cx)))
            .when(!suggestions.is_empty(), |this| {
                this.child(h_flex().gap_1().flex_wrap().children(suggestions.into_iter().enumerate().map(
                    |(index, tag)| {
                        Button::new(("suggested-tag", index))
                            .xsmall()
                            .outline()
                            .label(format!("#{tag}"))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                let text = this.text.read(cx).value().trim().trim_end_matches(',').to_owned();
                                let text =
                                    if text.is_empty() { tag.clone() } else { format!("{text}, {tag}") };
                                this.text.update(cx, |t, cx| t.set_value(text, window, cx));
                                cx.notify();
                            }))
                    },
                )))
            })
            .children(self.error.clone().map(|e| widgets::error_text(e, cx)))
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("cancel-edit")
                            .label("Скасувати")
                            .on_click(cx.listener(|this, _, window, cx| this.close(window, cx))),
                    )
                    .child(
                        Button::new("submit-edit")
                            .primary()
                            .label("Зберегти")
                            .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
                    ),
            )
    }
}
