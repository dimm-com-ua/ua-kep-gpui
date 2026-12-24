//! Signing dialog: which key, which format, which level.
use super::{unlock::Unlock, widgets, workspace::Workspace};
use crate::core::{
    Error, Result, certs,
    level::Level,
    library::{Document, Role},
    signing::{self, Kind},
    vault::KeyEntry,
};
use gpui_kit::{
    component::{
        ActiveTheme, Disableable, Sizable, WindowExt,
        button::{Button, ButtonVariants},
        h_flex,
        input::{Input, InputEvent, InputState},
        notification::Notification,
        radio::{Radio, RadioGroup},
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// What the dialog is going to do.
#[derive(Clone)]
pub enum Target {
    /// Sign the original in one of these formats, each with the levels it can have.
    New(Vec<(Kind, Vec<Level>)>),
    /// Add a signature to this stored file.
    CoSign(String),
}

pub struct Sign {
    workspace: Entity<Workspace>,
    dialog: Option<component::dialog::DialogId>,
    unlock: Entity<Unlock>,
    document: Document,
    target: Target,
    kind: usize,
    key: Option<Uuid>,
    /// Issuer and serial number of the certificates that signed this file before.
    signed: Vec<(String, String)>,
    password: Entity<InputState>,
    level: Level,
    busy: bool,
    error: Option<SharedString>,
    _subscriptions: Vec<Subscription>,
}

/// Everything the background thread needs.
struct Job {
    key: KeyEntry,
    password: Zeroizing<String>,
    known: Vec<ua_kep::Certificate>,
    store: Option<std::sync::Arc<ua_kep::asice::trust::TrustStore>>,
    library: std::sync::Arc<crate::core::library::Library>,
    document: Uuid,
    target: Target,
    kind: usize,
    level: Level,
}

impl Job {
    /// Returns the DER of the certificate that signed.
    fn run(self) -> Result<Vec<u8>> {
        let password = Some(self.password.as_str()).filter(|p| !p.is_empty());
        let signer = self.key.signer(password, &self.known)?;
        // Read the document again: it could change while the dialog was open.
        let document = self.library.get(self.document)?;
        let file = document.original().ok_or(Error::NoDocument)?;
        let original = self.library.read(document.id, file)?;
        match &self.target {
            Target::New(kinds) => {
                let kind = kinds.get(self.kind).map(|(k, _)| *k).ok_or(Error::NoDocument)?;
                let https = ua_kep::asice::trust::Https::ukraine()?;
                let online =
                    self.store.as_deref().map(|s| (s, &https as &dyn ua_kep::asice::trust::Transport));
                let signed = signing::sign(&file.name, &original, kind, self.level, &signer, online)?;
                self.library.attach(document.id, &signed.name, signed.role, &signed.data, None)?;
            }
            Target::CoSign(name) => {
                let stored = document.files.iter().find(|f| f.name == *name).ok_or(Error::NoDocument)?;
                let bytes = self.library.read(document.id, stored)?;
                let source = (stored.role == Role::Signature).then_some(original.as_slice());
                let signed = signing::co_sign(&bytes, source, &signer)?;
                // The file the user brought stays as it was, the result is a new one.
                let replace = (stored.role != Role::Original).then_some(name.as_str());
                self.library.attach(
                    document.id,
                    &co_signed_name(name),
                    stored_role(stored.role),
                    &signed,
                    replace,
                )?;
            }
        }
        certs::to_der(signer.certificate())
    }
}

fn stored_role(role: Role) -> Role {
    if role == Role::Original { Role::Signed } else { role }
}
fn co_signed_name(name: &str) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{} (підписано){}", &name[..dot], &name[dot..]),
        _ => format!("{name} (підписано)"),
    }
}

/// A level with a line that says what it gives.
pub(super) fn level_radio(index: usize, level: Level, format: ua_kep::Format, cx: &App) -> Radio {
    Radio::new(("level", index))
        .label(level.name(format))
        .child(widgets::muted(level.description(), cx).text_xs())
}

impl Sign {
    pub fn open(
        workspace: Entity<Workspace>,
        document: Document,
        target: Target,
        window: &mut Window,
        cx: &mut App,
    ) {
        let title = match target {
            Target::New(_) => "Підписати документ",
            Target::CoSign(_) => "Додати ще один підпис",
        };
        let view = cx.new(|cx| {
            let password = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Пароль ключа"));
            let subscriptions = vec![
                cx.subscribe_in(&password, window, |this: &mut Self, _, event: &InputEvent, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. }) {
                        this.submit(window, cx);
                    }
                }),
                // The vault can be opened or locked while the dialog is on screen.
                cx.observe(&workspace, |_, _, cx| cx.notify()),
            ];
            let state = workspace.read(cx);
            let level = if state.store.is_some() { state.settings.level } else { Level::B };
            let unlock = state.unlock.clone();
            let signed = match (&target, &state.opened) {
                (Target::CoSign(name), Some(opened)) => opened
                    .checks
                    .iter()
                    .filter(|(file, _)| file == name)
                    .flat_map(|(_, check)| &check.signers)
                    .map(|s| (s.identity.issuer.clone(), s.identity.serial.clone()))
                    .collect(),
                _ => vec![],
            };
            Self {
                workspace,
                dialog: None,
                unlock,
                document,
                target,
                kind: 0,
                key: None,
                signed,
                password,
                level,
                busy: false,
                error: None,
                _subscriptions: subscriptions,
            }
        });
        let content = view.clone();
        let id = window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title(title)
                .w(px(520.))
                .overlay_closable(false)
                .on_ok({
                    let view = content.clone();
                    // Enter outside the fields does the same as the main button.
                    move |_, window, cx| {
                        view.update(cx, |this, cx| this.submit(window, cx));
                        false
                    }
                })
                .child(content.clone())
        });
        view.update(cx, |this, _| this.dialog = Some(id));
    }

    /// The key picked by the user, otherwise the first one that has not signed the file yet.
    fn selected<'a>(&self, keys: &'a [KeyEntry]) -> Option<&'a KeyEntry> {
        match self.key {
            Some(id) => keys.iter().find(|k| k.id == id),
            None => keys.iter().find(|k| !self.has_signed(k)).or(keys.first()),
        }
    }

    fn has_signed(&self, key: &KeyEntry) -> bool {
        key.certificate
            .as_deref()
            .and_then(certs::identity_of_der)
            .is_some_and(|i| self.signed.contains(&(i.issuer, i.serial)))
    }

    /// Levels of the chosen format. A co-signature is always a basic one.
    fn levels(&self) -> &[Level] {
        match &self.target {
            Target::New(kinds) => kinds.get(self.kind).map_or(&[Level::B], |(_, l)| l.as_slice()),
            Target::CoSign(_) => &[Level::B],
        }
    }

    /// The wanted level, or the highest one below it that this format has.
    fn level(&self) -> Level {
        self.levels().iter().copied().filter(|l| *l <= self.level).max().unwrap_or_default()
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let state = self.workspace.read(cx);
        let Some(vault) = state.unlocked() else { return };
        let Some(key) = self.selected(vault.keys()).cloned() else { return };
        let (id, level) = (key.id, self.level());
        let job = Job {
            key,
            password: Zeroizing::new(self.password.read(cx).value().to_string()),
            known: vault.parsed_certificates(),
            store: state.store.clone(),
            library: state.library.clone(),
            document: self.document.id,
            target: self.target.clone(),
            kind: self.kind,
            level,
        };
        self.busy = true;
        self.error = None;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx.background_spawn(async move { job.run() }).await;
            this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(certificate) => {
                        let document = this.document.id;
                        this.close(window, cx);
                        this.workspace.update(cx, |w, cx| {
                            // Only a label in the key list, the signature is already saved.
                            if let Some(Err(e)) = w.unlocked_mut().map(|v| v.link(id, certificate)) {
                                w.show_error(&e, window, cx);
                            }
                            w.document_changed(document, window, cx);
                        });
                        window.push_notification(Notification::success("Документ підписано"), cx);
                    }
                    Err(e) => {
                        // Nothing was signed: a weaker signature must be the user's own choice.
                        let text = match level {
                            Level::B => e.to_string(),
                            _ => format!(
                                "{e}. Підпис не створено. Повторіть пізніше або виберіть базовий рівень"
                            ),
                        };
                        this.error = Some(text.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn close(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.dialog {
            window.close_dialog_by_id(id, cx);
        }
    }

    fn key_list(&self, keys: &[KeyEntry], cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected(keys).map(|k| k.id);
        v_flex().id("sign-keys").gap_2().max_h(px(180.)).overflow_y_scroll().children(
            keys.iter().enumerate().map(|(index, key)| {
                let id = key.id;
                let active = selected == Some(id);
                let theme = cx.theme();
                let signed = self.has_signed(key);
                let owner = key.certificate.as_deref().and_then(certs::identity_of_der);
                div()
                    .id(("sign-key", index))
                    .test_support()
                    .p_3()
                    .border_1()
                    .rounded(theme.radius)
                    .border_color(if active { theme.primary } else { theme.border })
                    .when(active, |this| this.bg(theme.list_active))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if this.selected_id(cx) != Some(id) {
                            this.password.update(cx, |p, cx| p.set_value("", window, cx));
                        }
                        this.key = Some(id);
                        this.error = None;
                        cx.notify();
                    }))
                    .child(match owner {
                        Some(owner) => widgets::identity_brief(&owner, cx),
                        None => v_flex()
                            .child(key.file_name.clone())
                            .child(widgets::muted("Сертифікат ще не знайдено", cx)),
                    })
                    .when(signed, |this| {
                        this.child(
                            div().text_sm().text_color(cx.theme().warning).child("Вже підписав цей файл"),
                        )
                    })
            }),
        )
    }

    fn selected_id(&self, cx: &App) -> Option<Uuid> {
        let vault = self.workspace.read(cx).unlocked()?;
        self.selected(vault.keys()).map(|k| k.id)
    }
}

impl Render for Sign {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let state = self.workspace.read(cx);
        let has_roots = state.store.is_some();
        let Some(vault) = state.unlocked() else {
            return v_flex().items_center().py_4().child(self.unlock.clone());
        };
        let keys = vault.keys().to_vec();
        if keys.is_empty() {
            return v_flex().gap_3().child("У сховищі ще немає ключів.").child(
                Button::new("go-to-keys").primary().label("Додати ключ").on_click(cx.listener(
                    |this, _, window, cx| {
                        this.close(window, cx);
                        this.workspace.update(cx, |w, cx| w.go(super::workspace::Page::Keys, cx));
                    },
                )),
            );
        }
        let ask_password = self.selected(&keys).is_some_and(KeyEntry::needs_password);
        let list = self.key_list(&keys, cx).into_any_element();
        let format = match &self.target {
            Target::New(kinds) => kinds.get(self.kind).map(|(k, _)| k.format()),
            Target::CoSign(_) => None,
        };
        let label = |text: &'static str| div().text_sm().font_weight(FontWeight::MEDIUM).child(text);
        let fields = v_flex()
            .gap_3()
            .child(widgets::muted(self.document.name.clone(), cx))
            .child(label("Ключ"))
            .child(list)
            .when(ask_password, |this| {
                this.child(Input::new(&self.password).id("sign-password").mask_toggle().disabled(self.busy))
            })
            .map(|this| match &self.target {
                Target::New(kinds) => this.child(label("Формат")).child(
                    RadioGroup::vertical("sign-kind")
                        .children(
                            kinds
                                .iter()
                                .enumerate()
                                .map(|(i, (k, _))| Radio::new(("kind", i)).label(k.title())),
                        )
                        .selected_index(Some(self.kind))
                        .on_click(cx.listener(|this, index: &usize, _, cx| {
                            this.kind = *index;
                            cx.notify();
                        })),
                ),
                Target::CoSign(name) => this.child(widgets::muted(
                    format!("Підпис буде додано до файлу «{name}». Наявні підписи залишаться чинними."),
                    cx,
                )),
            })
            .when_some(format, |this, format| {
                let levels = self.levels();
                let button = |(i, level): (usize, &Level)| {
                    let (chosen, level) = (*level == self.level(), *level);
                    Button::new(("level", i))
                        .small()
                        .map(|b| if chosen { b.primary() } else { b.outline() })
                        .label(level.name(format))
                        .disabled(level != Level::B && !has_roots)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.level = level;
                            cx.notify();
                        }))
                };
                let buttons: Vec<_> = levels.iter().enumerate().map(button).collect();
                this.child(label("Рівень підпису"))
                    .child(h_flex().gap_2().flex_wrap().children(buttons))
                    .child(widgets::muted(
                        if levels.len() == 1 {
                            "PDF уже підписано, тому ще один підпис у ньому може бути лише базовим"
                        } else {
                            self.level().description()
                        },
                        cx,
                    ))
                    .when(!has_roots, |this| {
                        this.child(widgets::muted(
                            "Щоб підписувати з позначкою часу, завантажте сертифікати ЦЗО в налаштуваннях.",
                            cx,
                        ))
                    })
                    .when(self.level() != Level::B, |this| {
                        this.child(widgets::muted(
                            "Потрібен інтернет. Надавач отримає геш підпису, але не документ.",
                            cx,
                        ))
                    })
            });
        // The buttons stay on the screen however low the window is.
        let height = window.viewport_size().height - px(220.);
        v_flex()
            .gap_3()
            .child(div().id("sign-fields").max_h(height).overflow_y_scroll().child(fields))
            .children(self.error.clone().map(|e| widgets::error_text(e, cx)))
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("cancel-sign")
                            .label("Скасувати")
                            .on_click(cx.listener(|this, _, window, cx| this.close(window, cx))),
                    )
                    .child(
                        Button::new("submit-sign")
                            .primary()
                            .label("Підписати")
                            .loading(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
                    ),
            )
    }
}
