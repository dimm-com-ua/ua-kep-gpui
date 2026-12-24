//! Dialog that asks for the password of a key: to store the key and to find its certificate.
use super::{widgets, workspace::Workspace};
use crate::core::{
    Error, Result, certs, trust,
    vault::{KeyEntry, prepare_key},
};
use gpui_kit::{
    component::{
        WindowExt,
        button::{Button, ButtonVariants},
        checkbox::Checkbox,
        h_flex,
        input::{Input, InputEvent, InputState},
        notification::Notification,
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use std::{cell::Cell, collections::VecDeque, path::PathBuf, sync::Arc};
use ua_kep::asice::trust::TrustStore;
use zeroize::Zeroizing;

/// Asks the providers about a key. Blocking, uses the network.
pub struct Lookup {
    pub store: Option<Arc<TrustStore>>,
    pub home: PathBuf,
}

pub struct Outcome {
    pub found: Option<Found>,
    /// Providers that did not answer.
    pub silent: Vec<String>,
    /// Providers that offer no search by key.
    pub without_search: Vec<String>,
    /// Set if the list of providers had to be downloaded first.
    pub store: Option<Arc<TrustStore>>,
}

pub struct Found {
    pub provider: String,
    /// The certificate to sign with.
    pub signing: Vec<u8>,
    pub certificates: Vec<Vec<u8>>,
}

impl Lookup {
    pub fn run(self, key: &KeyEntry, password: Option<&str>) -> Result<Outcome> {
        let ready = self.store.filter(|s| !s.directory().entries().is_empty());
        let (store, fresh) = match ready {
            Some(store) => (store, None),
            None => {
                let store = Arc::new(trust::download(&self.home)?);
                (store.clone(), Some(store))
            }
        };
        let answer = key.discover(password, store.directory())?;
        let found = answer
            .found
            .map(|found| {
                let signer = key.signer(password, &found.certificates)?;
                Ok::<_, Error>(Found {
                    provider: found.provider,
                    signing: certs::to_der(signer.certificate())?,
                    certificates: found.certificates.iter().map(certs::to_der).collect::<Result<_>>()?,
                })
            })
            .transpose()?;
        Ok(Outcome { found, silent: answer.silent, without_search: answer.without_search, store: fresh })
    }
}

#[derive(Clone)]
enum Source {
    File {
        name: String,
        bytes: Zeroizing<Vec<u8>>,
    },
    /// The key is stored already, only its certificate is needed.
    Stored(Box<KeyEntry>),
}

pub struct ImportKey {
    workspace: WeakEntity<Workspace>,
    dialog: Option<component::dialog::DialogId>,
    source: Source,
    /// Keys to ask about after this one.
    rest: VecDeque<(String, Vec<u8>)>,
    password: Entity<InputState>,
    remember: bool,
    /// Ask the providers if the file has no certificate.
    search: bool,
    busy: bool,
    error: Option<SharedString>,
    _subscription: Subscription,
}

impl ImportKey {
    /// Ask about the keys one after another: each has its own password.
    pub fn open(
        workspace: WeakEntity<Workspace>,
        mut keys: VecDeque<(String, Vec<u8>)>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let Some((name, bytes)) = keys.pop_front() else { return };
        let source = Source::File { name, bytes: Zeroizing::new(bytes) };
        Self::show(workspace, source, keys, window, cx);
    }

    /// Find the certificate of a stored key that needs its password.
    pub fn find(workspace: WeakEntity<Workspace>, key: KeyEntry, window: &mut Window, cx: &mut App) {
        Self::show(workspace, Source::Stored(Box::new(key)), VecDeque::new(), window, cx);
    }

    fn show(
        workspace: WeakEntity<Workspace>,
        source: Source,
        rest: VecDeque<(String, Vec<u8>)>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let title = match source {
            Source::File { .. } => "Додати ключ",
            Source::Stored(_) => "Знайти сертифікат",
        };
        let search = workspace.upgrade().is_some_and(|w| w.read(cx).settings.find_certificates);
        let view = cx.new(|cx| {
            let password =
                cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Пароль ключа, якщо він є"));
            let subscription =
                cx.subscribe_in(&password, window, |this: &mut Self, _, event: &InputEvent, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. }) {
                        this.submit(window, cx);
                    }
                });
            Self {
                workspace,
                dialog: None,
                source,
                rest,
                password,
                remember: false,
                search,
                busy: false,
                error: None,
                _subscription: subscription,
            }
        });
        let input = view.read(cx).password.clone();
        let content = view.clone();
        let focus = Cell::new(true);
        let id = window.open_dialog(cx, move |dialog, window, cx| {
            if focus.replace(false) {
                input.focus_handle(cx).focus(window, cx);
            }
            dialog
                .title(title)
                .overlay_closable(false)
                .on_ok({
                    let view = content.clone();
                    // Enter outside the fields does the same as the main button.
                    move |_, window, cx| {
                        view.update(cx, |this, cx| this.submit(window, cx));
                        false
                    }
                })
                .on_close({
                    let view = content.clone();
                    move |_, window, cx| view.update(cx, |this, cx| this.next(window, cx))
                })
                .child(content.clone())
        });
        view.update(cx, |this, _| this.dialog = Some(id));
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(workspace) = self.workspace.upgrade().filter(|_| !self.busy) else { return };
        let Some(known) = workspace.read(cx).unlocked().map(|v| v.parsed_certificates()) else {
            self.error = Some("Сховище заблоковано. Відкрийте його і додайте ключ ще раз".into());
            return cx.notify();
        };
        let password = Zeroizing::new(self.password.read(cx).value().to_string());
        let (source, remember, search) = (self.source.clone(), self.remember, self.search);
        let lookup = {
            let w = workspace.read(cx);
            Lookup { store: w.store.clone(), home: w.home().to_owned() }
        };
        self.busy = true;
        self.error = None;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let password = Some(password.as_str()).filter(|p| !p.is_empty());
                    match source {
                        Source::Stored(key) => {
                            let outcome = lookup.run(&key, password)?;
                            Ok::<_, Error>((key, false, Some(Ok(outcome))))
                        }
                        Source::File { name, bytes } => {
                            let key = prepare_key(&name, bytes.to_vec(), password, remember, &known)?;
                            // The key is fine even if the network is not.
                            let outcome = (search && key.certificate.is_none())
                                .then(|| lookup.run(&key, password));
                            Ok((Box::new(key), true, outcome))
                        }
                    }
                })
                .await;
            this.update_in(cx, |this, window, cx| {
                this.busy = false;
                let stored = result.and_then(|(key, new, outcome)| {
                    let (id, ready) = (key.id, key.certificate.is_some());
                    workspace.update(cx, |w, cx| {
                        cx.notify();
                        if new {
                            w.unlocked_mut().ok_or(Error::NoKey)?.add_key(*key)?;
                        }
                        Ok(match outcome {
                            Some(Ok(outcome)) => w.certificates_found(id, outcome, window, cx),
                            Some(Err(e)) => Notification::warning(format!(
                                "Ключ додано, але пошук сертифіката не вдався. {e}"
                            ))
                            .autohide(false),
                            None if ready => Notification::success("Ключ додано, ним можна підписувати"),
                            None => Notification::warning(
                                "Ключ додано, але без сертифіката. Додайте файл .cer або .p7b від вашого надавача",
                            ),
                        })
                    })
                });
                match stored {
                    Ok(note) => {
                        this.close(window, cx);
                        window.push_notification(note, cx);
                    }
                    Err(e) => this.error = Some(e.to_string().into()),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.dialog {
            window.close_dialog_by_id(id, cx);
        }
        self.next(window, cx);
    }

    fn next(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (workspace, rest) = (self.workspace.clone(), std::mem::take(&mut self.rest));
        if !rest.is_empty() {
            window.defer(cx, move |window, cx| Self::open(workspace, rest, window, cx));
        }
    }
}

impl Render for ImportKey {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (name, new) = match &self.source {
            Source::File { name, .. } => (name.clone(), true),
            Source::Stored(key) => (key.file_name.clone(), false),
        };
        v_flex()
            .gap_3()
            .child(div().text_sm().child(name))
            .child(Input::new(&self.password).id("key-password").mask_toggle().disabled(self.busy))
            .when(new, |this| {
                this.child(
                    Checkbox::new("remember")
                        .label("Запам'ятати пароль у зашифрованому сховищі")
                        .checked(self.remember)
                        .on_click(cx.listener(|this, checked: &bool, _, cx| {
                            this.remember = *checked;
                            cx.notify();
                        })),
                )
                .child(
                    Checkbox::new("search-certificate")
                        .label("Знайти сертифікат у надавачів, якщо його немає у файлі")
                        .checked(self.search)
                        .on_click(cx.listener(|this, checked: &bool, _, cx| {
                            this.search = *checked;
                            cx.notify();
                        })),
                )
            })
            .child(widgets::muted(
                "Щоб визначити надавача, програма запитує кваліфікованих надавачів зі списку ЦЗО. \
                 Вони отримують лише ідентифікатор відкритого ключа, без самого ключа й пароля.",
                cx,
            ))
            .children(self.error.clone().map(|e| widgets::error_text(e, cx)))
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("cancel-import")
                            .label("Скасувати")
                            .on_click(cx.listener(|this, _, window, cx| this.close(window, cx))),
                    )
                    .child(
                        Button::new("submit-import")
                            .primary()
                            .label(if new { "Додати" } else { "Знайти" })
                            .loading(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
                    ),
            )
    }
}
