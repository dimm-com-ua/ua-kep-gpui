//! Password form for the key vault: creates it the first time and opens it later.
use super::{
    widgets,
    workspace::{VaultState, Workspace},
};
use crate::core::{
    system::{self, Kind},
    vault::{MIN_PASSWORD, Vault},
};
use gpui_kit::{
    assets::IconName,
    component::{
        ActiveTheme, Icon, StyledExt,
        button::{Button, ButtonVariants},
        checkbox::Checkbox,
        input::{Input, InputEvent, InputState},
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use zeroize::Zeroizing;

pub struct Unlock {
    workspace: WeakEntity<Workspace>,
    password: Entity<InputState>,
    repeat: Entity<InputState>,
    /// Let the system open the vault that is being created.
    use_system: bool,
    kind: Kind,
    busy: bool,
    error: Option<SharedString>,
    _subscriptions: Vec<Subscription>,
}

impl Unlock {
    pub fn new(workspace: WeakEntity<Workspace>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let password = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Пароль сховища"));
        let repeat = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Повторіть пароль"));
        let subscriptions = [&password, &repeat]
            .map(|input| {
                cx.subscribe_in(input, window, |this, _, event: &InputEvent, window, cx| match event {
                    InputEvent::PressEnter { .. } => this.submit(window, cx),
                    InputEvent::Change => {
                        this.error = None;
                        cx.notify();
                    }
                    _ => {}
                })
            })
            .into();
        Self {
            workspace,
            password,
            repeat,
            use_system: true,
            kind: system::kind(),
            busy: false,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(workspace) = self.workspace.upgrade().filter(|_| !self.busy) else { return };
        let (create, path) = {
            let workspace = workspace.read(cx);
            (matches!(workspace.vault, VaultState::Missing), workspace.vault_path())
        };
        let password = Zeroizing::new(self.password.read(cx).value().to_string());
        if password.is_empty() {
            return;
        }
        if create && *password != *self.repeat.read(cx).value() {
            self.error = Some("Паролі не збігаються".into());
            return cx.notify();
        }
        self.busy = true;
        self.error = None;
        cx.notify();
        let use_system = create && self.use_system && self.kind != Kind::Unavailable;
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    if create { Vault::create(&path, &password) } else { Vault::unlock(&path, &password) }
                })
                .await;
            this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(vault) => {
                        for input in [&this.password, &this.repeat] {
                            input.update(cx, |input, cx| input.set_value("", window, cx));
                        }
                        workspace.update(cx, |w, cx| {
                            w.vault_opened(vault, window, cx);
                            if use_system {
                                w.set_system_unlock(true, window, cx);
                            }
                        });
                    }
                    Err(e) => this.error = Some(e.to_string().into()),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Show the prompt of the system. The password can still be used if it is cancelled.
    pub fn ask_system(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(workspace) = self.workspace.upgrade().filter(|_| !self.busy) else { return };
        let (home, path) = {
            let w = workspace.read(cx);
            (w.home().to_owned(), w.vault_path())
        };
        self.busy = true;
        self.error = None;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let key = system::unlock(&home)?;
                    key.map(|key| Vault::unlock_with_key(&path, key)).transpose()
                })
                .await;
            this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(Some(vault)) => workspace.update(cx, |w, cx| w.vault_opened(vault, window, cx)),
                    Ok(None) => {}
                    Err(e) => this.error = Some(e.to_string().into()),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

impl Render for Unlock {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let create =
            self.workspace.upgrade().is_some_and(|w| matches!(w.read(cx).vault, VaultState::Missing));
        let system = self
            .workspace
            .upgrade()
            .map_or(Kind::Unavailable, |w| if create { Kind::Unavailable } else { w.read(cx).system });
        let folder = self.workspace.upgrade().filter(|w| w.read(cx).is_moved());
        let folder = folder.map(|w| w.read(cx).storage.display().to_string());
        let text = if create {
            "У ньому зберігатимуться ваші документи, ключі та сертифікати. Усе шифрується цим паролем. \
             Пароль ніде не записується: якщо його забути, документи й ключі відновити неможливо."
        } else {
            "Відкрийте його, щоб побачити документи й ключі."
        };
        v_flex()
            .w(px(380.))
            .gap_3()
            .child(Icon::new(IconName::Lock).size_8().text_color(cx.theme().muted_foreground))
            .child(div().text_lg().font_semibold().child(if create {
                "Створіть сховище"
            } else {
                "Сховище заблоковано"
            }))
            .child(widgets::muted(text, cx))
            .children(folder.map(|f| widgets::muted(f, cx)))
            .when(system != Kind::Unavailable, |this| {
                this.child(
                    Button::new("system-unlock")
                        .primary()
                        .label(if system == Kind::TouchId {
                            "Відкрити з Touch ID"
                        } else {
                            "Відкрити паролем Mac"
                        })
                        .loading(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| this.ask_system(window, cx))),
                )
                .child(widgets::muted("Або введіть пароль сховища:", cx))
            })
            .child(Input::new(&self.password).id("vault-password").mask_toggle().disabled(self.busy))
            .when(create, |this| {
                this.child(Input::new(&self.repeat).id("vault-repeat").mask_toggle().disabled(self.busy))
                    .child(widgets::muted(format!("Щонайменше {MIN_PASSWORD} символів"), cx))
            })
            .when(create && self.kind != Kind::Unavailable, |this| {
                this.child(
                    Checkbox::new("use-system")
                        .label(if self.kind == Kind::TouchId {
                            "Відкривати з Touch ID або паролем Mac"
                        } else {
                            "Відкривати паролем Mac"
                        })
                        .checked(self.use_system)
                        .on_click(cx.listener(|this, checked: &bool, _, cx| {
                            this.use_system = *checked;
                            cx.notify();
                        })),
                )
            })
            .children(self.error.clone().map(|e| widgets::error_text(e, cx)))
            .child(
                Button::new("vault-submit")
                    .map(|b| if system == Kind::Unavailable { b.primary() } else { b.outline() })
                    .label(if create { "Створити сховище" } else { "Відкрити" })
                    .loading(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
            )
            .when(create, |this| {
                this.child(
                    Button::new("choose-folder")
                        .ghost()
                        .label("Обрати теку або відкрити наявне сховище")
                        .on_click(cx.listener(|this, _, window, cx| {
                            if let Some(workspace) = this.workspace.upgrade() {
                                workspace.update(cx, |w, cx| w.pick_folder(window, cx));
                            }
                        })),
                )
            })
    }
}
