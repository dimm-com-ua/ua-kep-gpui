//! Settings: trust anchors, signing defaults, vault security and the data folder.
use super::{
    widgets,
    workspace::{VaultState, Workspace},
};
use crate::core::{
    associate::{self, State},
    level::Level,
    system,
    vault::{MIN_PASSWORD, Vault},
};
use gpui_kit::{
    assets::IconName,
    component::{
        Disableable, Icon, StyledExt, WindowExt,
        button::{Button, ButtonVariants},
        dialog::DialogButtonProps,
        h_flex,
        input::{Input, InputState},
        notification::Notification,
        radio::{Radio, RadioGroup},
        scroll::ScrollableElement,
        switch::Switch,
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use std::path::PathBuf;
use ua_kep::Format;
use zeroize::Zeroizing;

const LOCK_MINUTES: [u32; 4] = [5, 10, 30, 60];

impl Workspace {
    pub(super) fn settings_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let has_roots = self.store.is_some();
        let open = self.unlocked().is_some();
        let kind = system::kind();
        let association = self.association_card(cx).into_any_element();
        let section = |title: &'static str| widgets::card(cx).child(div().font_semibold().child(title));
        v_flex()
            .size_full()
            .p_6()
            .gap_4()
            .child(div().text_xl().font_semibold().child("Налаштування"))
            .child(
                section("Перевірка підписувачів")
                    .child(widgets::muted(
                        "Щоб підтверджувати, хто саме підписав документ, потрібні кореневі сертифікати \
                         Центрального засвідчувального органу. Разом із ними програма отримує список \
                         надавачів. Джерело: czo.gov.ua.",
                        cx,
                    ))
                    .child(
                        Switch::new("update-roots")
                            .label("Завантажувати й оновлювати автоматично")
                            .checked(self.settings.update_roots)
                            .on_click(cx.listener(|this, on: &bool, window, cx| {
                                let on = *on;
                                this.change_settings(|s| s.update_roots = on, window, cx);
                            })),
                    )
                    .child(
                        Switch::new("find-certificates")
                            .label("Шукати сертифікат нового ключа у надавачів")
                            .checked(self.settings.find_certificates)
                            .on_click(cx.listener(|this, on: &bool, window, cx| {
                                let on = *on;
                                this.change_settings(|s| s.find_certificates = on, window, cx);
                            })),
                    )
                    .child(
                        h_flex()
                            .gap_3()
                            .child(
                                Button::new("download-roots")
                                    .map(|b| if has_roots { b.outline() } else { b.primary() })
                                    .icon(Icon::new(IconName::Download))
                                    .label(if has_roots { "Оновити сертифікати" } else { "Завантажити сертифікати" })
                                    .loading(self.downloading)
                                    .on_click(cx.listener(|this, _, window, cx| this.download_roots(true, window, cx))),
                            )
                            .child(widgets::muted(
                                if has_roots { "Сертифікати ЦЗО встановлено" } else { "Ще не завантажено" },
                                cx,
                            )),
                    ),
            )
            .child(
                section("Підписання")
                    .child(widgets::muted("Рівень підпису, який програма пропонує першим", cx))
                    .child(
                        RadioGroup::vertical("default-level")
                            .children(
                                Level::OFFERED
                                    .iter()
                                    .enumerate()
                                    .map(|(i, level)| super::sign::level_radio(i, *level, Format::DetachedCms, cx)),
                            )
                            .selected_index(Level::OFFERED.iter().position(|l| *l == self.settings.level))
                            .on_click(cx.listener(|this, index: &usize, window, cx| {
                                let level = Level::OFFERED[*index];
                                this.change_settings(|s| s.level = level, window, cx);
                            })),
                    )
                    .child(widgets::muted(
                        "Для всіх рівнів, крім першого, потрібен інтернет. Позначку часу й дані про сертифікат \
                         дає ваш надавач послуг, йому передається лише геш підпису, а не документ.",
                        cx,
                    )),
            )
            .child(association)
            .child(
                section("Блокування сховища")
                    .when(kind != system::Kind::Unavailable, |this| {
                        this.child(
                            Switch::new("system-unlock-setting")
                                .label(if kind == system::Kind::TouchId {
                                    "Відкривати з Touch ID або паролем Mac"
                                } else {
                                    "Відкривати паролем Mac"
                                })
                                .checked(system::is_enabled(self.home()))
                                .on_click(cx.listener(|this, on: &bool, window, cx| {
                                    this.set_system_unlock(*on, window, cx)
                                })),
                        )
                        .child(
                            Switch::new("lock-with-system")
                                .label("Блокувати разом з екраном і перед сном")
                                .checked(self.settings.lock_with_system)
                                .on_click(cx.listener(|this, on: &bool, window, cx| {
                                    let on = *on;
                                    this.change_settings(|s| s.lock_with_system = on, window, cx);
                                })),
                        )
                    })
                    .child(widgets::muted("Блокувати, якщо програмою не користуються", cx))
                    .child(
                        RadioGroup::horizontal("lock-after")
                            .children(LOCK_MINUTES.iter().map(|m| {
                                Radio::new(("lock", *m as usize)).label(format!("{m} хв"))
                            }))
                            .selected_index(LOCK_MINUTES.iter().position(|m| *m == self.settings.lock_after))
                            .on_click(cx.listener(|this, index: &usize, window, cx| {
                                let minutes = LOCK_MINUTES[*index];
                                this.change_settings(|s| s.lock_after = minutes, window, cx);
                            })),
                    )
                    .child(h_flex().child(
                        Button::new("change-password")
                            .outline()
                            .label("Змінити пароль сховища")
                            .disabled(matches!(self.vault, VaultState::Missing | VaultState::Lost | VaultState::Locked))
                            .on_click(cx.listener(|_, _, window, cx| {
                                ChangePassword::open(cx.entity(), window, cx);
                            })),
                    )),
            )
            .child(
                section("Тека сховища")
                    .child(widgets::muted(self.storage.display().to_string(), cx))
                    .child(widgets::muted(
                        "Документи, їхні назви та ключі зашифровано, тому теку можна тримати в iCloud Drive \
                         або іншій хмарі. Не відкривайте її на двох комп'ютерах одночасно. Для резервної \
                         копії скопіюйте всю теку.",
                        cx,
                    ))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("move-storage")
                                    .outline()
                                    .label("Перенести…")
                                    .loading(self.moving)
                                    .disabled(!open)
                                    .on_click(cx.listener(|this, _, window, cx| this.pick_folder(window, cx))),
                            )
                            .when(self.is_moved(), |this| {
                                this.child(
                                    Button::new("move-home")
                                        .outline()
                                        .label("Повернути до теки програми")
                                        .disabled(!open)
                                        .on_click(cx.listener(|this, _, window, cx| this.move_home(window, cx))),
                                )
                            })
                            .child(
                                Button::new("reveal-data")
                                    .outline()
                                    .label("Показати теку")
                                    .on_click(cx.listener(|this, _, _, cx| cx.reveal_path(&this.storage))),
                            ),
                    )
                    .when(!open, |this| {
                        this.child(widgets::muted("Щоб перенести сховище, спочатку відкрийте його.", cx))
                    }),
            )
            .overflow_y_scrollbar()
    }
}

impl Workspace {
    fn association_card(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let card = widgets::card(cx).child(div().font_semibold().child("Відкриття файлів"));
        if !associate::is_supported() {
            return card
                .child(widgets::muted("У цій системі програма поки не може призначити себе для файлів", cx));
        }
        let state = self.association;
        let (text, label) = match state {
            None => ("Перевіряємо…", "Відкривати цією програмою"),
            Some(State { registered: true, outdated: false }) => {
                ("Файли .asice, .asics і .p7s відкриває ця програма", "Призначити ще раз")
            }
            Some(State { registered: true, outdated: true }) => {
                ("Файли відкриває інша збірка програми з теки «Програми»", "Оновити програму")
            }
            Some(_) => (
                "Цю програму ще не призначено для всіх файлів .asice, .asics і .p7s",
                "Відкривати цією програмою",
            ),
        };
        let done = state == Some(State { registered: true, outdated: false });
        card.child(widgets::muted(text, cx))
            .child(widgets::muted(
                "Система відкриває файли лише програмами з теки «Програми», тому туди буде встановлено \
                 «КЕП Документи». Замінити вибір можна у Finder: «Відомості», «Відкривати за допомогою».",
                cx,
            ))
            .child(
                h_flex().child(
                    Button::new("open-files-with")
                        .map(|b| if done { b.outline() } else { b.primary() })
                        .label(label)
                        .loading(self.associating)
                        .disabled(state.is_none())
                        .on_click(cx.listener(|this, _, window, cx| this.associate(window, cx))),
                ),
            )
    }

    /// Comparing programs takes time, so the state is found in the background.
    pub(super) fn check_association(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let state = cx.background_spawn(async { associate::state() }).await;
            this.update(cx, |this, cx| {
                this.association = Some(state);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn associate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.associating = true;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx.background_spawn(async { associate::register() }).await;
            this.update_in(cx, |this, window, cx| {
                this.associating = false;
                match result {
                    Ok(None) => {
                        let text = "Файли .asice, .asics і .p7s тепер відкриває ця програма";
                        window.push_notification(Notification::success(text), cx);
                    }
                    Ok(Some(bundle)) => Self::tell_about_bundle(bundle, window, cx),
                    Err(e) => this.show_error(&e, window, cx),
                }
                this.check_association(cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Two copies cannot use one storage, so the installed one has to take over.
    fn tell_about_bundle(bundle: PathBuf, window: &mut Window, cx: &mut App) {
        window.open_alert_dialog(cx, move |alert, _, _| {
            let bundle = bundle.clone();
            alert
                .title("Програму встановлено")
                .description(format!(
                    "Файли .asice, .asics і .p7s тепер відкриває «{}». Далі запускайте програму звідти, \
                     а цю копію закрийте: одночасно працює лише одна.",
                    bundle.display()
                ))
                .button_props(
                    DialogButtonProps::default()
                        .ok_text("Закрити й показати")
                        .cancel_text("Пізніше")
                        .show_cancel(true),
                )
                .on_ok(move |_, _, cx| {
                    cx.reveal_path(&bundle);
                    cx.quit();
                    true
                })
        });
    }
}

struct ChangePassword {
    workspace: Entity<Workspace>,
    dialog: Option<component::dialog::DialogId>,
    current: Entity<InputState>,
    new: Entity<InputState>,
    repeat: Entity<InputState>,
    busy: bool,
    error: Option<SharedString>,
}

impl ChangePassword {
    fn open(workspace: Entity<Workspace>, window: &mut Window, cx: &mut App) {
        let view = cx.new(|cx| {
            let mut input =
                |text: &'static str| cx.new(|cx| InputState::new(window, cx).masked(true).placeholder(text));
            Self {
                workspace,
                dialog: None,
                current: input("Поточний пароль"),
                new: input("Новий пароль"),
                repeat: input("Повторіть новий пароль"),
                busy: false,
                error: None,
            }
        });
        let content = view.clone();
        let id = window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title("Змінити пароль сховища")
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

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let read = |input: &Entity<InputState>| Zeroizing::new(input.read(cx).value().to_string());
        let (current, new, repeat) = (read(&self.current), read(&self.new), read(&self.repeat));
        if *new != *repeat {
            self.error = Some("Паролі не збігаються".into());
            return cx.notify();
        }
        let path = self.workspace.read(cx).vault_path();
        self.busy = true;
        self.error = None;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let derived = cx.background_spawn(async move { Vault::derive_new(&path, &current, &new) }).await;
            this.update_in(cx, |this, window, cx| {
                this.busy = false;
                let changed = derived.and_then(|new| {
                    this.workspace.update(cx, |w, cx| {
                        let locked =
                            crate::core::Error::Unavailable("Сховище заблоковано, пароль не змінено");
                        w.unlocked_mut().ok_or(locked)?.rekey(new)?;
                        if system::is_enabled(w.home()) {
                            w.set_system_unlock(true, window, cx);
                        }
                        Ok(())
                    })
                });
                match changed {
                    Ok(()) => {
                        this.close(window, cx);
                        window.push_notification(Notification::success("Пароль сховища змінено"), cx);
                    }
                    Err(e) => this.error = Some(e.to_string().into()),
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
}

impl Render for ChangePassword {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let input = |id: &'static str, state: &Entity<InputState>| {
            Input::new(state).id(id).mask_toggle().disabled(self.busy)
        };
        v_flex()
            .gap_3()
            .child(input("current-password", &self.current))
            .child(input("new-password", &self.new))
            .child(input("repeat-password", &self.repeat))
            .child(widgets::muted(format!("Щонайменше {MIN_PASSWORD} символів"), cx))
            .children(self.error.clone().map(|e| widgets::error_text(e, cx)))
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("cancel-password")
                            .label("Скасувати")
                            .on_click(cx.listener(|this, _, window, cx| this.close(window, cx))),
                    )
                    .child(
                        Button::new("submit-password")
                            .primary()
                            .label("Змінити")
                            .loading(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
                    ),
            )
    }
}
