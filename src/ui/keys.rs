//! Keys and certificates kept in the encrypted vault.
use super::{widgets, workspace::Workspace};
use crate::core::certs;
use gpui_kit::{
    assets::IconName,
    component::{
        ActiveTheme, Icon, Sizable, StyledExt, WindowExt,
        button::{Button, ButtonVariant, ButtonVariants},
        dialog::DialogButtonProps,
        h_flex,
        scroll::ScrollableElement,
        tag::Tag,
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use uuid::Uuid;

impl Workspace {
    pub(super) fn keys_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(vault) = self.unlocked() else {
            return v_flex()
                .size_full()
                .items_center()
                .justify_center()
                .child(self.unlock.clone())
                .into_any_element();
        };
        let keys: Vec<_> = vault
            .keys()
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let owner = key.certificate.as_deref().and_then(certs::identity_of_der);
                let name = owner.as_ref().map_or(key.file_name.clone(), |o| o.name.clone());
                let id = key.id;
                widgets::card(cx).child(
                    h_flex()
                        .items_start()
                        .gap_3()
                        .child(Icon::new(IconName::KeyRound).flex_none().mt_1())
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .map(|this| match &owner {
                                    Some(owner) => this.child(widgets::identity(owner, cx)),
                                    None => this
                                        .child(div().font_medium().child(key.file_name.clone()))
                                        .child(h_flex().child(Tag::warning().small().child("Немає сертифіката")))
                                        .child(widgets::muted(
                                            "Знайдіть його у надавачів через інтернет або додайте файл .cer чи .p7b.",
                                            cx,
                                        )),
                                })
                                .child(widgets::muted(format!("{} · {}", key.file_name, key.algorithm), cx))
                                .child(widgets::muted(
                                    if key.is_unprotected() {
                                        "Ключ без власного пароля, його захищає лише сховище"
                                    } else if key.remembers_password() {
                                        "Пароль ключа збережено у сховищі"
                                    } else {
                                        "Пароль ключа потрібен під час підписання"
                                    },
                                    cx,
                                )),
                        )
                        .when(owner.as_ref().is_none_or(|o| o.is_expired()), |this| {
                            this.child(
                                Button::new(("find-certificate", index))
                                    .outline()
                                    .small()
                                    .label("Знайти сертифікат")
                                    .loading(self.searching == Some(id))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.find_certificate(id, window, cx)
                                    })),
                            )
                        })
                        .child(self.remove_button(("remove-key", index), id, name, true, cx)),
                )
            })
            .collect();
        let certificates: Vec<_> = vault
            .certificates()
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                let owner = certs::identity_of_der(&entry.der)?;
                let name = owner.name.clone();
                Some(
                    widgets::card(cx).child(
                        h_flex()
                            .items_start()
                            .gap_3()
                            .child(Icon::new(IconName::FileBadge).flex_none().mt_1())
                            .child(widgets::identity(&owner, cx).flex_1())
                            .child(self.remove_button(
                                ("remove-certificate", index),
                                entry.id,
                                name,
                                false,
                                cx,
                            )),
                    ),
                )
            })
            .collect();
        let (no_keys, no_certificates) = (keys.is_empty(), certificates.is_empty());
        v_flex()
            .size_full()
            .p_6()
            .gap_4()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().text_xl().font_semibold().child("Ключі та сертифікати"))
                    .child(
                        Button::new("add-key")
                            .primary()
                            .icon(Icon::new(IconName::Plus))
                            .label("Додати ключ або сертифікат")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.pick("Додати", true, window, cx, Self::import_secrets)
                            })),
                    ),
            )
            .child(widgets::muted(
                "Підтримуються Key-6.dat, .pfx, .p12, PKCS#8 і сертифікати .cer, .crt, .p7b. \
                 Усе зберігається в зашифрованому сховищі.",
                cx,
            ))
            .child(div().font_semibold().child("Ключі"))
            .children(keys)
            .when(no_keys, |this| this.child(widgets::muted("Ще немає жодного ключа.", cx)))
            .child(div().font_semibold().pt_2().child("Сертифікати"))
            .children(certificates)
            .when(no_certificates, |this| {
                this.child(widgets::muted(
                    "Окремі сертифікати потрібні для ключів, у файлі яких їх немає, наприклад Key-6.dat.",
                    cx,
                ))
            })
            .overflow_y_scrollbar()
            .into_any_element()
    }

    fn remove_button(
        &self,
        id: impl Into<ElementId>,
        entry: Uuid,
        name: String,
        is_key: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        Button::new(id)
            .ghost()
            .small()
            .icon(Icon::new(IconName::Trash).text_color(cx.theme().muted_foreground))
            .tooltip("Видалити")
            .on_click(cx.listener(move |_, _, window, cx| {
                let workspace = cx.entity();
                let name = name.clone();
                window.open_alert_dialog(cx, move |alert, _, _| {
                    let workspace = workspace.clone();
                    let text = if is_key {
                        format!(
                            "Ключ «{name}» буде остаточно видалено зі сховища. \
                             Переконайтеся, що маєте його резервну копію."
                        )
                    } else {
                        format!("Сертифікат «{name}» буде видалено зі сховища.")
                    };
                    alert
                        .title(if is_key {
                            "Видалити ключ?"
                        } else {
                            "Видалити сертифікат?"
                        })
                        .description(text)
                        .button_props(
                            DialogButtonProps::default()
                                .ok_text("Видалити")
                                .ok_variant(ButtonVariant::Danger)
                                .cancel_text("Скасувати")
                                .show_cancel(true),
                        )
                        .on_ok(move |_, window, cx| {
                            workspace.update(cx, |w, cx| {
                                let removed = w.unlocked_mut().map(|v| {
                                    if is_key { v.remove_key(entry) } else { v.remove_certificate(entry) }
                                });
                                if let Some(Err(e)) = removed {
                                    w.show_error(&e, window, cx);
                                }
                                cx.notify();
                            });
                            true
                        })
                });
            }))
    }
}
