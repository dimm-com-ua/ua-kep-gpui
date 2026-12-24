//! Documents: the list, the preview and the signatures of the selected one.
use super::{
    sign::{Sign, Target},
    widgets,
    workspace::{Archive, Opened, View, Workspace},
};
use crate::core::{
    archive,
    level::{Level, Stamp, StampKind, StampState},
    library::Role,
    signing::{self, Kind},
    verify::{self, Check, Verdict},
};
use gpui_kit::{
    assets::IconName,
    component::{
        ActiveTheme, Disableable, Icon, Sizable, StyledExt, WindowExt,
        button::{Button, ButtonVariant, ButtonVariants},
        dialog::DialogButtonProps,
        h_flex,
        input::Textarea,
        scroll::ScrollableElement,
        spinner::Spinner,
        v_flex,
    },
    prelude::FluentBuilder,
    *,
};
use ua_kep::Format;

impl Workspace {
    pub(super) fn documents_page(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        h_flex().size_full().items_stretch().child(self.document_list(cx)).child(match &self.opened {
            Some(_) => self.document_view(window, cx).into_any_element(),
            None => widgets::empty(
                IconName::FileText,
                "Оберіть документ",
                "Або перетягніть файли у це вікно, щоб додати їх до сховища.",
                cx,
            )
            .into_any_element(),
        })
    }

    fn document_view(&self, _: &mut Window, cx: &mut Context<Self>) -> Div {
        let Some(opened) = &self.opened else { return div() };
        let document = &opened.document;
        let id = document.id;
        let lone_signature = opened.checks.iter().any(|(_, c)| c.verdict == Verdict::NeedsOriginal);
        let size = document.original().map_or(0, |f| f.size);
        let header = h_flex()
            .gap_3()
            .p_3()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(div().font_semibold().truncate().child(document.name.clone()))
                    .child(widgets::muted(
                        format!(
                            "{}, додано {}",
                            widgets::file_size(size),
                            widgets::date_time(document.created)
                        ),
                        cx,
                    ))
                    .child(self.document_place(document, cx)),
            )
            .child(
                Button::new("delete-document")
                    .ghost()
                    .icon(Icon::new(IconName::Trash))
                    .tooltip("Перемістити до кошика")
                    .on_click(cx.listener(move |this, _, window, cx| this.confirm_trash(window, cx))),
            )
            .child(
                Button::new("save-original")
                    .outline()
                    .icon(Icon::new(IconName::Download))
                    .label("Зберегти копію")
                    .on_click(cx.listener(|this, _, window, cx| {
                        let name =
                            this.opened.as_ref().and_then(|o| o.document.original()).map(|f| f.name.clone());
                        if let Some(name) = name {
                            this.save_stored(&name, window, cx);
                        }
                    })),
            )
            .child(if lone_signature {
                Button::new("supply-original")
                    .primary()
                    .icon(Icon::new(IconName::FilePlus))
                    .label("Додати документ")
                    .on_click(cx.listener(move |this, _, window, cx| this.supply_original(id, window, cx)))
            } else {
                Button::new("sign")
                    .primary()
                    .icon(Icon::new(IconName::PenLine))
                    .label("Підписати")
                    .disabled(matches!(opened.view, View::Loading))
                    .on_click(cx.listener(|this, _, window, cx| this.start_signing(window, cx)))
            });
        v_flex().flex_1().min_w_0().h_full().child(header).child(
            h_flex().flex_1().min_h_0().child(self.preview(opened, cx)).child(self.signatures(opened, cx)),
        )
    }

    fn start_signing(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(document) = self.opened.as_ref().map(|o| o.document.clone()) else { return };
        let (library, source) = (self.library.clone(), document.clone());
        cx.spawn_in(window, async move |this, cx| {
            let kinds = cx
                .background_spawn(async move {
                    let file = source.original().ok_or(crate::core::Error::NoDocument)?;
                    let bytes = library.read(source.id, file)?;
                    Ok(Kind::available(&bytes).into_iter().map(|k| (k, k.levels(&bytes))).collect())
                })
                .await;
            this.update_in(cx, |this, window, cx| {
                // The user may have gone to another document meanwhile.
                if this.opened.as_ref().is_none_or(|o| o.document.id != document.id) {
                    return;
                }
                match kinds {
                    Ok(kinds) => Self::open_sign(document, Target::New(kinds), window, cx),
                    Err(e) => this.show_error(&e, window, cx),
                }
            })
            .ok();
        })
        .detach();
    }

    /// The dialog reads the workspace, so it is built after this update has finished.
    fn open_sign(
        document: crate::core::library::Document,
        target: Target,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let workspace = cx.entity();
        window.defer(cx, move |window, cx| Sign::open(workspace, document, target, window, cx));
    }

    fn confirm_trash(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(document) = self.opened.as_ref().map(|o| &o.document) else { return };
        let (id, name) = (document.id, document.name.clone());
        let workspace = cx.entity();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let workspace = workspace.clone();
            alert
                .title("Перемістити до кошика?")
                .description(format!(
                    "Документ «{name}» разом із підписами буде переміщено до кошика системи."
                ))
                .button_props(
                    DialogButtonProps::default()
                        .ok_text("Перемістити")
                        .ok_variant(ButtonVariant::Danger)
                        .cancel_text("Скасувати")
                        .show_cancel(true),
                )
                .on_ok(move |_, window, cx| {
                    workspace.update(cx, |w, cx| w.trash_document(id, window, cx));
                    true
                })
        });
    }

    fn preview(&self, opened: &Opened, cx: &mut Context<Self>) -> impl IntoElement {
        let body = match &opened.view {
            View::Loading => {
                v_flex().size_full().items_center().justify_center().child(Spinner::new()).into_any_element()
            }
            View::Message(text) => v_flex()
                .size_full()
                .items_center()
                .justify_center()
                .p_8()
                .child(widgets::muted(text.clone(), cx).max_w(px(380.)).text_center())
                .into_any_element(),
            View::Text { state, cut } => v_flex()
                .size_full()
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .p_2()
                        .child(Textarea::new(state).readonly(true).appearance(false).h(relative(1.))),
                )
                .when(*cut, |this| this.child(widgets::muted("Показано лише початок файлу", cx).p_2()))
                .into_any_element(),
            View::Image(image) => v_flex()
                .size_full()
                .p_4()
                .child(img(image.clone()).size_full().object_fit(ObjectFit::ScaleDown))
                .into_any_element(),
            View::Pdf { pages, page, image, failed, .. } => {
                let (pages, page) = (*pages, *page);
                v_flex()
                    .size_full()
                    .child(match image {
                        Some(image) => {
                            let size = image.size(0);
                            let ratio = size.width.0 as f32 / size.height.0.max(1) as f32;
                            div()
                                .flex_1()
                                .min_h_0()
                                .child(
                                    v_flex()
                                        .size_full()
                                        .p_4()
                                        .items_center()
                                        .child(
                                            // The frame sets the size: an image alone keeps
                                            // the height it was drawn with.
                                            div()
                                                .w_full()
                                                .max_w(px(820.))
                                                .flex_none()
                                                .aspect_ratio(ratio)
                                                .shadow_md()
                                                .child(img(image.clone()).size_full()),
                                        )
                                        .overflow_y_scrollbar(),
                                )
                                .into_any_element()
                        }
                        None if *failed => v_flex()
                            .flex_1()
                            .items_center()
                            .justify_center()
                            .child(widgets::muted("Не вдалося показати цю сторінку", cx))
                            .into_any_element(),
                        None => v_flex()
                            .flex_1()
                            .items_center()
                            .justify_center()
                            .child(Spinner::new())
                            .into_any_element(),
                    })
                    .when(pages > 1, |this| {
                        let turn = |id: &'static str, icon, target: Option<usize>| {
                            Button::new(id)
                                .ghost()
                                .small()
                                .icon(Icon::new(icon))
                                .disabled(target.is_none())
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if let Some(target) = target {
                                        this.draw_page(target, window, cx);
                                    }
                                }))
                        };
                        this.child(
                            h_flex()
                                .justify_center()
                                .gap_2()
                                .p_1()
                                .border_t_1()
                                .border_color(cx.theme().border)
                                .child(turn("previous-page", IconName::ChevronLeft, page.checked_sub(1)))
                                .child(div().text_sm().child(format!("{} з {pages}", page + 1)))
                                .child(turn(
                                    "next-page",
                                    IconName::ChevronRight,
                                    Some(page + 1).filter(|p| *p < pages),
                                )),
                        )
                    })
                    .into_any_element()
            }
        };
        v_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .items_stretch()
            .bg(cx.theme().muted)
            .children(opened.archive.as_ref().map(|a| self.archive_tree(a, cx)))
            .child(div().flex_1().min_h_0().child(body))
    }

    /// Files of a signed container.
    fn archive_tree(&self, archive: &Archive, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let lines = archive::lines(&archive.nodes, &|i| archive.closed.contains(&i));
        let rows = lines.into_iter().map(|line| {
            let (index, node, theme) = (line.index, line.node, cx.theme());
            let folder = node.data.is_none();
            let open = !archive.closed.contains(&index);
            let icon = match (folder, open) {
                (true, true) => IconName::FolderOpen,
                (true, false) => IconName::Folder,
                (false, _) if !node.children.is_empty() => IconName::FileArchive,
                (false, _) if node.service => IconName::FileBadge,
                (false, _) => IconName::FileText,
            };
            widgets::tree_row(("archive-entry", index), line.depth + 1, archive.shown == Some(index), cx)
                .test_support()
                .when(node.service, |this| this.text_color(theme.muted_foreground))
                .on_click(cx.listener(move |this, _, window, cx| this.show_entry(index, window, cx)))
                .child(Icon::new(icon).small().flex_none())
                .child(widgets::tree_name(node.name.clone()))
                .when_some(node.data.as_ref(), |this, data| {
                    this.child(
                        div()
                            .text_xs()
                            .flex_none()
                            .text_color(theme.muted_foreground)
                            .child(widgets::file_size(data.len() as u64)),
                    )
                    .child(
                        Button::new(("save-entry", index))
                            .ghost()
                            .xsmall()
                            .icon(Icon::new(IconName::Download))
                            .tooltip("Зберегти файл")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.save_entry(index, window, cx)
                            })),
                    )
                })
        });
        v_flex()
            .w_full()
            .flex_none()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .child(
                h_flex()
                    .h(px(28.))
                    .px_2()
                    .gap_1p5()
                    .text_sm()
                    .child(Icon::new(IconName::FileArchive).small().flex_none())
                    .child(widgets::tree_name(archive.name.clone()).font_medium())
                    .when(archive.is_copy, |this| {
                        this.child(
                            Button::new("close-archive")
                                .ghost()
                                .xsmall()
                                .icon(Icon::new(IconName::Close))
                                .tooltip("Повернутися до документа")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    if let Some(id) = this.opened.as_ref().map(|o| o.document.id) {
                                        this.open_document(id, window, cx);
                                    }
                                })),
                        )
                    }),
            )
            .child(v_flex().id("archive-tree").max_h(px(220.)).pb_1().children(rows).overflow_y_scroll())
    }

    fn signatures(&self, opened: &Opened, cx: &mut Context<Self>) -> impl IntoElement {
        let cards: Vec<_> = opened
            .checks
            .iter()
            .enumerate()
            .map(|(index, (name, check))| self.signature_card(index, name, check, opened, cx))
            .collect();
        let empty = cards.is_empty() && !opened.checking;
        div().w(px(330.)).flex_none().h_full().border_l_1().border_color(cx.theme().border).child(
            v_flex()
                .size_full()
                .p_3()
                .gap_3()
                .child(div().font_semibold().child("Підписи"))
                .when(empty, |this| this.child(widgets::muted("Документ ще не підписано.", cx)))
                .children(cards)
                .when(opened.checking, |this| {
                    this.child(
                        h_flex()
                            .gap_2()
                            .child(Spinner::new().small())
                            .child(widgets::muted("Перевіряю підписи…", cx)),
                    )
                })
                .overflow_y_scrollbar(),
        )
    }

    fn signature_card(
        &self,
        index: usize,
        name: &str,
        check: &Check,
        opened: &Opened,
        cx: &mut Context<Self>,
    ) -> Div {
        let color = widgets::verdict_color(check.verdict, cx);
        let (title, icon) = widgets::verdict(check.verdict);
        let file = opened.document.files.iter().find(|f| f.name == name);
        let intact = matches!(check.verdict, Verdict::Intact | Verdict::Trusted);
        let can_add = intact && signing::can_co_sign(check.format) && {
            // A signature with a timestamp cannot take another one, except in a PDF.
            check.format == Format::Pades
                || check.signers.iter().all(|s| s.level.is_none_or(|l| l == Level::B))
        };
        let (save, co_sign) = (name.to_owned(), name.to_owned());
        widgets::card(cx)
            .flex_none()
            .p_3()
            .child(
                h_flex()
                    .items_start()
                    .gap_2()
                    .child(Icon::new(icon).text_color(color).flex_none().mt_0p5())
                    .child(div().flex_1().min_w_0().text_sm().font_semibold().text_color(color).child(title)),
            )
            .children(check.signers.iter().map(|signer| {
                v_flex()
                    .pt_2()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(widgets::identity(&signer.identity, cx))
                    .child(widgets::muted(signer.algorithm, cx))
                    .children(signer.level.map(|level| level_line(check, level, cx)))
                    .children(signer.stamps.iter().map(|stamp| stamp_line(stamp, cx)))
                    .when(!signer.valid, |this| this.child(widgets::error_text("Цей підпис недійсний", cx)))
            }))
            .children(check.notes.iter().map(|note| widgets::muted(*note, cx)))
            .child(
                v_flex()
                    .pt_2()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(div().text_sm().child(name.to_owned()))
                    .child(widgets::muted(
                        match file {
                            Some(f) => {
                                format!(
                                    "{}, {}",
                                    verify::format_name(check.format),
                                    widgets::file_size(f.size)
                                )
                            }
                            None => verify::format_name(check.format).into(),
                        },
                        cx,
                    )),
            )
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .when(file.is_some_and(|f| f.role != Role::Original), |this| {
                        this.child(
                            Button::new(("save-signature", index))
                                .small()
                                .outline()
                                .icon(Icon::new(IconName::Download))
                                .label("Зберегти")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.save_stored(&save, window, cx)
                                })),
                        )
                    })
                    .when(check.needs_network, |this| {
                        let name = name.to_owned();
                        this.child(
                            Button::new(("check-online", index))
                                .small()
                                .outline()
                                .icon(Icon::new(IconName::ShieldCheck))
                                .label("Перевірити через інтернет")
                                .tooltip("Надавач отримає геш підпису й номер сертифіката, але не документ")
                                .loading(self.checking.as_deref() == Some(name.as_str()))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.check_online(name.clone(), window, cx)
                                })),
                        )
                    })
                    .when(can_add, |this| {
                        this.child(
                            Button::new(("co-sign", index))
                                .small()
                                .outline()
                                .icon(Icon::new(IconName::Users))
                                .label("Додати підпис")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if let Some(document) = this.opened.as_ref().map(|o| o.document.clone()) {
                                        Self::open_sign(
                                            document,
                                            Target::CoSign(co_sign.clone()),
                                            window,
                                            cx,
                                        );
                                    }
                                })),
                        )
                    })
                    .when(
                        matches!(check.format, Format::AsicE | Format::AsicS) && opened.archive.is_none(),
                        |this| {
                            let name = name.to_owned();
                            this.child(
                                Button::new(("show-archive", index))
                                    .small()
                                    .outline()
                                    .icon(Icon::new(IconName::FolderOpen))
                                    .label("Вміст архіву")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.show_archive(name.clone(), window, cx)
                                    })),
                            )
                        },
                    )
                    .children(
                        opened
                            .inner
                            .iter()
                            .enumerate()
                            .filter(|_| index == 0 && opened.archive.is_none())
                            .map(|(i, inner)| {
                                Button::new(("extract", i))
                                    .small()
                                    .outline()
                                    .icon(Icon::new(IconName::Download))
                                    .label(format!("Видобути {}", inner.name))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let inner =
                                            this.opened.as_ref().and_then(|o| o.inner.get(i)).cloned();
                                        if let Some(inner) = inner {
                                            this.save_copy(inner.name, inner.data, window, cx);
                                        }
                                    }))
                            }),
                    ),
            )
    }
}

/// Name of the level and whether everything it promises was checked.
fn level_line(check: &Check, level: Level, cx: &App) -> Div {
    let name = level.name(check.format);
    let (text, color) = match check.confirmed {
        Some(confirmed) if confirmed == level => (format!("{name}, рівень підтверджено"), cx.theme().success),
        Some(confirmed) => {
            let reached = confirmed.name(check.format);
            (format!("{name}, підтверджено лише {reached}"), cx.theme().warning)
        }
        None if level == Level::B => (format!("{name}, без позначки часу"), cx.theme().muted_foreground),
        None => (format!("{name}, рівень не підтверджено"), cx.theme().warning),
    };
    v_flex()
        .pt_1()
        .child(div().text_sm().font_medium().text_color(color).child(text))
        .child(widgets::muted(level.description(), cx).text_xs())
}

fn stamp_line(stamp: &Stamp, cx: &App) -> Div {
    let kind = match stamp.kind {
        StampKind::Signature => "Позначка часу підпису",
        StampKind::Evidence => "Позначка часу даних для перевірки",
        StampKind::Archive => "Архівна позначка часу",
    };
    let (state, icon, color) = match stamp.state {
        StampState::Confirmed => ("підтверджено", IconName::ShieldCheck, cx.theme().success),
        StampState::Intact => {
            ("відповідає підпису, надавача не підтверджено", IconName::ShieldAlert, cx.theme().warning)
        }
        StampState::NotChecked => ("не підтверджено", IconName::ShieldAlert, cx.theme().warning),
    };
    h_flex()
        .pt_1()
        .gap_2()
        .items_start()
        .child(Icon::new(icon).small().text_color(color).flex_none().mt_0p5())
        .child(
            v_flex()
                .min_w_0()
                .child(div().text_sm().child(format!("{kind}: {}", widgets::date_time(stamp.time))))
                .when(!stamp.authority.is_empty(), |this| {
                    this.child(widgets::muted(stamp.authority.clone(), cx).text_xs())
                })
                .child(div().text_xs().text_color(color).child(state)),
        )
}
