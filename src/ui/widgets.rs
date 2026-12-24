//! Small pieces shared by the pages.
use crate::core::{certs::Identity, verify::Verdict};
use gpui_kit::{
    assets::IconName,
    component::{ActiveTheme, Icon, Sizable, StyledExt, h_flex, tag::Tag, v_flex},
    prelude::FluentBuilder,
    *,
};
use jiff::{Timestamp, tz::TimeZone};

pub fn date(time: Timestamp) -> String {
    time.to_zoned_datetime(TimeZone::system()).strftime("%d.%m.%Y").to_string()
}

pub fn date_time(time: Timestamp) -> String {
    time.to_zoned_datetime(TimeZone::system()).strftime("%d.%m.%Y %H:%M").to_string()
}

pub fn file_size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} Б"),
        1024..1_048_576 => format!("{:.0} КБ", bytes as f64 / 1024.),
        _ => format!("{:.1} МБ", bytes as f64 / 1_048_576.).replace('.', ","),
    }
}

pub fn verdict(verdict: Verdict) -> (&'static str, IconName) {
    match verdict {
        Verdict::Trusted => ("Підпис підтверджено", IconName::ShieldCheck),
        Verdict::Intact => ("Документ не змінено, підписувача не підтверджено", IconName::ShieldQuestionMark),
        Verdict::Invalid => ("Підпис недійсний", IconName::ShieldX),
        Verdict::NeedsOriginal => ("Потрібен документ, який підписано", IconName::FilePlus),
        Verdict::NotChecked => ("Не вдалося перевірити", IconName::ShieldAlert),
    }
}

pub fn verdict_color(verdict: Verdict, cx: &App) -> Hsla {
    match verdict {
        Verdict::Trusted => cx.theme().success,
        Verdict::Invalid => cx.theme().danger,
        Verdict::Intact | Verdict::NeedsOriginal | Verdict::NotChecked => cx.theme().warning,
    }
}

pub fn muted(text: impl Into<SharedString>, cx: &App) -> Div {
    div().text_sm().text_color(cx.theme().muted_foreground).child(text.into())
}

pub fn error_text(text: impl Into<SharedString>, cx: &App) -> Div {
    div().text_sm().text_color(cx.theme().danger).child(text.into())
}

pub fn card(cx: &App) -> Div {
    v_flex()
        .gap_2()
        .p_4()
        .border_1()
        .border_color(cx.theme().border)
        .rounded(cx.theme().radius_lg)
        .bg(cx.theme().background)
}

pub fn empty(icon: IconName, title: &'static str, text: &'static str, cx: &App) -> Div {
    v_flex()
        .size_full()
        .items_center()
        .justify_center()
        .gap_2()
        .p_8()
        .child(Icon::new(icon).size_10().text_color(cx.theme().muted_foreground))
        .child(div().font_semibold().child(title))
        .child(muted(text, cx).max_w(px(380.)).text_center())
}

/// Who a certificate belongs to and how long it is valid.
pub fn identity(id: &Identity, cx: &App) -> Div {
    let mut about: Vec<String> = vec![];
    about.extend(id.title.clone());
    about.extend(id.organization.clone().filter(|o| *o != id.name));
    v_flex()
        .gap_0p5()
        .min_w_0()
        .child(
            h_flex()
                .gap_2()
                .flex_wrap()
                .child(div().font_medium().child(id.name.clone()))
                .when(id.is_expired(), |this| {
                    this.child(Tag::warning().small().child("Строк дії закінчився"))
                }),
        )
        .when(!about.is_empty(), |this| this.child(muted(about.join(", "), cx)))
        .children(id.code.clone().map(|code| muted(format!("Код: {code}"), cx)))
        .child(muted(format!("Видав: {}", id.issuer), cx))
        .children(
            id.valid_from
                .zip(id.valid_to)
                .map(|(from, to)| muted(format!("Діє: {} – {}", date(from), date(to)), cx)),
        )
}

/// Two lines for a list to choose from.
pub fn identity_brief(identity: &Identity, cx: &App) -> Div {
    let until = identity.valid_to.map(|t| format!("діє до {}", date(t)));
    let details = [identity.organization.clone(), identity.code.clone(), until];
    v_flex()
        .child(div().text_sm().font_weight(FontWeight::MEDIUM).child(identity.name.clone()))
        .child(muted(details.into_iter().flatten().collect::<Vec<_>>().join(" · "), cx))
        .when(identity.is_expired(), |this| this.child(error_text("Строк дії сертифіката минув", cx)))
}

const TREE_STEP: f32 = 16.;

/// One low row of a tree. Rows touch each other, so the lines of the levels join.
pub fn tree_row(id: impl Into<ElementId>, depth: usize, active: bool, cx: &App) -> Stateful<Div> {
    let theme = cx.theme();
    let line = theme.muted_foreground.opacity(0.35);
    let hover = theme.list_hover;
    h_flex()
        .id(id)
        .w_full()
        .h(px(24.))
        .flex_none()
        .pl_2()
        .pr_2()
        .gap_1p5()
        .text_sm()
        .cursor_pointer()
        .hover(move |style| style.bg(hover))
        .when(active, |this| this.bg(theme.list_active))
        // One element for all levels, so that the gap does not grow with the depth.
        .when(depth > 0, |this| {
            this.child(h_flex().h_full().flex_none().children((0..depth).map(|_| {
                // Under the middle of the icon of the parent.
                div().w(px(TREE_STEP)).h_full().pl(px(7.)).child(div().w(px(1.)).h_full().bg(line))
            })))
        })
}

/// The name in a tree row takes all the free place.
pub fn tree_name(name: impl Into<SharedString>) -> Div {
    div().flex_1().min_w_0().truncate().child(name.into())
}
