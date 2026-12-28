//! What the window shows for each state. Views only read [`State`]; every change goes
//! through one of its methods.

mod dialogs;
mod gate;
mod vault;
mod widgets;

use crate::app::{Screen, State};
use rune::{Color, Cx, El, Icon, Titlebar, col, icon, row, text};
use rune_kit::shell::WindowTitlebar;
use rune_kit::{Kit, Toast, ToastRegion, glyphs};

/// Replaces the system's title bar where the system lets us: everywhere but some Linux
/// desktops, whose own bar then stays above ours.
pub const TITLEBAR: Titlebar = Titlebar::new(48.0);

static LOGO: Icon = Icon::svg("keyrex-logo", include_str!("../../assets/logo.svg"));

pub fn view(state: &State, cx: &mut Cx<State>) -> El {
    let k = Kit::neutral(cx.system_dark());
    let k = if cx.system_increased_contrast() {
        k.increased_contrast()
    } else {
        k
    };
    let k = &k;
    let mut layer = Vec::new();

    let bar = WindowTitlebar::from_insets(cx.chrome_insets())
        .leading_padding(12.0)
        .gap(8.0)
        .leading(brand(k));
    let bar = match &state.screen {
        Screen::Open(open) => vault::tools(k, state, open, bar)
            .build(k)
            .border_sides([0.0, 0.0, 1.0, 0.0], k.c.border_muted),
        _ => bar.fill(k.c.bg_base).build(k),
    };
    let body = match &state.screen {
        Screen::Failed(message) => gate::failed(k, message),
        Screen::Create(form) => gate::create(k, state, form),
        Screen::Unlock(form) => gate::unlock(k, state, form),
        Screen::Closed => gate::closed(k, state),
        Screen::Open(open) => {
            let body = vault::vault(k, state, open, &mut layer);
            dialogs::dialogs(k, state, open, &mut layer);
            body
        }
    };
    if let Some(notice) = &state.notice {
        let icon = if notice.is_error {
            &glyphs::WARNING
        } else {
            &glyphs::CIRCLE_CHECK
        };
        let toast = Toast::new("notice", notice.text.clone())
            .wrap_title(true)
            .icon(k, icon)
            .closable()
            .on_close(|s: &mut State| s.notice = None)
            .build(k);
        layer.push(ToastRegion::new().toast(toast).build(k));
    }
    let body = col().w_full().grow(1.0).min_h(0.0).child(body);
    rune_kit::root(col().fill(k.c.bg_base).child(bar).child(body), layer)
}

/// As wide as the sidebar below it, so the search field lines up with the entries.
fn brand(k: &Kit) -> El {
    row()
        .key("brand")
        .w(188.0)
        .gap(8.0)
        .items_center()
        .child(
            // Drawn like ../assets/icon.svg, the program's icon.
            row()
                .size(24.0, 24.0)
                .center()
                .radius(5.0)
                .fill(Color::srgb(0x0D3A3D))
                .child(icon(&LOGO, 17.0).color(Color::srgb(0xF5F4EE))),
        )
        .child(text("keyrex").font(k.ty.ui_medium).color(k.c.text_base))
}

/// Small print under a heading or field.
fn hint(k: &Kit, content: impl Into<String>) -> El {
    text(content.into())
        .font(k.ty.small.lh(17.0))
        .color(k.c.text_muted)
        .wrap()
}
