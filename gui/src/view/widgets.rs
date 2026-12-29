//! Controls the kit does not have.

use crate::app::State;
use rune::edit::SecretInput;
use rune::{ClipboardContent, El, TextEdit, Tx, col, row, secret_input, text};
use rune_kit::{
    Button, ButtonVariant, Field, IconButton, IconButtonVariant, Kit, TextInput, glyphs,
};

/// A labelled field for a secret: masked, with an eye button to look at it.
pub struct SecretField<'a> {
    pub key: &'static str,
    pub label: &'static str,
    pub input: &'a SecretInput,
    /// Finds the input again when an event arrives; the form may be gone by then.
    pub find: fn(&mut State) -> Option<&mut SecretInput>,
    pub submit: fn(&mut State, &mut Tx),
    /// Sees what is pasted first. Whether it took it.
    pub paste: Option<fn(&mut State, &ClipboardContent, &mut Tx) -> bool>,
}

impl SecretField<'_> {
    pub fn build(self, k: &Kit) -> El {
        let Self {
            key,
            label,
            input,
            find,
            submit,
            paste,
        } = self;
        let multiline = !input.is_single_line();
        let shown = input.is_revealed();
        let mut field = secret_input(input, if shown { k.ty.mono } else { k.ty.ui })
            .key(key)
            .label(label)
            .color(k.c.text_base)
            .grow(1.0)
            .min_w(0.0)
            .on_secret_edit_opt(find)
            .on_submit(submit);
        field = if multiline {
            field.min_h(20.0).max_h(140.0)
        } else {
            field.single_line()
        };
        if let Some(paste) = paste {
            field = field.on_input_paste(paste);
        }
        let eye = IconButton::new(if shown {
            &glyphs::EYE_OFF
        } else {
            &glyphs::EYE
        })
        .variant(IconButtonVariant::GhostMuted)
        .label(if shown { "Hide" } else { "Show" })
        .on_press(move |s: &mut State| {
            if let Some(input) = find(s) {
                input.toggle_visibility();
            }
        })
        .build(k)
        .key(format!("{key}-eye"));
        let control = row()
            .w_full()
            .min_h(34.0)
            .pl(10.0)
            .pr(4.0)
            .py(3.0)
            .gap(6.0)
            .items_center()
            .radius(k.radius.md)
            .focus_within_ring(2.0, 0.0, k.c.border_focus)
            .child(field)
            .child(eye);
        labelled(k, label, outlined(k, control))
    }
}

/// The kit tells fields apart by a faint shadow, which vanishes on a dark window.
pub fn outlined(k: &Kit, field: El) -> El {
    field.fill(k.c.bg_base).border(1.0, k.c.border_strong)
}

pub fn labelled(k: &Kit, label: &str, control: El) -> El {
    col()
        .w_full()
        .gap(6.0)
        .child(
            text(label.to_owned())
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(control)
}

/// A labelled one-line text field.
pub fn text_field(
    k: &Kit,
    key: &'static str,
    label: &'static str,
    edit: &TextEdit,
    find: fn(&mut State) -> Option<&mut TextEdit>,
    submit: fn(&mut State, &mut Tx),
) -> El {
    let control = TextInput::new(edit)
        .width(None)
        .on_edit_opt(find)
        .on_submit(submit)
        .build(k)
        .key(key);
    let control = outlined(k, control);
    Field::new().label(label).control(control).build(k).w_full()
}

/// What went wrong, read out by screen readers as it appears.
pub fn error_line(k: &Kit, error: Option<&String>) -> Option<El> {
    error.map(|error| {
        text(error.clone())
            .key("error")
            .role("alert")
            .font(k.ty.small)
            .color(k.c.danger.fg)
            .wrap()
    })
}

pub fn button(
    k: &Kit,
    key: &str,
    label: &str,
    variant: ButtonVariant,
    disabled: bool,
    press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    Button::new(label)
        .variant(variant)
        .disabled(disabled)
        .on_press(press)
        .build(k)
        .key(key.to_owned())
}
