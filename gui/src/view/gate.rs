//! The screens in front of a vault: creating it, unlocking it, or saying what is wrong.

use super::hint;
use super::widgets::{SecretField, button, error_line};
use crate::app::{CreateForm, State, UnlockForm, seconds};
use rune::{El, Icon, col, icon, text};
use rune_kit::{ButtonVariant, Kit, glyphs};
use std::time::Instant;

fn gate(k: &Kit, glyph: &'static Icon, title: &str, explanation: String) -> El {
    col()
        .key("gate")
        .w(340.0)
        .gap(14.0)
        .child(icon(glyph, 26.0).color(k.c.icon_base))
        .child(
            col()
                .gap(4.0)
                .child(
                    text(title.to_owned())
                        .role("heading")
                        .font(k.ty.body_medium)
                        .color(k.c.text_base),
                )
                .child(hint(k, explanation)),
        )
}

fn centered(form: El) -> El {
    col().w_full().h_full().center().child(form)
}

fn location(state: &State) -> String {
    state.path.display().to_string()
}

pub fn failed(k: &Kit, message: &str) -> El {
    centered(
        gate(
            k,
            &glyphs::WARNING,
            "The vault cannot be opened",
            message.to_owned(),
        )
        .child(button(
            k,
            "retry",
            "Try again",
            ButtonVariant::Neutral,
            false,
            State::retry,
        )),
    )
}

pub fn create(k: &Kit, state: &State, form: &CreateForm) -> El {
    let busy = state.busy.is_some();
    centered(
        gate(
            k,
            &glyphs::LOCK,
            "Create your vault",
            format!(
                "There is no vault at {} yet. Choose a master password: at least 12 characters, with upper and lower case letters, a digit, and a symbol. It cannot be recovered if you forget it.",
                location(state)
            ),
        )
        .child(
            SecretField {
                key: "new-password",
                label: "Master password",
                input: &form.password,
                find: |s| Some(&mut s.create_form()?.password),
                submit: |_, tx| tx.focus("confirm-password", false),
                paste: None,
            }
            .build(k),
        )
        .child(
            SecretField {
                key: "confirm-password",
                label: "Repeat it",
                input: &form.confirm,
                find: |s| Some(&mut s.create_form()?.confirm),
                submit: |s, tx| s.create(true, tx),
                paste: None,
            }
            .build(k),
        )
        .children(error_line(k, form.error.as_ref()))
        .child(button(
            k,
            "create",
            state.busy.unwrap_or("Create encrypted vault"),
            ButtonVariant::Contrast,
            busy,
            |s, tx| s.create(true, tx),
        ))
        .child(button(
            k,
            "create-unencrypted",
            "Create without encryption",
            ButtonVariant::GhostMuted,
            busy,
            |s, tx| s.create(false, tx),
        )),
    )
}

pub fn unlock(k: &Kit, state: &State, form: &UnlockForm) -> El {
    let wait = state.throttle.wait(Instant::now());
    let label = if let Some(busy) = state.busy {
        busy.to_owned()
    } else if wait.is_zero() {
        "Unlock".to_owned()
    } else {
        format!("Try again in {} s", seconds(wait))
    };
    let disabled = state.busy.is_some() || !wait.is_zero();
    centered(
        gate(k, &glyphs::LOCK, "Unlock keyrex", location(state))
            .child(
                SecretField {
                    key: "password",
                    label: "Master password",
                    input: &form.password,
                    find: |s| Some(&mut s.unlock_form()?.password),
                    submit: State::unlock,
                    paste: None,
                }
                .build(k),
            )
            .children(error_line(k, form.error.as_ref()))
            .child(button(
                k,
                "unlock",
                &label,
                ButtonVariant::Contrast,
                disabled,
                State::unlock,
            )),
    )
}

pub fn closed(k: &Kit, state: &State) -> El {
    centered(
        gate(
            k,
            &glyphs::LOCK,
            "Vault closed",
            format!(
                "{} is not encrypted, so it opens without a password.",
                location(state)
            ),
        )
        .child(button(
            k,
            "open-vault",
            state.busy.unwrap_or("Open vault"),
            ButtonVariant::Contrast,
            state.busy.is_some(),
            State::open_unencrypted,
        )),
    )
}
