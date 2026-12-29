//! Forms and questions shown over the vault.

use super::hint;
use super::widgets::{SecretField, button, error_line, labelled, outlined, text_field};
use crate::app::{
    CameraView, Conflict, DeleteForm, Dialog, EntryForm, OpenVault, PICTURE_TYPES, PasswordForm,
    PasswordTask, State, TagForm, seconds,
};
use crate::settings::{AUTO_LOCK_MINUTES, CLEAR_CLIPBOARD_SECONDS};
use keyrex::config::UnencryptedOtp;
use keyrex::generator::{MAX_LENGTH, MIN_LENGTH};
use rune::{El, SurfaceFit, Tx, col, el, row, text};
use rune_kit::{
    ButtonVariant, IconButton, IconButtonVariant, Kit, SegmentedControl, Switch, glyphs,
};
use std::path::PathBuf;
use std::time::{Instant, SystemTime};

/// What the dialog's confirming button says and does.
struct Confirm<'a> {
    label: &'a str,
    variant: ButtonVariant,
    disabled: bool,
    press: fn(&mut State, &mut Tx),
    /// Errors and questions, kept in view beside the buttons while a long form scrolls.
    messages: Vec<El>,
}

pub fn dialogs(k: &Kit, state: &State, open: &OpenVault, layer: &mut Vec<El>) {
    match &open.dialog {
        None => {}
        Some(Dialog::Entry(form)) => entry(k, state, form, layer),
        Some(Dialog::Delete(form)) => delete(k, state, form, layer),
        Some(Dialog::Tag(form)) => tag(k, state, form, layer),
        Some(Dialog::Password(form)) => password(k, state, form, layer),
        Some(Dialog::Preferences) => preferences(k, state, open, layer),
        Some(Dialog::Leftovers(paths)) => leftovers(k, paths, layer),
    }
}

fn ask(
    k: &Kit,
    state: &State,
    key: &str,
    title: &str,
    body: El,
    confirm: Confirm,
    layer: &mut Vec<El>,
) {
    let busy = state.busy.is_some();
    let footer = row()
        .w_full()
        .gap(8.0)
        .justify_end()
        .child(button(
            k,
            "cancel",
            "Cancel",
            ButtonVariant::Ghost,
            busy,
            |s, _| s.close_dialog(),
        ))
        .child(button(
            k,
            "confirm",
            state.busy.unwrap_or(confirm.label),
            confirm.variant,
            busy || confirm.disabled,
            confirm.press,
        ));
    let footer = col()
        .w_full()
        .gap(16.0)
        .children(confirm.messages)
        .child(footer);
    show(k, key, title, body, footer, layer);
}

fn show(k: &Kit, key: &str, title: &str, body: El, footer: El, layer: &mut Vec<El>) {
    rune_kit::Dialog::new(key, title)
        .open(true)
        .width(440.0)
        .fit()
        // A stray click must not throw away what was typed.
        .click_outside(false)
        .on_close(State::close_dialog)
        // A long form scrolls in a small window, and its buttons stay in view.
        .body_scrollable(true)
        .child(body.w_full().px(16.0).pb(16.0))
        .footer(footer.w_full())
        .build(k, layer);
}

fn delete(k: &Kit, state: &State, form: &DeleteForm, layer: &mut Vec<El>) {
    let mut body = col()
        .gap(14.0)
        .child(hint(
            k,
            if form.entry.otp.is_some() {
                format!(
                    "\"{}\" and its two-factor codes will be gone for good. You may lose access to the account if it still asks for them.",
                    form.entry.key
                )
            } else {
                format!("\"{}\" and its value will be gone for good.", form.entry.key)
            },
        ))
        .children(error_line(k, form.error.as_ref()));
    if form.changed {
        body = body.child(question(
            k,
            "Another program changed this entry in the meantime, so nothing was deleted. Do you want to delete the new version?",
            row().child(choice(k, state, "delete-changed", "Delete the new version", State::delete_changed)),
        ));
    }
    let confirm = Confirm {
        label: "Delete",
        variant: ButtonVariant::Danger,
        disabled: form.changed,
        press: State::delete_entry,
        messages: Vec::new(),
    };
    ask(
        k,
        state,
        "delete-dialog",
        "Delete entry?",
        body,
        confirm,
        layer,
    );
}

fn entry(k: &Kit, state: &State, form: &EntryForm, layer: &mut Vec<El>) {
    let body = col()
        .gap(14.0)
        .child(text_field(
            k,
            "entry-key",
            "Key",
            &form.key,
            |s| Some(&mut s.entry_form()?.key),
            |_, tx| tx.focus("entry-value", false),
        ))
        .child(
            SecretField {
                key: "entry-value",
                label: "Value",
                input: &form.value,
                find: |s| Some(&mut s.entry_form()?.value),
                submit: State::save_entry,
                paste: None,
            }
            .build(k),
        )
        .child(generator(k, form))
        .child(two_factor(k, form, state.busy.is_some()))
        .child(tags(k, form));
    let messages = [
        error_line(k, form.error.as_ref()),
        form.conflict.map(|it| conflict(k, state, it)),
        form.otp_conflict.then(|| otp_conflict(k, state)),
        form.otp_question.then(|| otp_question(k, state)),
    ];
    let title = if form.original.is_some() {
        "Edit entry"
    } else {
        "Add entry"
    };
    let confirm = Confirm {
        label: "Save",
        variant: ButtonVariant::Contrast,
        disabled: form.is_blocked(),
        press: State::save_entry,
        messages: messages.into_iter().flatten().collect(),
    };
    ask(k, state, "entry-dialog", title, body, confirm, layer);
}

/// Asks what to do about another program's change. The button that ran into it is off meanwhile
/// and the answers are elsewhere, so pressing it again cannot be one.
fn question(k: &Kit, message: &'static str, choices: El) -> El {
    col()
        .key("question")
        .w_full()
        .gap(10.0)
        .child(
            text(message)
                .role("alert")
                .font(k.ty.small)
                .color(k.c.danger.fg)
                .wrap(),
        )
        .child(choices.w_full().gap(8.0).flex_wrap())
}

fn choice(k: &Kit, state: &State, key: &str, label: &str, press: fn(&mut State, &mut Tx)) -> El {
    let busy = state.busy.is_some();
    button(k, key, label, ButtonVariant::Neutral, busy, press)
}

fn conflict(k: &Kit, state: &State, conflict: Conflict) -> El {
    let choice = |key, label, press| choice(k, state, key, label, press);
    let (message, choices) = match conflict {
        Conflict::Value => (
            "Another program changed this entry's value while you were changing it too, so nothing was saved. Which value do you want?",
            row()
                .child(choice("use-theirs", "Use the new value", State::use_theirs))
                .child(choice("keep-mine", "Keep my value", State::keep_mine)),
        ),
        Conflict::Gone => (
            "Another program deleted or renamed this entry, so nothing was saved. Cancel to leave it that way.",
            row().child(choice(
                "keep-mine",
                "Keep mine as a new entry",
                State::keep_mine,
            )),
        ),
    };
    question(k, message, choices)
}

fn otp_conflict(k: &Kit, state: &State) -> El {
    question(
        k,
        "Another program changed this entry's two-factor codes while you were changing them too, so nothing was saved. Which do you want?",
        row()
            .child(choice(k, state, "use-their-otp", "Use the new codes", |s, tx| {
                s.settle_otp(false, tx)
            }))
            .child(choice(k, state, "keep-my-otp", "Keep mine", |s, tx| {
                s.settle_otp(true, tx)
            })),
    )
    .key("otp-conflict")
}

fn otp_question(k: &Kit, state: &State) -> El {
    question(
        k,
        "This vault is not encrypted: anyone who can read the file could generate your codes. You can encrypt it in the preferences.",
        row().child(choice(
            k,
            state,
            "store-unencrypted",
            "Store the key unencrypted",
            State::store_otp_unencrypted,
        )),
    )
    .key("otp-question")
}

/// Setting up, replacing, or removing two-factor codes. A saved setup key is never shown.
fn two_factor(k: &Kit, form: &EntryForm, busy: bool) -> El {
    let press = |key: &str, label: &str, change: fn(&mut EntryForm)| {
        button(
            k,
            key,
            label,
            ButtonVariant::GhostMuted,
            false,
            move |s: &mut State, tx: &mut Tx| {
                if let Some(form) = s.entry_form() {
                    change(form);
                    if form.otp_open {
                        tx.focus_when_shown("otp-key", false);
                    }
                }
                s.schedule(tx);
            },
        )
    };
    let had = form.original.as_ref().is_some_and(|it| it.otp.is_some());
    if form.otp_open {
        let cancel = press("otp-cancel", "Do not change the codes", |form| {
            form.set_otp(form.otp.clone());
        });
        return if let Some(camera) = &form.camera {
            camera_view(k, camera)
        } else if let Some(scanned) = &form.otp_scanned {
            let advice = scanned.from_picture.then(|| {
                hint(
                    k,
                    "Delete the picture when you are done: anyone who finds it can generate your codes.",
                )
            });
            let content = col()
                .w_full()
                .gap(6.0)
                .child(hint(k, "The QR code was read."))
                .child(code_preview(k, form))
                .children(advice)
                .child(
                    row()
                        .gap(6.0)
                        .flex_wrap()
                        .child(press("otp-again", "Use another", EntryForm::open_otp))
                        .child(cancel),
                );
            labelled(k, "Two-factor codes", content)
        } else {
            otp_entry(k, form, busy, cancel)
        };
    }
    if form.otp.is_some() {
        return labelled(
            k,
            "Two-factor codes",
            row()
                .gap(6.0)
                .items_center()
                .flex_wrap()
                .child(hint(k, "This entry has codes."))
                .child(press("otp-replace", "Replace", EntryForm::open_otp))
                .child(press("otp-remove", "Remove", |form| form.set_otp(None))),
        );
    }
    if had {
        return labelled(
            k,
            "Two-factor codes",
            col()
                .w_full()
                .gap(6.0)
                .child(hint(
                    k,
                    "They will be removed when you save. You may lose access to the account if it still asks for them.",
                ))
                .child(row().child(press("otp-keep", "Keep them", |form| {
                    let otp = form.original.as_ref().and_then(|entry| entry.otp.clone());
                    form.set_otp(otp);
                }))),
        );
    }
    row().child(press(
        "otp-setup",
        "Set up two-factor codes",
        EntryForm::open_otp,
    ))
}

/// The ways to enter a setup key: typed or pasted, or read from a QR code.
fn otp_entry(k: &Kit, form: &EntryForm, busy: bool, cancel: El) -> El {
    let source = |key, label, press: fn(&mut State, &mut Tx)| {
        button(k, key, label, ButtonVariant::Neutral, busy, press)
    };
    let status = if form.otp_input.is_empty() {
        hint(
            k,
            "Scan the QR code the site shows, use a picture of it, or paste the setup key or otpauth:// link next to it. You can also drop a picture here.",
        )
    } else {
        code_preview(k, form)
    };
    col()
        .key("otp-entry")
        .w_full()
        .gap(8.0)
        .on_drop_files(|s: &mut State, paths, tx| s.drop_pictures(paths, tx))
        .accepts_extensions(&PICTURE_TYPES)
        .child(
            SecretField {
                key: "otp-key",
                label: "Two-factor setup key",
                input: &form.otp_input,
                find: |s| Some(&mut s.entry_form()?.otp_input),
                submit: State::save_entry,
                paste: Some(State::paste_content),
            }
            .build(k),
        )
        .child(status)
        .child(
            row()
                .gap(6.0)
                .flex_wrap()
                .child(source("otp-camera", "Use the camera", State::scan))
                .child(source(
                    "otp-picture",
                    "Choose a picture",
                    State::choose_picture,
                ))
                .child(source("otp-paste", "Paste a picture", State::paste_picture)),
        )
        .child(row().child(cancel))
}

/// The code the entered setup key makes right now, or what is wrong with the key.
fn code_preview(k: &Kit, form: &EntryForm) -> El {
    match form
        .chosen_otp()
        .map(|otp| otp.map(|otp| otp.code_at(SystemTime::now())))
    {
        Ok(Some(Ok(code))) => row()
            .key("otp-preview")
            .gap(6.0)
            .items_center()
            .flex_wrap()
            .child(hint(k, "Enter this code on the site to finish:"))
            .child(
                text(code.grouped().to_string())
                    .secure()
                    .revealed(true)
                    .font(k.ty.mono)
                    .color(k.c.text_base),
            )
            .child(hint(k, format!("({} s)", code.seconds_left))),
        Ok(Some(Err(error))) | Err(error) => hint(k, format!("{error}.")),
        Ok(None) => hint(k, ""),
    }
}

fn camera_view(k: &Kit, camera: &CameraView) -> El {
    let status = match &camera.problem {
        _ if camera.found => "Found the QR code.",
        Some(problem) => problem,
        None if camera.started => "Hold the QR code near the marks.",
        None => "Starting the camera…",
    };
    let switch = |key, label, press: fn(&mut State, &mut Tx)| {
        button(k, key, label, ButtonVariant::Neutral, false, press)
    };
    let mut buttons =
        row()
            .gap(6.0)
            .flex_wrap()
            .child(switch("camera-stop", "Turn off the camera", |s, tx| {
                if let Some(form) = s.entry_form() {
                    form.open_otp();
                    tx.focus_when_shown("otp-key", false);
                }
            }));
    if camera.has_alternative() {
        buttons = buttons.child(switch("camera-next", "Use another camera", State::scan));
    }
    let picture = el()
        .key("camera")
        .label("What the camera sees")
        .w_full()
        .h(230.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .pixels_fit(&camera.pixels, SurfaceFit::Fit);
    let content = col()
        .w_full()
        .gap(8.0)
        // Above the picture, which may not fit in a small window.
        .child(hint(k, status).role("status"))
        .child(picture)
        .child(buttons);
    labelled(k, "Two-factor codes", content)
}

fn generator(k: &Kit, form: &EntryForm) -> El {
    let toggle = |key: &str, label: &str, on: bool, flip: fn(&mut EntryForm)| {
        Switch::new(on)
            .key(key)
            .label(label)
            .on_toggle(move |s: &mut State| {
                if let Some(form) = s.entry_form() {
                    flip(form);
                }
                s.generate();
            })
            .build(k)
    };
    if !form.generator_open {
        return row().child(button(
            k,
            "generator",
            "Generate a password",
            ButtonVariant::GhostMuted,
            false,
            |s, _| {
                if let Some(form) = s.entry_form() {
                    form.generator_open = true;
                }
                s.generate();
            },
        ));
    }
    let resize = |key: &str, glyph, label: &str, by: isize| {
        IconButton::new(glyph)
            .variant(IconButtonVariant::GhostMuted)
            .label(label)
            .on_press(move |s: &mut State| {
                if let Some(form) = s.entry_form() {
                    form.recipe.length = form
                        .recipe
                        .length
                        .saturating_add_signed(by)
                        .clamp(MIN_LENGTH, MAX_LENGTH);
                }
                s.generate();
            })
            .build(k)
            .key(key.to_owned())
    };
    col()
        .key("generator-options")
        .w_full()
        .gap(10.0)
        .padding(12.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(6.0)
                .child(
                    text(format!("{} characters", form.recipe.length))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .grow(1.0),
                )
                .child(resize("shorter", &glyphs::MINUS, "Shorter", -4))
                .child(resize("longer", &glyphs::PLUS, "Longer", 4))
                .child(button(
                    k,
                    "generate",
                    "Generate again",
                    ButtonVariant::Neutral,
                    false,
                    |s, _| s.generate(),
                )),
        )
        .child(
            row()
                .gap(16.0)
                .flex_wrap()
                .child(toggle("uppercase", "A-Z", form.recipe.uppercase, |f| {
                    f.recipe.uppercase ^= true
                }))
                .child(toggle("digits", "0-9", form.recipe.digits, |f| {
                    f.recipe.digits ^= true
                }))
                .child(toggle("symbols", "Symbols", form.recipe.symbols, |f| {
                    f.recipe.symbols ^= true
                })),
        )
}

fn tags(k: &Kit, form: &EntryForm) -> El {
    let add = |s: &mut State, _: &mut Tx| {
        if let Some(form) = s.entry_form() {
            form.add_tag();
        }
    };
    let field = rune_kit::TextInput::new(&form.new_tag)
        .width(None)
        .placeholder("Type a tag and press Enter")
        .on_edit_opt(|s: &mut State| Some(&mut s.entry_form()?.new_tag))
        .on_submit(add)
        .build(k)
        .key("new-tag")
        .label("Add a tag");
    let field = outlined(k, field);
    let mut control = col().w_full().gap(8.0);
    if !form.tags.is_empty() {
        control = control.child(
            row()
                .gap(6.0)
                .flex_wrap()
                .children(form.tags.iter().map(|tag| {
                    let removed = tag.clone();
                    row()
                        .key(format!("chip:{tag}"))
                        .items_center()
                        .pl(8.0)
                        .gap(2.0)
                        .radius(k.radius.sm)
                        .fill(k.c.layer_02)
                        .child(
                            text(tag.clone())
                                .font(k.ty.small)
                                .color(k.c.text_base)
                                .truncate()
                                .max_w(300.0),
                        )
                        .child(
                            IconButton::new(&glyphs::CLOSE)
                                .variant(IconButtonVariant::GhostMuted)
                                .label(format!("Remove tag {tag}"))
                                .on_press(move |s: &mut State| {
                                    if let Some(form) = s.entry_form() {
                                        form.tags.remove(&removed);
                                    }
                                })
                                .build(k)
                                .key("remove"),
                        )
                })),
        );
    }
    labelled(k, "Tags", control.child(field))
}

fn tag(k: &Kit, state: &State, form: &TagForm, layer: &mut Vec<El>) {
    let busy = state.busy.is_some();
    let mut body = col()
        .gap(14.0)
        .child(text_field(
            k,
            "tag-name",
            "Name",
            &form.name,
            |s| Some(&mut s.tag_form()?.name),
            State::rename_tag,
        ))
        .child(hint(
            k,
            "Renaming to a tag that already exists merges the two.",
        ))
        .child(row().child(button(
            k,
            "remove-tag",
            "Remove this tag from every entry",
            ButtonVariant::GhostMuted,
            busy || form.spread,
            State::remove_tag,
        )))
        .children(error_line(k, form.error.as_ref()));
    if form.spread {
        body = body.child(question(
            k,
            "Another program gave this tag to more entries in the meantime, so nothing was changed. Renaming or removing it now affects those too.",
            // On the other side than the button that is off.
            row().justify_end().child(choice(
                k,
                state,
                "remove-spread-tag",
                "Remove it from those too",
                State::remove_spread_tag,
            )),
        ));
    }
    let confirm = Confirm {
        label: "Rename",
        variant: ButtonVariant::Contrast,
        disabled: false,
        press: State::rename_tag,
        messages: Vec::new(),
    };
    ask(k, state, "tag-dialog", "Tag", body, confirm, layer);
}

fn password(k: &Kit, state: &State, form: &PasswordForm, layer: &mut Vec<El>) {
    let wait = state.throttle.wait(Instant::now());
    let (title, label, variant, explanation) = match form.task {
        PasswordTask::Change => (
            "Change master password",
            "Change password",
            ButtonVariant::Contrast,
            "Backups and copies made before now still open with the old password.",
        ),
        PasswordTask::Encrypt => (
            "Encrypt vault",
            "Encrypt vault",
            ButtonVariant::Contrast,
            "Choose a master password: at least 12 characters, with upper and lower case letters, a digit, and a symbol. It cannot be recovered if you forget it. Copies of the vault made before now stay unencrypted.",
        ),
        PasswordTask::Remove => (
            "Remove encryption",
            "Remove encryption",
            ButtonVariant::Danger,
            "Everything in the vault will be stored as readable text. Anyone who can read the file will be able to read your secrets.",
        ),
    };
    let next: fn(&mut State, &mut Tx) = if form.task == PasswordTask::Remove {
        State::save_password
    } else {
        |_, tx| tx.focus("new-password", false)
    };
    let mut body = col().gap(14.0).child(hint(k, explanation));
    let holds_otp = state.open().is_some_and(|it| it.vault.vault().has_otp());
    if form.task == PasswordTask::Remove && holds_otp {
        body = body.child(hint(
            k,
            "This includes two-factor keys: with them, anyone can generate your codes.",
        ));
    }
    if form.task != PasswordTask::Encrypt {
        body = body.child(
            SecretField {
                key: "current-password",
                label: "Current password",
                input: &form.current,
                find: |s| Some(&mut s.password_form()?.current),
                submit: next,
                paste: None,
            }
            .build(k),
        );
    }
    if form.task != PasswordTask::Remove {
        body = body
            .child(
                SecretField {
                    key: "new-password",
                    label: "New password",
                    input: &form.new,
                    find: |s| Some(&mut s.password_form()?.new),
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
                    find: |s| Some(&mut s.password_form()?.confirm),
                    submit: State::save_password,
                    paste: None,
                }
                .build(k),
            );
    }
    body = body.children(error_line(k, form.error.as_ref()));
    let waiting = format!("Try again in {} s", seconds(wait));
    let confirm = Confirm {
        label: if wait.is_zero() { label } else { &waiting },
        variant,
        disabled: false,
        press: State::save_password,
        messages: Vec::new(),
    };
    ask(k, state, "password-dialog", title, body, confirm, layer);
}

fn preferences(k: &Kit, state: &State, open: &OpenVault, layer: &mut Vec<El>) {
    let minutes = AUTO_LOCK_MINUTES.map(|n| {
        if n == 60 {
            "1 hour".into()
        } else {
            format!("{n} min")
        }
    });
    let seconds = CLEAR_CLIPBOARD_SECONDS.map(|n| format!("{n} s"));
    let auto_lock = SegmentedControl::new(
        &minutes,
        AUTO_LOCK_MINUTES
            .iter()
            .position(|n| *n == state.settings.auto_lock_minutes),
    )
    .key("auto-lock")
    .label("Lock after inactivity")
    .width(Some(408.0))
    .on_pick(|s: &mut State, index, tx| s.set_auto_lock(AUTO_LOCK_MINUTES[index], tx))
    .build(k);
    let clear = SegmentedControl::new(
        &seconds,
        CLEAR_CLIPBOARD_SECONDS
            .iter()
            .position(|n| *n == state.settings.clear_clipboard_seconds),
    )
    .key("clear-after")
    .label("Clear copied values after")
    .width(Some(408.0))
    .on_pick(|s: &mut State, index, _| s.set_clear_clipboard(CLEAR_CLIPBOARD_SECONDS[index]))
    .build(k);

    let choices = [
        (UnencryptedOtp::Confirm, "Ask first"),
        (UnencryptedOtp::Allow, "Allow"),
        (UnencryptedOtp::Refuse, "Never"),
    ];
    let unencrypted_otp = SegmentedControl::new(
        &choices.map(|(_, label)| label.to_owned()),
        choices
            .iter()
            .position(|(setting, _)| *setting == state.unencrypted_otp),
    )
    .key("unencrypted-otp")
    .label("Two-factor keys in unencrypted vaults")
    .width(Some(408.0))
    .on_pick(move |s: &mut State, index, _| s.set_unencrypted_otp(choices[index].0))
    .build(k);

    let task = |key: &str, label: &str, task| {
        button(
            k,
            key,
            label,
            ButtonVariant::Neutral,
            false,
            move |s, tx| s.ask_password(task, tx),
        )
    };
    let security = if open.vault.is_encrypted() {
        row()
            .gap(8.0)
            .flex_wrap()
            .child(task(
                "change-password",
                "Change master password",
                PasswordTask::Change,
            ))
            .child(task(
                "remove-encryption",
                "Remove encryption",
                PasswordTask::Remove,
            ))
    } else {
        row().child(task("encrypt", "Encrypt vault", PasswordTask::Encrypt))
    };
    let body = col()
        .gap(18.0)
        .child(labelled(k, "Lock after inactivity", auto_lock))
        .child(hint(
            k,
            "keyrex also locks when the computer sleeps or its screen locks.",
        ))
        .child(labelled(k, "Clear copied values after", clear))
        .child(labelled(
            k,
            "Two-factor keys in unencrypted vaults",
            unencrypted_otp,
        ))
        .child(hint(k, "The keyrex command line follows this too."))
        .child(labelled(k, "Vault", security))
        .child(hint(k, state.path.display().to_string()));
    let footer = row().w_full().justify_end().child(button(
        k,
        "preferences-done",
        "Done",
        ButtonVariant::Contrast,
        false,
        |s, _| s.close_dialog(),
    ));
    show(k, "preferences-dialog", "Preferences", body, footer, layer);
}

fn leftovers(k: &Kit, paths: &[PathBuf], layer: &mut Vec<El>) {
    let body = col()
        .gap(10.0)
        .child(hint(
            k,
            "The vault is encrypted, but earlier imports left these unencrypted copies beside it. Delete them once you no longer need them:",
        ))
        .children(paths.iter().map(|path| {
            text(path.display().to_string())
                .font(k.ty.small)
                .color(k.c.text_base)
                .selectable(true)
                .wrap()
        }));
    let footer = row().w_full().justify_end().child(button(
        k,
        "leftovers-done",
        "Done",
        ButtonVariant::Contrast,
        false,
        |s, _| s.close_dialog(),
    ));
    show(
        k,
        "leftovers-dialog",
        "Unencrypted copies remain",
        body,
        footer,
        layer,
    );
}
