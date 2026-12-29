//! The open vault: tags on the left, keys in the middle, the selected entry on the right.

use super::hint;
use super::widgets::{button, outlined};
use crate::app::{Moment, OpenVault, PasswordTask, State, seconds};
use keyrex::otp::Otp;
use keyrex::vault::Entry;
use rune::{El, GrowthSpec, ScrollFade, ScrollSpec, col, icon, row, text};
use rune_kit::shell::{SidebarRow, WindowTitlebar};
use rune_kit::{
    Badge, ButtonVariant, HoverCard, IconButton, IconButtonVariant, Kit, Placement, TextInput,
    glyphs,
};
use std::borrow::Cow;
use std::time::SystemTime;

const ROW_HEIGHT: f32 = 44.0;
/// When no entry has tags, so no row needs a second line.
const SHORT_ROW_HEIGHT: f32 = 32.0;
const ROW_GAP: f32 = 4.0;
const TAG_HEIGHT: f32 = 32.0;
/// Fixed, so the mask does not give away a value's length.
const MASK: &str = "••••••••••••";

pub fn vault(k: &Kit, state: &State, open: &OpenVault, layer: &mut Vec<El>) -> El {
    row()
        .w_full()
        .h_full()
        .items_stretch()
        .child(sidebar(k, state, open, layer))
        .child(list(k, open))
        .child(detail(k, state, open))
}

/// Search and actions, in the bar at the top of the window.
pub fn tools(k: &Kit, state: &State, open: &OpenVault, bar: WindowTitlebar) -> WindowTitlebar {
    let tool = |key: &str, glyph, label: &str| {
        (
            IconButton::new(glyph)
                .variant(IconButtonVariant::GhostMuted)
                .label(label),
            key.to_owned(),
        )
    };
    let (preferences, preferences_key) = tool("preferences", &SLIDERS, "Preferences");
    let (lock, lock_key) = tool("lock", &glyphs::LOCK, "Lock");
    let search = TextInput::new(&open.search)
        .width(None)
        .placeholder("Search keys and tags")
        .on_edit_opt(|s: &mut State| Some(&mut s.open_mut()?.search))
        .on_change(|s: &mut State, _| {
            if let Some(open) = s.open_mut() {
                open.refresh();
            }
        })
        .on_key(|s: &mut State, event, _| match event.key {
            rune::Key::Down => {
                s.step(true);
                true
            }
            rune::Key::Up => {
                s.step(false);
                true
            }
            _ => false,
        })
        .build(k)
        .key("search")
        .label("Search keys and tags")
        .grow(1.0);
    bar.tabs(outlined(k, search))
        .trailing(button(
            k,
            "add",
            "Add entry",
            ButtonVariant::Contrast,
            state.busy.is_some(),
            |s, tx| {
                s.add_entry(tx);
            },
        ))
        .trailing(
            preferences
                .on_press(|s: &mut State, tx: &mut rune::Tx| s.show_preferences(tx))
                .build(k)
                .key(preferences_key)
                .help("Preferences"),
        )
        .trailing(
            lock.on_press(|s: &mut State, tx: &mut rune::Tx| s.lock(tx))
                .build(k)
                .key(lock_key)
                .help("Lock"),
        )
}

fn sidebar(k: &Kit, state: &State, open: &OpenVault, layer: &mut Vec<El>) -> El {
    let mut tags = col()
        .key("tags")
        .gap(2.0)
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(filter(
            k,
            "All entries",
            open.entries().len(),
            open.tag.is_none(),
            None,
        ));
    for (tag, count) in &open.tags {
        tags = tags.child(filter(
            k,
            tag,
            *count,
            open.tag.as_ref() == Some(tag),
            Some(tag.clone()),
        ));
    }
    let footer = if state.shows_unencrypted_warning() {
        unencrypted_warning(k, state, layer)
    } else {
        hint(
            k,
            state.busy.unwrap_or(if open.vault.is_encrypted() {
                "Encrypted"
            } else {
                ""
            }),
        )
        .px(8.0)
        .key("status")
    };
    col()
        .w(200.0)
        .fill(k.c.bg_deep)
        .padding(8.0)
        .gap(8.0)
        .border_sides([0.0, 1.0, 0.0, 0.0], k.c.border_muted)
        .child(tags)
        .child(footer)
}

fn filter(k: &Kit, label: &str, count: usize, selected: bool, tag: Option<String>) -> El {
    let key = tag
        .as_ref()
        .map_or("all".to_owned(), |tag| format!("tag:{tag}"));
    let mut line = SidebarRow::new(label)
        .icon(if tag.is_some() { &TAG } else { &KEY })
        .height(TAG_HEIGHT)
        .detail(count.to_string())
        .selected(selected);
    if let Some(tag) = tag.clone().filter(|_| selected) {
        line = line.trailing(
            IconButton::new(&PENCIL)
                .variant(IconButtonVariant::GhostMuted)
                .label(format!("Rename or remove tag {tag}"))
                .on_press(move |s: &mut State, tx: &mut rune::Tx| s.manage_tag(&tag, tx))
                .build(k)
                .key("manage-tag"),
        );
    }
    let line = line
        .on_select(move |s: &mut State, _| s.filter_by(tag.as_deref()))
        .build(k)
        .key(key);
    highlight(k, line, selected)
}

/// The kit's own highlight is too faint to find on a dark window.
fn highlight(k: &Kit, line: El, selected: bool) -> El {
    if selected {
        line.fill(k.c.text_base.alpha(0.12))
    } else {
        line
    }
}

/// The label at the bottom left. Hovering, focusing, or pressing it explains the risk and
/// offers a way out; nothing pops up unasked.
fn unencrypted_warning(k: &Kit, state: &State, layer: &mut Vec<El>) -> El {
    let label = row()
        .key("unencrypted")
        .role("button")
        .label("Not encrypted. What does this mean?")
        .focusable(true)
        .w_full()
        .h(28.0)
        .px(8.0)
        .gap(6.0)
        .items_center()
        .radius(k.radius.sm)
        .child(icon(&glyphs::WARNING, 14.0).color(k.c.warning.fg))
        .child(
            text("Not encrypted")
                .font(k.ty.small_medium)
                .color(k.c.warning.fg),
        )
        .on_press(|s: &mut State| s.warning.pressed = !s.warning.pressed)
        .on_hover_change(|s: &mut State, over, _| s.warning.over_label = over);
    let card = col()
        .padding(10.0)
        .gap(12.0)
        .child(
            text("This vault is not encrypted")
                .font(k.ty.ui_medium)
                .color(k.c.text_base),
        )
        .child(
            text(
                "Anyone who can read the vault file can read everything in it: other programs you run, other people using this account, and anyone holding a backup or the disk. keyrex also cannot reliably tell whether the file was altered.",
            )
            .font(k.ty.small.lh(17.0))
            .color(k.c.text_muted)
            .wrap(),
        )
        .child(
            row()
                .gap(6.0)
                .flex_wrap()
                .child(button(k, "encrypt-now", "Encrypt now", ButtonVariant::Contrast, false, |s, tx| {
                    s.ask_password(PasswordTask::Encrypt, tx);
                }))
                .child(button(k, "dismiss", "Dismiss", ButtonVariant::Ghost, false, |s, _| {
                    s.dismiss_warning(false);
                }))
                .child(button(k, "dismiss-forever", "Dismiss forever", ButtonVariant::Ghost, false, |s, _| {
                    s.dismiss_warning(true);
                })),
        );
    HoverCard::new("unencrypted-card")
        .trigger(k.interactive(label))
        .label("Unencrypted vault")
        .width(350.0)
        .placement(Placement::TopStart)
        .open(state.warning.is_open())
        .on_hover(|s: &mut State, over| s.warning.over_card = over)
        .on_trigger_focus(|s: &mut State, focused| {
            s.warning.focused = focused;
            if !focused {
                s.warning.pressed = false;
            }
        })
        .on_escape(|s: &mut State, _| s.warning = Default::default())
        .child(card)
        .build(k, layer)
}

fn list(k: &Kit, open: &OpenVault) -> El {
    let pane = col()
        .w(290.0)
        .fill(k.c.bg_deep)
        .border_sides([0.0, 1.0, 0.0, 0.0], k.c.border_muted);
    if open.visible.is_empty() {
        let message = if open.entries().is_empty() {
            "No entries yet. Add your first one."
        } else {
            "Nothing matches."
        };
        return pane.padding(16.0).child(hint(k, message).key("empty"));
    }
    let look = k.clone();
    let rows = col()
        .key("entries")
        .role("list")
        .label("Entries")
        .w_full()
        .padding(8.0)
        .focus_group()
        .focus_follows()
        .growth(GrowthSpec::default())
        // Arrow keys can move the selection past the edge.
        .reveal_selected(true)
        .virtual_selected_row(open.selected.as_deref())
        .virtual_rows(
            open.visible.len(),
            row_height(open) + ROW_GAP,
            |s: &State, index| Cow::Borrowed(visible_key(s, index)),
            move |s: &State, index| entry_row(&look, s, index),
        );
    pane.child(
        col()
            .key("entries-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .scroll_fade(ScrollFade::strength(16.0))
            .child(rows),
    )
}

/// Virtual rows are all equally tall.
fn row_height(open: &OpenVault) -> f32 {
    if open.tags.is_empty() {
        SHORT_ROW_HEIGHT
    } else {
        ROW_HEIGHT
    }
}

fn visible_key(state: &State, index: usize) -> &str {
    state
        .open()
        .and_then(|open| open.visible.get(index))
        .map_or("", String::as_str)
}

fn entry_row(k: &Kit, state: &State, index: usize) -> El {
    let key = visible_key(state, index).to_owned();
    let Some(open) = state.open() else {
        return row();
    };
    let tags: Vec<&str> = open
        .entries()
        .get(&key)
        .map(|entry| entry.tags.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let selected = open.selected.as_ref() == Some(&key);
    let height = row_height(open);
    let mut line = SidebarRow::new(key.clone())
        .height(height)
        .selected(selected);
    line = if tags.is_empty() {
        // As bold as the rows with tags.
        line.title_style(k.ty.ui_medium)
    } else {
        line.subtitle(tags.join(", "))
    };
    let line = line
        .on_select(move |s: &mut State, _| s.select(&key))
        .build(k);
    // Virtual rows cannot have gaps, so the space is part of each row.
    col()
        .w_full()
        .h(height + ROW_GAP)
        .child(highlight(k, line, selected))
}

fn detail(k: &Kit, state: &State, open: &OpenVault) -> El {
    let pane = col().key("detail").grow(1.0).min_w(0.0).min_h(0.0);
    let Some(entry) = open.selected_entry() else {
        return pane.center().child(hint(k, "Select an entry to use it."));
    };
    let busy = state.busy.is_some();
    let revealed = open.revealed_until.is_some();
    pane.scroll(ScrollSpec::default())
        .padding(20.0)
        .gap(18.0)
        .child(
            text(entry.key.clone())
                .key("title")
                .role("heading")
                .font(k.ty.body_medium)
                .color(k.c.text_base)
                .wrap(),
        )
        // An entry may hold two-factor codes and nothing else.
        .children((!entry.value.is_empty() || entry.otp.is_none()).then(|| {
            col()
                .w_full()
                .gap(18.0)
                .child(value(k, entry, revealed))
                .child(value_actions(k, revealed))
        }))
        .children(entry.otp.as_ref().map(|otp| code(k, otp)))
        .children(copied(k, state))
        .children((!entry.tags.is_empty()).then(|| {
            row().key("entry-tags").gap(6.0).flex_wrap().children(
                entry
                    .tags
                    .iter()
                    .map(|tag| Badge::new(tag.clone()).build(k)),
            )
        }))
        .child(
            row()
                .gap(8.0)
                .child(button(
                    k,
                    "edit",
                    "Edit",
                    ButtonVariant::Ghost,
                    busy,
                    |s, tx| s.edit_entry(tx),
                ))
                .child(button(
                    k,
                    "delete",
                    "Delete",
                    ButtonVariant::Ghost,
                    busy,
                    |s, tx| s.ask_delete(tx),
                )),
        )
}

fn value_actions(k: &Kit, revealed: bool) -> El {
    row()
        .gap(8.0)
        .items_center()
        .flex_wrap()
        .child(button(
            k,
            "copy",
            "Copy",
            ButtonVariant::Contrast,
            false,
            |s, tx| s.copy_selected(tx),
        ))
        .child(button(
            k,
            "reveal",
            if revealed { "Hide" } else { "Reveal" },
            ButtonVariant::Neutral,
            false,
            |s, tx| s.toggle_reveal(tx),
        ))
}

/// The current two-factor code. Unlike a value it is shown right away: it is useless within a
/// minute, and the key it comes from never leaves the vault.
fn code(k: &Kit, otp: &Otp) -> El {
    let section = col().key("otp").w_full().gap(8.0).child(
        text("Two-factor code")
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
    );
    let code = match otp.code_at(SystemTime::now()) {
        Ok(code) => code,
        Err(error) => {
            return section.child(
                text(format!("{error}."))
                    .font(k.ty.small)
                    .color(k.c.danger.fg)
                    .wrap(),
            );
        }
    };
    section.child(
        row()
            .gap(12.0)
            .items_center()
            .flex_wrap()
            .child(
                text(code.grouped().to_string())
                    .secure()
                    .revealed(true)
                    .font(
                        rune::TextStyle {
                            size: 22.0,
                            ..k.ty.mono
                        }
                        .lh(28.0),
                    )
                    .color(k.c.text_base),
            )
            .child(button(
                k,
                "copy-code",
                "Copy code",
                ButtonVariant::Neutral,
                false,
                |s, tx| s.copy_code(tx),
            ))
            .child(hint(k, format!("Changes in {} s", code.seconds_left))),
    )
}

fn value(k: &Kit, entry: &Entry, revealed: bool) -> El {
    let content = if revealed {
        // `secure` keeps the text out of Rune's caches, logs, and the accessibility tree,
        // which other programs can read.
        text(entry.value.clone()).secure().revealed(true).wrap()
    } else {
        text(MASK).label("Hidden value")
    };
    col()
        .key("value")
        .w_full()
        .max_h(260.0)
        .scroll(ScrollSpec::default())
        .padding(12.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(content.font(k.ty.mono).color(k.c.text_base))
}

fn copied(k: &Kit, state: &State) -> Option<El> {
    let copied = state.copied.as_ref()?;
    let left = seconds(copied.until.left(Moment::now()));
    Some(
        row()
            .key("copied")
            .gap(8.0)
            .items_center()
            .flex_wrap()
            .child(hint(
                k,
                format!(
                    "{}\"{}\" is on the clipboard. It clears in {left} s.",
                    if copied.is_code { "The code for " } else { "" },
                    copied.key
                ),
            ))
            .child(button(
                k,
                "clear-clipboard",
                "Clear now",
                ButtonVariant::GhostMuted,
                false,
                |s, tx| {
                    s.clear_clipboard(tx);
                },
            )),
    )
}

static SLIDERS: rune::Icon = rune::Icon {
    name: "keyrex-sliders",
    view: 16.0,
    body: r#"<path d="M2.5 5H8.5M12.5 5H13.5M2.5 11H3.5M7.5 11H13.5" stroke="currentColor"/><path d="M10.5 3V7M5.5 9V13" stroke="currentColor"/>"#,
};

static PENCIL: rune::Icon = rune::Icon {
    name: "keyrex-pencil",
    view: 16.0,
    body: r#"<path d="M3 13V10.5L10.5 3L13 5.5L5.5 13H3Z" stroke="currentColor"/>"#,
};

static KEY: rune::Icon = rune::Icon {
    name: "keyrex-key",
    view: 16.0,
    body: r#"<circle cx="5.5" cy="10.5" r="2.75" stroke="currentColor" fill="none"/><path d="M7.5 8.5L13 3M10.5 5.5L12.5 7.5" stroke="currentColor"/>"#,
};

static TAG: rune::Icon = rune::Icon {
    name: "keyrex-tag",
    view: 16.0,
    body: r#"<path d="M2.5 2.5H8L13.5 8L8 13.5L2.5 8V2.5Z" stroke="currentColor" fill="none"/><circle cx="5.5" cy="5.5" r="0.9" fill="currentColor"/>"#,
};
