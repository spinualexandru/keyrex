//! States to render without a window: `cargo run --features devtools -- -- --snap out.png
//! --settle --scene vault`. They use a throwaway vault, never the user's.

use crate::app::{Activity, Cameras, Conflict, Dialog, NOT_SAVED, PasswordTask, State};
use keyrex::camera::{CameraInfo, Frame};
use keyrex::otp::Otp;
use keyrex::unlocked::UnlockedVault;
use keyrex::vault::Entry;
use rune::Tx;
use secrecy::SecretString;
use std::path::PathBuf;

pub const PASSWORD: &str = "Correct-Horse-9";

type Scene = (&'static str, fn(&mut State));

pub static SCENES: &[Scene] = &[
    ("create", |s| *s = demo(None, false)),
    ("unlock", |s| *s = locked()),
    ("wrong-password", |s| {
        *s = locked();
        for _ in 0..3 {
            s.throttle.record_failure(std::time::Instant::now());
        }
        s.unlock_form().unwrap().error =
            Some("Wrong password, or the vault file is damaged.".into());
    }),
    ("not-saved", |s| {
        *s = locked();
        s.warn_until_opened(NOT_SAVED);
    }),
    ("vault", |s| *s = opened()),
    ("untagged", |s| {
        *s = opened();
        let open = s.open_mut().unwrap();
        open.vault
            .edit(|vault| {
                for entry in vault.entries.values_mut() {
                    entry.tags.clear();
                }
                Ok(())
            })
            .unwrap();
        open.refresh();
    }),
    ("revealed", |s| {
        *s = opened();
        s.toggle_reveal(&mut Tx::default());
        s.copy_selected(&mut Tx::default());
    }),
    ("unencrypted", |s| *s = demo(Some(None), true)),
    ("warning", |s| {
        *s = demo(Some(None), true);
        s.warning.over_label = true;
    }),
    ("add", |s| {
        *s = opened();
        s.add_entry(&mut Tx::default());
        s.entry_form().unwrap().generator_open = true;
        s.generate();
    }),
    ("edit", |s| {
        *s = opened();
        s.edit_entry(&mut Tx::default());
    }),
    ("otp-setup", |s| {
        *s = opened();
        s.select("aws/production");
        s.edit_entry(&mut Tx::default());
        let form = s.entry_form().unwrap();
        form.otp_open = true;
        form.otp_input.replace_str("JBSWY3DPEHPK3PXP");
    }),
    ("otp-entry", |s| {
        *s = opened();
        s.select("aws/production");
        s.edit_entry(&mut Tx::default());
        s.entry_form().unwrap().open_otp();
    }),
    ("otp-camera", |s| {
        *s = scanning();
        let camera = s.entry_form().unwrap().camera.as_mut().unwrap();
        camera.started = true;
        let (width, height) = (640, 360);
        let pixels = (0..width * height).flat_map(|at| {
            let (x, y) = (at % width, at / width);
            [(x * 200 / width) as u8, (y * 200 / height) as u8, 120]
        });
        let mut frame = Frame {
            width,
            height,
            rgb: pixels.collect::<Vec<_>>().into(),
        };
        frame.mark(false);
        let rgba = frame.rgba();
        camera.pixels.set(width as u32, height as u32, rgba);
    }),
    ("otp-camera-starting", |s| *s = scanning()),
    ("otp-scanned", |s| {
        *s = opened();
        s.select("aws/production");
        s.edit_entry(&mut Tx::default());
        s.entry_form().unwrap().open_otp();
        let picture = PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/fixtures/setup-code.png"
        ));
        s.drop_pictures(&[picture], &mut Tx::default());
    }),
    ("otp-tallest", |s| {
        *s = demo(Some(None), true);
        s.edit_entry(&mut Tx::default());
        let form = s.entry_form().unwrap();
        form.generator_open = true;
        form.otp_open = true;
        form.otp_input.replace_str("KBSWY3DPEHPK3PXP");
        s.save_entry(&mut Tx::default());
    }),
    ("otp-unencrypted", |s| {
        *s = demo(Some(None), true);
        s.edit_entry(&mut Tx::default());
        let form = s.entry_form().unwrap();
        form.otp_open = true;
        form.otp_input.replace_str("KBSWY3DPEHPK3PXP");
        s.save_entry(&mut Tx::default());
    }),
    ("conflict", |s| {
        *s = opened();
        s.edit_entry(&mut Tx::default());
        s.entry_form().unwrap().conflict = Some(Conflict::Value);
    }),
    ("delete", |s| {
        *s = opened();
        s.ask_delete(&mut Tx::default());
    }),
    ("delete-changed", |s| {
        *s = opened();
        s.ask_delete(&mut Tx::default());
        if let Some(Dialog::Delete(form)) = &mut s.open_mut().unwrap().dialog {
            form.changed = true;
        }
    }),
    ("deleted-elsewhere", |s| {
        *s = opened();
        s.ask_delete(&mut Tx::default());
        let vault = &s.open().unwrap().vault;
        vault
            .edit(|vault| {
                vault.remove_entry("github-token");
                Ok(())
            })
            .unwrap();
        s.delete_entry(&mut Tx::default());
    }),
    ("tag-spread", |s| {
        *s = opened();
        s.manage_tag("work", &mut Tx::default());
        s.tag_form().unwrap().spread = true;
    }),
    ("tag", |s| {
        *s = opened();
        s.manage_tag("work", &mut Tx::default());
    }),
    ("password", |s| {
        *s = opened();
        s.ask_password(PasswordTask::Change, &mut Tx::default());
    }),
    ("preferences", |s| {
        *s = opened();
        s.show_preferences(&mut Tx::default());
    }),
];

/// Two cameras that show nothing by themselves.
fn scanning() -> State {
    let camera = |id: &str| CameraInfo {
        id: id.into(),
        name: id.into(),
    };
    let mut state = opened().with_cameras(Cameras {
        list: Box::new(move || vec![camera("front"), camera("back")]),
        start: Box::new(|_, _| Ok(Box::new(()))),
    });
    state.edit_entry(&mut Tx::default());
    state.entry_form().unwrap().open_otp();
    state.scan(&mut Tx::default());
    state
}

/// A throwaway vault: absent, unencrypted, or encrypted.
fn demo(password: Option<Option<&str>>, select: bool) -> State {
    let directory = tempfile::tempdir().unwrap().keep();
    let path = directory.join("vault.dat");
    if let Some(password) = password {
        let vault = UnlockedVault::create(&path, password.map(SecretString::from)).unwrap();
        vault
            .edit(|vault| {
                for (key, value, tags) in [
                    (
                        "aws/production",
                        "AKIA-EXAMPLE-0001",
                        &["work", "cloud"][..],
                    ),
                    ("database-url", "postgres://app:example@db/app", &["work"]),
                    ("github-token", "ghp_example0123456789", &["work", "git"]),
                    ("home-wifi", "correct horse battery staple", &["home"]),
                    ("router-admin", "example-router-pass", &["home"]),
                    ("ssh-passphrase", "example passphrase", &[]),
                ] {
                    vault.insert_entry(Entry {
                        key: key.into(),
                        value: value.into(),
                        tags: tags.iter().map(ToString::to_string).collect(),
                        otp: None,
                    })?;
                }
                vault.set_otp(
                    "github-token",
                    Otp::parse("JBSWY3DPEHPK3PXP").unwrap(),
                    false,
                )?;
                Ok(())
            })
            .unwrap();
    }
    let mut state = State::start(
        Box::new(move || Ok(path.clone())),
        None,
        Activity::default(),
        None,
    );
    if select {
        state.select("github-token");
    }
    state
}

fn locked() -> State {
    demo(Some(Some(PASSWORD)), false)
}

fn opened() -> State {
    let mut state = locked();
    state.unlock_form().unwrap().password.replace_str(PASSWORD);
    state.unlock(&mut Tx::default());
    state.select("github-token");
    state
}
