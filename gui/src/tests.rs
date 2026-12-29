//! The app driven the way a user drives it: by clicking and typing in a window that is laid
//! out but never shown, against real vault files in a temporary directory. Its clipboard is
//! in memory.

use crate::app::{
    Activity, Cameras, Conflict, Copied, Deadline, Dialog, FindVault, Moment, OnScanEvent, Screen,
    State,
};
use crate::settings::Settings;
use crate::{Arguments, config_file, files, hooks, parse, spec};
use keyrex::camera::{CameraError, CameraInfo, Frame, ScanEvent};
use keyrex::config::{Config, UnencryptedOtp};
use keyrex::otp::Otp;
use keyrex::qr::QrError;
use keyrex::unlocked::{UnlockedVault, VaultStatus};
use keyrex::vault::{Entry, Vault, VaultError};
use rune::clipboard::{self, MemoryClipboard};
use rune::el::Shell;
use rune::{
    App, CloseResponse, Env, Key, KeyEvent, Mods, PowerEvent, QuitReason, QuitResponse, Runtime, Tx,
};
use secrecy::SecretString;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const PASSWORD: &str = "Correct-Horse-9";
const OTHER_PASSWORD: &str = "Battery-Staple-7";

struct Window {
    runtime: Runtime<State>,
    /// A window that is never shown has no power events, so Rune drops this hook from it.
    on_power: fn(&mut State, PowerEvent, &mut Tx),
    activity: Activity,
    clipboard: MemoryClipboard,
    directory: tempfile::TempDir,
}

fn secret(text: &str) -> SecretString {
    SecretString::from(text)
}

fn app() -> App<State> {
    hooks(App::new_with(spec(), || unreachable!())).titlebar(crate::view::TITLEBAR)
}

fn entry(key: &str, value: &str, tags: &[&str]) -> Entry {
    Entry {
        key: key.into(),
        value: value.into(),
        tags: tags.iter().map(ToString::to_string).collect(),
        otp: None,
    }
}

impl Window {
    /// Start with no vault, an unencrypted one, or an encrypted one.
    fn start(vault: Option<Option<&str>>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.dat");
        if let Some(password) = vault {
            UnlockedVault::create(&path, password.map(secret))
                .unwrap()
                .edit(|vault| {
                    vault.insert_entry(entry("github", "hunter2-value", &["work"]))?;
                    vault.insert_entry(entry("wifi", "home-value", &["home"]))?;
                    vault.insert_entry(entry("Bank", "money-value", &[]))
                })
                .unwrap();
        }
        Self::start_in(directory)
    }

    fn start_in(directory: tempfile::TempDir) -> Self {
        Self::build(directory, false)
    }

    /// `threaded` runs vault work on other threads, as the real app does. Otherwise it
    /// finishes within the click that started it.
    fn build(directory: tempfile::TempDir, threaded: bool) -> Self {
        let path = directory.path().join("vault.dat");
        Self::build_with(
            app(),
            directory,
            threaded,
            Box::new(move || Ok(path.clone())),
        )
    }

    fn build_with(
        app: App<State>,
        directory: tempfile::TempDir,
        threaded: bool,
        find_vault: FindVault,
    ) -> Self {
        let activity = Activity::default();
        let on_power = app.on_power.unwrap();
        let handle = threaded.then(|| app.handle());
        let state = State::start(
            find_vault,
            Some(directory.path().join("gui.toml")),
            activity.clone(),
            handle,
        )
        .with_config_file(Some(directory.path().join("config.toml")));
        let mut window = Self {
            runtime: app
                .with_state(state)
                .headless_runtime((980.0, 640.0), Env::default()),
            on_power,
            activity,
            clipboard: clipboard::memory(),
            directory,
        };
        window.runtime.use_clipboard(&window.clipboard);
        window.settle();
        window
    }

    fn unlocked() -> Self {
        let mut window = Self::start(Some(Some(PASSWORD)));
        window.type_into("password", PASSWORD);
        window.click("unlock");
        assert!(window.state().open().is_some());
        window
    }

    /// Like `unlocked`, with vault work on other threads.
    fn unlocked_threaded() -> Self {
        Self::unlocked_threaded_with(app())
    }

    fn unlocked_threaded_with(app: App<State>) -> Self {
        let window = Window::start(Some(Some(PASSWORD)));
        let path = window.path();
        let find_vault = Box::new(move || Ok(path.clone()));
        let mut window = Window::build_with(app, window.directory, true, find_vault);
        window.type_into("password", PASSWORD);
        window.runtime.click("unlock");
        wait_for(&mut window, |state| state.open().is_some());
        window
    }

    /// Deliver a power event the way Rune does.
    fn power(&mut self, event: PowerEvent) {
        let on_power = self.on_power;
        self.runtime.update(|state, tx| on_power(state, event, tx));
    }

    fn clipboard_is_empty(&self) -> bool {
        self.clipboard.text().is_none_or(|text| text.is_empty())
    }

    /// How tall the message at the bottom is, as cut-off text still reaches a screen reader.
    fn notice_height(&self) -> f32 {
        let ([_, _, _, height], _) = self.runtime.presented("notice").unwrap();
        height
    }

    /// How long until the app looks at the time again if nothing else happens.
    fn next_wake(&mut self) -> Duration {
        let mut tx = Tx::at(0.0);
        self.state().tick(&mut tx);
        tx.requested()
            .next_wake()
            .expect("nothing would wake the app")
    }

    fn state(&mut self) -> &mut State {
        // The next frame must look at whatever the test changes.
        self.runtime.invalidate();
        &mut self.runtime.state
    }

    fn path(&self) -> PathBuf {
        self.directory.path().join("vault.dat")
    }

    fn settle(&mut self) {
        for _ in 0..40 {
            self.runtime.frame(1.0 / 60.0);
        }
    }

    fn click(&mut self, key: &str) {
        assert!(self.shows(key), "{key} is not on screen");
        self.runtime.click(key);
        self.settle();
    }

    fn shows(&self, key: &str) -> bool {
        self.runtime.find(key).is_some()
    }

    fn press(&mut self, key: Key) {
        let command = matches!(key, Key::Command(_));
        let mods = Mods {
            cmd: command,
            ctrl: command && !cfg!(target_os = "macos"),
            ..Mods::default()
        };
        self.runtime.key(KeyEvent { key, mods });
        self.settle();
    }

    fn type_into(&mut self, field: &str, text: &str) {
        self.click(field);
        self.runtime.paste(text);
        self.settle();
    }

    /// Everything a screen reader, or any program using its API, can read.
    fn accessible_text(&self) -> String {
        format!("{:?}", self.runtime.accessibility_tree())
    }

    fn tick(&mut self) {
        self.state().tick(&mut Tx::at(0.0));
        self.settle();
    }

    fn visible(&mut self) -> Vec<String> {
        self.state().open().unwrap().visible.clone()
    }

    /// What is on disk, read the way the CLI would.
    fn saved(&self, password: Option<&str>) -> UnlockedVault {
        UnlockedVault::open(&self.path(), password.map(secret)).unwrap()
    }

    /// Change the vault as the CLI would, behind the app's back.
    fn change_outside(&self, change: impl FnOnce(&mut Vault) -> Result<(), VaultError>) {
        self.saved(Some(PASSWORD)).edit(change).unwrap();
    }

    /// Replace what is in a field of the open form.
    fn retype(&mut self, field: &str, text: &str) {
        self.click(field);
        self.press(Key::Command('a'));
        self.runtime.paste(text);
        self.settle();
    }

    fn form_value(&mut self) -> String {
        let form = self.state().entry_form().unwrap();
        form.value.expose_secret(str::to_owned)
    }

    fn form_error(&mut self) -> String {
        let form = self.state().entry_form().unwrap();
        form.error.clone().unwrap_or_default()
    }

    fn saved_value(&self, key: &str) -> Option<String> {
        self.saved(Some(PASSWORD))
            .vault()
            .entries
            .get(key)
            .map(|e| e.value.clone())
    }
}

#[test]
fn first_run_creates_an_encrypted_vault() {
    let mut window = Window::start(None);
    window.type_into("new-password", "weak");
    window.type_into("confirm-password", "weak");
    window.click("create");
    assert!(window.shows("error"));
    assert_eq!(
        VaultStatus::of(&window.path()).unwrap(),
        VaultStatus::Missing
    );

    window.state().create_form().unwrap().password.clear();
    window.type_into("new-password", PASSWORD);
    window.click("create");
    assert_eq!(
        window.state().create_form().unwrap().error.as_deref(),
        Some("The passwords do not match.")
    );

    window.state().create_form().unwrap().confirm.clear();
    window.type_into("confirm-password", PASSWORD);
    window.click("create");
    assert!(window.state().open().unwrap().vault.is_encrypted());
    assert!(!window.shows("unencrypted"));
    window.saved(Some(PASSWORD));
}

#[test]
fn unlocking_checks_the_password_and_slows_guessing() {
    let mut window = Window::start(Some(Some(PASSWORD)));
    window.type_into("password", "wrong");
    window.press(Key::Enter);
    assert!(window.shows("error"));
    assert!(window.state().unlock_form().unwrap().password.is_empty());

    // Even the right password has to wait.
    window.type_into("password", PASSWORD);
    window.press(Key::Enter);
    assert!(window.state().open().is_none());

    std::thread::sleep(Duration::from_millis(1100));
    window.press(Key::Enter);
    assert!(window.state().open().is_some());
}

#[test]
fn values_stay_hidden_until_revealed_and_never_reach_accessibility() {
    let mut window = Window::unlocked();
    assert_eq!(window.visible(), ["Bank", "github", "wifi"]);
    window.click("github");
    assert!(window.accessible_text().contains("github"));
    assert!(!window.accessible_text().contains("hunter2"));

    window.click("reveal");
    assert!(window.state().open().unwrap().revealed_until.is_some());
    assert!(!window.accessible_text().contains("hunter2"));

    // Moving to another entry hides it, and so does time.
    window.click("wifi");
    assert!(window.state().open().unwrap().revealed_until.is_none());
    window.click("reveal");
    window.state().open_mut().unwrap().revealed_until = Some(Deadline {
        from: Moment::now(),
        after: Duration::ZERO,
    });
    window.tick();
    assert!(window.state().open().unwrap().revealed_until.is_none());
}

#[test]
fn search_covers_keys_and_tags_but_not_values() {
    let mut window = Window::unlocked();
    window.type_into("search", "WORK");
    assert_eq!(window.visible(), ["github"]);
    window.press(Key::Command('a'));
    window.runtime.paste("hunter2");
    window.settle();
    assert!(window.visible().is_empty());
    assert!(window.shows("empty"));
}

#[test]
fn copying_counts_down_and_locking_clears_the_clipboard() {
    let mut window = Window::unlocked();
    window.click("github");
    window.click("copy");
    assert!(window.shows("copied"));
    assert_eq!(window.clipboard.text().unwrap().as_str(), "hunter2-value");
    let Some(Copied { key, until, .. }) = &window.state().copied else {
        panic!()
    };
    assert_eq!(key, "github");
    assert!(until.left(Moment::now()) > Duration::from_secs(25));
    // Copying does not reveal.
    assert!(window.state().open().unwrap().revealed_until.is_none());

    window.click("lock");
    assert!(window.state().copied.is_none());
    assert!(window.clipboard.text().is_none_or(|text| text.is_empty()));
    assert!(window.shows("password"));
    assert!(!window.accessible_text().contains("github"));
}

#[test]
fn entries_are_added_edited_renamed_and_deleted() {
    let mut window = Window::unlocked();
    window.click("add");
    window.type_into("entry-key", "  server  ");
    window.type_into("entry-value", "line one\nline two");
    window.type_into("new-tag", "work");
    window.click("confirm");
    assert_eq!(
        window.saved_value("server").as_deref(),
        Some("line one\nline two")
    );
    assert!(
        window.saved(Some(PASSWORD)).vault().entries["server"]
            .tags
            .contains("work")
    );
    assert_eq!(
        window.state().open().unwrap().selected.as_deref(),
        Some("server")
    );

    // A name that is taken is refused, and the form keeps what was typed.
    window.click("edit");
    window.type_into("entry-key", "");
    window.press(Key::Command('a'));
    window.runtime.paste("wifi");
    window.settle();
    window.click("confirm");
    assert!(window.shows("error"));
    assert_eq!(window.saved_value("wifi").as_deref(), Some("home-value"));

    window.click("entry-key");
    window.press(Key::Command('a'));
    window.runtime.paste("server-2");
    window.settle();
    window.click("confirm");
    assert_eq!(window.saved_value("server"), None);
    assert_eq!(
        window.saved_value("server-2").as_deref(),
        Some("line one\nline two")
    );

    window.click("delete");
    window.click("cancel");
    assert!(window.saved_value("server-2").is_some());
    window.click("delete");
    window.click("confirm");
    assert_eq!(window.saved_value("server-2"), None);
}

#[test]
fn generated_passwords_fill_the_form_hidden() {
    let mut window = Window::unlocked();
    window.click("add");
    window.click("generator");
    // Each option takes effect at once: the value is masked, so nobody would notice otherwise.
    window.click("symbols");
    let value = window.form_value();
    assert_eq!(value.len(), 24);
    assert!(value.chars().all(|c| c.is_ascii_alphanumeric()));
    window.click("digits");
    assert!(window.form_value().chars().all(|c| c.is_ascii_alphabetic()));
    window.click("uppercase");
    assert!(window.form_value().chars().all(|c| c.is_ascii_lowercase()));
    window.click("longer");
    assert_eq!(window.form_value().len(), 28);
    let form = window.state().entry_form().unwrap();
    assert!(!form.recipe.symbols);
    assert!(!form.value.is_revealed());
}

#[test]
fn tags_filter_rename_and_disappear() {
    let mut window = Window::unlocked();
    window.state().filter_by(Some("work"));
    window.settle();
    assert_eq!(window.visible(), ["github"]);
    window.click("manage-tag");
    window.click("tag-name");
    window.press(Key::Command('a'));
    window.runtime.paste("job");
    window.settle();
    window.click("confirm");
    assert_eq!(window.state().open().unwrap().tag.as_deref(), Some("job"));
    assert!(
        window.saved(Some(PASSWORD)).vault().entries["github"]
            .tags
            .contains("job")
    );

    window.click("manage-tag");
    window.click("remove-tag");
    assert_eq!(window.state().open().unwrap().tag, None);
    assert_eq!(window.visible().len(), 3);
    assert!(
        window.saved(Some(PASSWORD)).vault().entries["github"]
            .tags
            .is_empty()
    );
}

#[test]
fn master_password_changes_only_with_the_current_one() {
    let mut window = Window::unlocked();
    window.click("preferences");
    window.click("change-password");
    window.type_into("current-password", "wrong");
    window.type_into("new-password", OTHER_PASSWORD);
    window.type_into("confirm-password", OTHER_PASSWORD);
    window.click("confirm");
    assert!(window.shows("error"));
    window.saved(Some(PASSWORD));

    std::thread::sleep(Duration::from_millis(1100));
    window.type_into("current-password", PASSWORD);
    window.click("confirm");
    assert!(window.state().open().unwrap().dialog.is_none());
    window.saved(Some(OTHER_PASSWORD));

    // Later edits are saved under the new password too.
    window.click("github");
    window.click("delete");
    window.click("confirm");
    assert_eq!(window.saved(Some(OTHER_PASSWORD)).vault().entries.len(), 2);
}

#[test]
fn unencrypted_vaults_open_with_a_warning_that_can_be_dismissed() {
    let mut window = Window::start(Some(None));
    assert_eq!(window.visible().len(), 3);
    assert!(window.shows("unencrypted"));
    assert!(!window.shows("dismiss"));

    // Hovering the label, then moving onto the card, keeps it open.
    let (x, y) = window.runtime.find("unencrypted").unwrap();
    assert!(x < 200.0 && y > 560.0, "bottom left, not {x},{y}");
    window.runtime.pointer_move(x, y);
    window.settle();
    assert!(window.shows("dismiss") && window.shows("dismiss-forever"));
    let (x, y) = window.runtime.find("dismiss").unwrap();
    window.runtime.pointer_move(x, y);
    window.settle();
    assert!(window.shows("dismiss"));

    window.click("dismiss");
    assert!(!window.shows("unencrypted"));
    // Not forever: the next start shows it again.
    let mut window = Window::start_in(window.directory);
    assert!(window.shows("unencrypted"));

    window.state().warning.over_label = true;
    window.runtime.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    });
    window.settle();
    assert!(!window.shows("dismiss-forever"));
    window.click("unencrypted");
    window.click("dismiss-forever");
    assert!(!window.shows("unencrypted"));
    let mut window = Window::start_in(window.directory);
    assert!(!window.shows("unencrypted"));

    // Locking hides it, and it opens again without a password.
    window.click("lock");
    assert!(matches!(window.state().screen, Screen::Closed));
    window.click("open-vault");
    assert_eq!(window.visible().len(), 3);
}

#[test]
fn vaults_can_be_created_unencrypted_then_encrypted_and_back() {
    let mut window = Window::start(None);
    window.click("create-unencrypted");
    assert_eq!(
        VaultStatus::of(&window.path()).unwrap(),
        VaultStatus::Plaintext
    );
    window.state().dismiss_warning(true);
    let leftover = window.directory.path().join("vault.dat.pre-import-1.bak");
    std::fs::write(&leftover, "{}").unwrap();

    window
        .state()
        .ask_password(crate::app::PasswordTask::Encrypt, &mut Tx::at(0.0));
    window.settle();
    window.type_into("new-password", PASSWORD);
    window.type_into("confirm-password", PASSWORD);
    window.click("confirm");
    window.saved(Some(PASSWORD));
    assert_eq!(
        VaultStatus::of(&window.path()).unwrap(),
        VaultStatus::Encrypted
    );
    let Some(Dialog::Leftovers(paths)) = &window.state().open().unwrap().dialog else {
        panic!("the unencrypted copy was not reported")
    };
    assert_eq!(paths, &[leftover]);
    window.click("leftovers-done");

    window.click("preferences");
    window.click("remove-encryption");
    window.type_into("current-password", PASSWORD);
    window.click("confirm");
    assert_eq!(
        VaultStatus::of(&window.path()).unwrap(),
        VaultStatus::Plaintext
    );
    // The earlier "forever" was about the vault before it was encrypted.
    assert!(window.shows("unencrypted"));
}

/// A moment that each clock puts this many seconds before now.
fn ago(steady: u64, wall: i64) -> Moment {
    let offset = Duration::from_secs(wall.unsigned_abs());
    let now = SystemTime::now();
    Moment {
        steady: Instant::now() - Duration::from_secs(steady),
        wall: if wall < 0 { now + offset } else { now - offset },
    }
}

#[test]
fn inactivity_locks_and_discards_forms() {
    let mut window = Window::unlocked();
    window.click("github");
    window.click("edit");
    window.tick();
    assert!(window.state().entry_form().is_some());

    window.activity.set(ago(5 * 60 + 1, 5 * 60 + 1));
    window.tick();
    assert!(matches!(window.state().screen, Screen::Unlock(_)));

    // A half-typed password does not wait around either.
    window.activity.touch();
    window.type_into("password", PASSWORD);
    window.activity.set(ago(5 * 60 + 1, 5 * 60 + 1));
    window.tick();
    assert!(window.state().unlock_form().unwrap().password.is_empty());
}

#[test]
fn time_asleep_and_changed_clocks_never_keep_a_secret() {
    let minutes = |n: i64| n * 60;
    // The steady clock stood still, as it does during sleep on Linux and macOS.
    let mut window = Window::unlocked();
    window.activity.set(ago(0, minutes(4)));
    window.tick();
    assert!(window.state().open().is_some());
    window.activity.set(ago(0, minutes(6)));
    window.tick();
    assert!(window.state().open().is_none());

    // The wall clock was turned back: the steady one still counts.
    let mut window = Window::unlocked();
    window.activity.set(ago(0, -minutes(60)));
    window.tick();
    assert!(window.state().open().is_some());
    window.activity.set(ago(6 * 60, -minutes(60)));
    window.tick();
    assert!(window.state().open().is_none());

    // The user came back before anything looked at the time.
    let mut window = Window::unlocked();
    window.activity.set(ago(0, minutes(6)));
    window.activity.touch();
    window.tick();
    assert!(window.state().open().is_none());
    // A long wait on the locked screen does not lock the vault right after it is opened.
    window.activity.touch();
    window.type_into("password", PASSWORD);
    window.activity.set(ago(0, minutes(6)));
    window.activity.touch();
    window.press(Key::Enter);
    window.tick();
    assert!(window.state().open().is_some());

    let slept = Deadline {
        from: ago(0, 31),
        after: Duration::from_secs(30),
    };
    window.click("github");
    window.click("copy");
    window.click("reveal");
    window.state().open_mut().unwrap().revealed_until = Some(slept);
    window.state().copied.as_mut().unwrap().until = slept;
    assert!(!window.clipboard.text().unwrap().is_empty());
    window.runtime.update(|state, tx| {
        state.tick(tx);
    });
    window.settle();
    assert!(window.state().open().unwrap().revealed_until.is_none());
    assert!(window.state().copied.is_none());
    assert!(window.clipboard.text().is_none_or(|text| text.is_empty()));
}

#[test]
fn an_entry_changed_elsewhere_updates_what_the_user_left_alone() {
    let mut window = Window::unlocked();
    window.click("github");
    window.click("edit");
    window.type_into("new-tag", "mine");
    window.change_outside(|v| {
        v.replace_entry("github", entry("github", "rotated-value", &["theirs"]))
    });
    window.click("confirm");
    assert_eq!(window.form_value(), "rotated-value");
    assert!(window.form_error().contains("changed this entry"));

    window.click("confirm");
    assert!(window.state().open().unwrap().dialog.is_none());
    let saved = window.saved(Some(PASSWORD));
    let saved = &saved.vault().entries["github"];
    assert_eq!(saved.value, "rotated-value");
    // Their removal of "work" and both new tags survive.
    assert!(saved.tags.iter().eq(["mine", "theirs"]));
}

#[test]
fn a_value_changed_on_both_sides_is_replaced_only_on_request() {
    for keep in [false, true] {
        let mut window = Window::unlocked();
        window.click("github");
        window.click("edit");
        window.retype("entry-value", "my-value");
        window.change_outside(|v| v.replace_entry("github", entry("github", "rotated-value", &[])));
        let place = window.runtime.find("confirm").unwrap();
        window.click("confirm");
        let conflict = |window: &mut Window| window.state().entry_form().unwrap().conflict;
        assert_eq!(conflict(&mut window), Some(Conflict::Value));

        // Pressing Save again, by mouse or keyboard, is not an answer.
        window.click("confirm");
        press_again(&mut window, place);
        window.state().save_entry(&mut Tx::at(0.0));
        window.settle();
        assert_eq!(conflict(&mut window), Some(Conflict::Value));
        assert_eq!(window.form_value(), "my-value");
        assert_eq!(
            window.saved_value("github").as_deref(),
            Some("rotated-value")
        );
        let shown = window.accessible_text();
        assert!(!shown.contains("my-value") && !shown.contains("rotated-value"));

        window.click(if keep { "keep-mine" } else { "use-theirs" });
        let expected = if keep { "my-value" } else { "rotated-value" };
        assert_eq!(window.form_value(), expected);
        window.click("confirm");
        assert!(window.state().open().unwrap().dialog.is_none());
        assert_eq!(window.saved_value("github").as_deref(), Some(expected));
    }
}

const SETUP_KEY: &str = "JBSWY3DPEHPK3PXP";
const OTHER_SETUP_KEY: &str = "KBSWY3DPEHPK3PXP";

fn otp(key: &str) -> Otp {
    Otp::parse(key).unwrap()
}

impl Window {
    fn saved_otp(&self, password: Option<&str>) -> Option<Otp> {
        self.saved(password).vault().entries["github"].otp.clone()
    }

    /// Unlocked, with "github" selected and its codes set up.
    fn with_codes() -> Self {
        let mut window = Self::start(Some(Some(PASSWORD)));
        window.change_outside(|v| v.set_otp("github", otp(SETUP_KEY), false).map(drop));
        window.type_into("password", PASSWORD);
        window.click("unlock");
        window.click("github");
        window
    }

    fn is_code(&self, text: &str) -> bool {
        // The code may have changed since it was copied.
        let now = SystemTime::now();
        [now, now - Duration::from_secs(30)]
            .iter()
            .any(|at| *otp(SETUP_KEY).code_at(*at).unwrap().code == *text)
    }
}

#[test]
fn two_factor_codes_are_set_up_copied_replaced_and_removed() {
    let mut window = Window::unlocked();
    window.click("github");
    assert!(!window.shows("otp"));
    window.click("edit");
    window.click("otp-setup");
    window.type_into("otp-key", "JBSWY3DPEHPK3PX1");
    assert!(!window.shows("otp-preview"));
    window.click("confirm");
    assert!(window.form_error().contains("setup key"));
    window.retype("otp-key", "jbsw y3dp ehpk 3pxp");
    assert!(window.shows("otp-preview"));
    window.click("confirm");
    assert_eq!(window.saved_otp(Some(PASSWORD)), Some(otp(SETUP_KEY)));
    assert_eq!(
        window.saved_value("github").as_deref(),
        Some("hunter2-value")
    );

    assert!(window.shows("otp"));
    window.click("copy-code");
    let copied = window.clipboard.text().unwrap();
    assert!(window.is_code(copied.as_str()));
    assert!(window.state().copied.as_ref().unwrap().is_code);
    window.click("lock");
    assert!(window.clipboard_is_empty());

    window.type_into("password", PASSWORD);
    window.click("unlock");
    window.click("github");
    // Opening the form and changing something else keeps the codes, and never shows the key.
    window.click("edit");
    window.type_into("new-tag", "mine");
    let form = window.state().entry_form().unwrap();
    assert!(form.otp_input.is_empty());
    assert!(!window.accessible_text().contains(SETUP_KEY));
    window.click("confirm");
    assert_eq!(window.saved_otp(Some(PASSWORD)), Some(otp(SETUP_KEY)));

    // So does backing out of replacing or removing them.
    window.click("edit");
    window.click("otp-replace");
    window.type_into("otp-key", OTHER_SETUP_KEY);
    window.click("otp-cancel");
    window.click("otp-remove");
    window.click("otp-keep");
    window.click("confirm");
    assert_eq!(window.saved_otp(Some(PASSWORD)), Some(otp(SETUP_KEY)));

    window.click("edit");
    window.click("otp-replace");
    window.type_into("otp-key", OTHER_SETUP_KEY);
    window.click("confirm");
    assert_eq!(window.saved_otp(Some(PASSWORD)), Some(otp(OTHER_SETUP_KEY)));
    window.click("edit");
    window.click("otp-remove");
    window.click("confirm");
    assert_eq!(window.saved_otp(Some(PASSWORD)), None);
    assert!(!window.shows("otp"));
}

#[test]
fn an_entry_with_codes_only_copies_the_code() {
    let mut window = Window::unlocked();
    window.click("add");
    window.type_into("entry-key", "codes");
    window.click("confirm");
    assert!(window.form_error().contains("empty"));
    window.click("otp-setup");
    window.type_into("otp-key", SETUP_KEY);
    window.click("confirm");
    assert!(window.shows("otp") && !window.shows("copy") && !window.shows("reveal"));
    for shortcut in ['c', 't'] {
        window.state().clear_clipboard(&mut Tx::at(0.0));
        window.press(Key::Command(shortcut));
        let copied = window.clipboard.text().unwrap();
        assert!(window.is_code(copied.as_str()));
    }
}

#[test]
fn a_code_on_screen_is_redrawn_every_second_but_stays_out_of_accessibility() {
    let mut window = Window::with_codes();
    assert!(window.next_wake() <= Duration::from_millis(1001));
    let shown = window.accessible_text();
    let now = SystemTime::now();
    for at in [now, now - Duration::from_secs(30)] {
        let code = otp(SETUP_KEY).code_at(at).unwrap();
        assert!(!shown.contains(code.code.as_str()) && !shown.contains(code.grouped().as_str()));
    }
    std::thread::sleep(window.next_wake());
    assert!(window.state().tick(&mut Tx::at(0.0)));

    // Nothing to redraw without one.
    window.click("wifi");
    window.tick();
    assert!(window.next_wake() > Duration::from_secs(2));
}

#[test]
fn codes_changed_elsewhere_are_kept_unless_the_user_changed_them_too() {
    let mut window = Window::with_codes();
    window.click("edit");
    window.type_into("new-tag", "mine");
    window.change_outside(|v| v.set_otp("github", otp(OTHER_SETUP_KEY), true).map(drop));
    window.click("confirm");
    assert!(window.form_error().contains("changed this entry"));
    window.click("confirm");
    assert_eq!(window.saved_otp(Some(PASSWORD)), Some(otp(OTHER_SETUP_KEY)));

    for keep in [false, true] {
        let mut window = Window::with_codes();
        window.click("edit");
        window.click("otp-remove");
        window.change_outside(|v| v.set_otp("github", otp(OTHER_SETUP_KEY), true).map(drop));
        window.click("confirm");
        assert!(window.shows("otp-conflict"));
        // Pressing Save again is not an answer.
        window.click("confirm");
        window.state().save_entry(&mut Tx::at(0.0));
        assert_eq!(window.saved_otp(Some(PASSWORD)), Some(otp(OTHER_SETUP_KEY)));

        window.click(if keep { "keep-my-otp" } else { "use-their-otp" });
        window.click("confirm");
        assert!(window.state().open().unwrap().dialog.is_none());
        let expected = (!keep).then(|| otp(OTHER_SETUP_KEY));
        assert_eq!(window.saved_otp(Some(PASSWORD)), expected);
    }
}

#[test]
fn unencrypted_vaults_take_setup_keys_only_as_the_preference_says() {
    let start = |setting: Option<UnencryptedOtp>| {
        let mut window = Window::start(Some(None));
        if let Some(setting) = setting {
            let config = window.directory.path().join("config.toml");
            Config::set_unencrypted_otp(&config, setting).unwrap();
        }
        window.click("github");
        window.click("edit");
        window.click("otp-setup");
        window.type_into("otp-key", SETUP_KEY);
        window.click("confirm");
        window
    };

    let mut window = start(None);
    assert!(window.shows("otp-question"));
    window.click("confirm");
    assert_eq!(window.saved_otp(None), None);
    // Backing out withdraws the question, so the rest can be saved.
    window.click("otp-cancel");
    assert!(!window.shows("otp-question"));
    window.click("confirm");
    assert!(window.state().open().unwrap().dialog.is_none());
    assert_eq!(window.saved_otp(None), None);

    let mut window = start(None);
    window.click("store-unencrypted");
    assert_eq!(window.saved_otp(None), Some(otp(SETUP_KEY)));
    // Changing something else later does not ask again.
    window.click("edit");
    window.type_into("new-tag", "mine");
    window.click("confirm");
    assert!(window.state().open().unwrap().dialog.is_none());

    let window = start(Some(UnencryptedOtp::Allow));
    assert_eq!(window.saved_otp(None), Some(otp(SETUP_KEY)));

    let mut window = start(Some(UnencryptedOtp::Refuse));
    assert!(window.form_error().contains("not encrypted"));
    assert_eq!(window.saved_otp(None), None);
}

/// The form is at its tallest here, and the window as small as it gets.
#[test]
fn the_tallest_form_can_be_used_in_the_smallest_window() {
    let mut window = Window::start(Some(None));
    window.runtime.set_viewport((760.0, 480.0), 1.0);
    window.settle();
    window.click("github");
    window.click("edit");
    window.click("generator");
    window.click("otp-setup");
    window.type_into("otp-key", SETUP_KEY);
    window.state().save_entry(&mut Tx::at(0.0));
    window.settle();
    for button in ["store-unencrypted", "cancel", "confirm"] {
        let ([_, y, _, height], _) = window.runtime.presented(button).unwrap();
        assert!(y > 0.0 && y + height < 480.0, "{button} is cut off");
    }
    window.click("store-unencrypted");
    assert_eq!(window.saved_otp(None), Some(otp(SETUP_KEY)));
}

#[test]
fn removing_encryption_follows_the_preference_when_there_are_codes() {
    let mut window = Window::with_codes();
    window.click("preferences");
    window.state().set_unencrypted_otp(UnencryptedOtp::Refuse);
    window.settle();
    window.click("remove-encryption");
    window.type_into("current-password", PASSWORD);
    window.click("confirm");
    assert!(window.shows("error"));
    window.saved(Some(PASSWORD));

    window.state().set_unencrypted_otp(UnencryptedOtp::Confirm);
    window.click("confirm");
    assert_eq!(
        VaultStatus::of(&window.path()).unwrap(),
        VaultStatus::Plaintext
    );
}

#[test]
fn the_shared_preference_is_kept_in_the_configuration_of_the_cli() {
    let mut window = Window::unlocked();
    let config = window.directory.path().join("config.toml");
    std::fs::write(&config, "# Mine\n[default]\npath = 'x'\n").unwrap();
    window.state().set_unencrypted_otp(UnencryptedOtp::Refuse);
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.starts_with("# Mine\n[default]\npath = 'x'\n"));
    assert_eq!(
        Config::unencrypted_otp(&config).unwrap(),
        UnencryptedOtp::Refuse
    );

    // Changed by hand while the app runs.
    std::fs::write(&config, "[otp]\nunencrypted = 'allow'").unwrap();
    window.click("preferences");
    assert_eq!(window.state().unencrypted_otp, UnencryptedOtp::Allow);

    std::fs::write(&config, "not toml").unwrap();
    window.state().set_unencrypted_otp(UnencryptedOtp::Refuse);
    assert_eq!(window.state().unencrypted_otp, UnencryptedOtp::Allow);
    assert!(window.state().notice.as_ref().unwrap().is_error);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), "not toml");
}

#[test]
fn an_entry_deleted_elsewhere_comes_back_only_on_request() {
    let mut window = Window::unlocked();
    window.click("github");
    window.click("edit");
    window.type_into("new-tag", "mine");
    window.change_outside(|v| v.replace_entry("github", entry("git", "hunter2-value", &["work"])));
    window.click("confirm");
    let form = window.state().entry_form().unwrap();
    assert_eq!(form.conflict, Some(Conflict::Gone));
    window.click("confirm");
    assert_eq!(window.saved_value("github"), None);

    window.click("keep-mine");
    window.click("confirm");
    assert!(window.state().open().unwrap().dialog.is_none());
    let saved = window.saved(Some(PASSWORD));
    assert!(saved.vault().entries["github"].tags.contains("mine"));
    assert!(saved.vault().entries.contains_key("git"));
}

/// Press a button again where it was, and with the keyboard.
fn press_again(window: &mut Window, (x, y): (f32, f32)) {
    window.runtime.pointer_down(x, y);
    window.runtime.pointer_up(x, y);
    window.settle();
    window.press(Key::Enter);
}

#[test]
fn an_entry_changed_elsewhere_is_deleted_only_on_request() {
    let mut window = Window::unlocked();
    window.click("github");
    window.click("delete");
    window.change_outside(|v| v.replace_entry("github", entry("github", "rotated-value", &[])));
    let place = window.runtime.find("confirm").unwrap();
    window.click("confirm");
    assert!(window.shows("delete-changed"));
    assert!(!window.accessible_text().contains("rotated-value"));
    window.click("confirm");
    window.state().delete_entry(&mut Tx::at(0.0));
    press_again(&mut window, place);
    assert_eq!(
        window.saved_value("github").as_deref(),
        Some("rotated-value")
    );

    assert!(window.shows("delete-changed"));
    window.click("delete-changed");
    assert!(window.state().open().unwrap().dialog.is_none());
    assert_eq!(window.saved_value("github"), None);
}

#[test]
fn deleting_ignores_other_entries_and_notices_a_missing_one() {
    let mut window = Window::unlocked();
    window.click("github");
    window.click("delete");
    window.change_outside(|v| v.insert_entry(entry("cli", "x", &[])));
    window.click("confirm");
    assert!(window.shows("error") && !window.shows("delete-changed"));
    window.click("confirm");
    assert_eq!(window.saved_value("github"), None);

    window.click("wifi");
    window.click("delete");
    window.change_outside(|v| v.replace_entry("wifi", entry("wlan", "home-value", &[])));
    window.click("confirm");
    assert!(window.state().open().unwrap().dialog.is_none());
    let notice = window.state().notice.as_ref().unwrap();
    assert!(notice.text.contains("already deleted or renamed"));
    assert!(window.notice_height() > 60.0, "cut off");
    assert!(window.saved_value("wlan").is_some());
}

#[test]
fn a_tag_given_to_more_entries_elsewhere_is_removed_only_on_request() {
    let mut window = Window::unlocked();
    window.state().filter_by(Some("work"));
    window.settle();
    window.click("manage-tag");
    window.change_outside(|v| v.replace_entry("Bank", entry("Bank", "money-value", &["work"])));
    let tagged = |window: &Window| {
        let saved = window.saved(Some(PASSWORD));
        let entries = saved.vault().entries.values();
        entries.filter(|e| e.tags.contains("work")).count()
    };
    let place = window.runtime.find("remove-tag").unwrap();
    window.click("remove-tag");
    assert!(window.shows("remove-spread-tag"));
    window.click("remove-tag");
    window.state().remove_tag(&mut Tx::at(0.0));
    window.runtime.pointer_down(place.0, place.1);
    window.runtime.pointer_up(place.0, place.1);
    window.settle();
    assert_eq!(tagged(&window), 2);

    window.click("remove-spread-tag");
    assert!(window.state().open().unwrap().dialog.is_none());
    assert_eq!(tagged(&window), 0);
}

#[test]
fn a_key_taken_elsewhere_is_reported_and_kept() {
    for rename in [false, true] {
        let mut window = Window::unlocked();
        if rename {
            window.click("github");
            window.click("edit");
        } else {
            window.click("add");
            window.type_into("entry-value", "my-value");
        }
        window.retype("entry-key", "cli");
        window.change_outside(|v| v.insert_entry(entry("cli", "their-value", &[])));
        for _ in 0..2 {
            window.click("confirm");
            assert!(window.form_error().contains("cli"));
            assert_eq!(window.saved_value("cli").as_deref(), Some("their-value"));
        }
        assert!(window.saved_value("github").is_some());
        window.retype("entry-key", "cli-2");
        window.click("confirm");
        assert!(window.saved_value("cli-2").is_some());
        assert_eq!(window.saved_value("github").is_none(), rename);
    }
}

#[test]
fn changes_made_elsewhere_are_loaded_and_never_overwritten() {
    let mut window = Window::unlocked();
    window
        .saved(Some(PASSWORD))
        .edit(|v| v.insert_entry(entry("cli", "x", &[])))
        .unwrap();
    window.state().check_for_outside_changes(&mut Tx::at(0.0));
    assert!(window.visible().contains(&"cli".into()));

    window.click("github");
    window.click("edit");
    window
        .saved(Some(PASSWORD))
        .edit(|v| v.insert_entry(entry("cli-2", "x", &[])))
        .unwrap();
    window.click("confirm");
    // The save was refused, the new version loaded, and the form kept for another try.
    assert!(matches!(
        window.state().open().unwrap().dialog,
        Some(Dialog::Entry(_))
    ));
    assert!(window.shows("error"));
    assert!(window.visible().contains(&"cli-2".into()));
    window.click("confirm");
    assert!(window.state().open().unwrap().dialog.is_none());
    assert_eq!(window.saved(Some(PASSWORD)).vault().entries.len(), 5);
}

#[test]
fn a_vault_changed_elsewhere_to_another_protection_is_locked() {
    let mut window = Window::unlocked();
    window
        .saved(Some(PASSWORD))
        .set_password(Some(&secret(PASSWORD)), None)
        .unwrap();
    window.state().check_for_outside_changes(&mut Tx::at(0.0));
    assert!(matches!(window.state().screen, Screen::Closed));

    let mut window = Window::unlocked();
    window
        .saved(Some(PASSWORD))
        .set_password(Some(&secret(PASSWORD)), Some(secret(OTHER_PASSWORD)))
        .unwrap();
    window.state().check_for_outside_changes(&mut Tx::at(0.0));
    assert!(matches!(window.state().screen, Screen::Unlock(_)));
    // Nothing was being changed, so the message says nothing about it.
    assert!(!window.accessible_text().contains("not saved"));
}

#[test]
fn an_edit_lost_to_another_protection_is_reported_until_the_vault_is_opened() {
    for new in [None, Some(OTHER_PASSWORD), Some(PASSWORD)] {
        // The last one starts unencrypted, so that all three changes are covered.
        let old = (new != Some(PASSWORD)).then_some(PASSWORD);
        let mut window = Window::start(Some(old));
        if old.is_some() {
            window.type_into("password", PASSWORD);
            window.click("unlock");
        }
        window.click("github");
        window.click("edit");
        window.type_into("new-tag", "mine");
        window
            .saved(old)
            .set_password(old.map(secret).as_ref(), new.map(secret))
            .unwrap();
        window.click("confirm");
        assert!(window.state().open().is_none());
        // It outlasts the timer, and the screen locking on top.
        window.state().lock(&mut Tx::at(0.0));
        window.settle();
        let shown = window.accessible_text();
        assert!(shown.contains("The change you were making was not saved."));
        assert!(!shown.contains("github"));

        if let Some(new) = new {
            window.type_into("password", new);
            window.click("unlock");
        } else {
            window.click("open-vault");
        }
        assert!(window.state().open().is_some());
        assert!(window.state().notice.is_some());
        window.state().lock(&mut Tx::at(0.0));
        assert!(window.state().notice.is_none());
    }
}

#[test]
fn a_refused_save_claims_the_latest_version_only_once_it_is_loaded() {
    let mut window = Window::unlocked();
    window.click("github");
    window.click("edit");
    window.type_into("new-tag", "mine");
    let moved = window.directory.path().join("moved.dat");
    std::fs::rename(window.path(), &moved).unwrap();
    window.click("confirm");
    let error = window.form_error();
    assert!(error.starts_with("Nothing was saved.") && error.contains("missing"));
    // The contents stay, as they may be the only copy left.
    assert_eq!(window.visible().len(), 3);

    std::fs::rename(&moved, window.path()).unwrap();
    window.change_outside(|v| v.insert_entry(entry("cli", "x", &[])));
    window.click("confirm");
    assert!(window.form_error().contains("latest version is now loaded"));
    window.click("confirm");
    assert!(window.state().open().unwrap().dialog.is_none());
}

#[test]
fn a_refused_save_is_explained_before_closing_and_after_locking() {
    for lock in [false, true] {
        let mut window = Window::unlocked_threaded();
        window.click("github");
        window.click("edit");
        window.type_into("new-tag", "mine");
        window.change_outside(|v| v.insert_entry(entry("cli", "x", &[])));
        window.state().save_entry(&mut Tx::at(0.0));
        // The save was refused, and the outcome of loading the vault again is still to come.
        wait_until(&mut window, |state| {
            state.busy == Some("Checking the vault…")
        });
        assert!(!window.form_error().contains("now loaded"));
        if lock {
            window.state().lock(&mut Tx::at(0.0));
            wait_for(&mut window, State::may_close);
            assert!(window.accessible_text().contains("could not be saved"));
        } else {
            assert_eq!(window.runtime.request_close(), CloseResponse::Defer);
            wait_for(&mut window, |state| state.busy.is_none());
            assert_eq!(window.runtime.shell_request, None);
            assert!(window.form_error().contains("latest version is now loaded"));
        }
    }
}

#[test]
fn keyboard_reaches_the_common_actions() {
    let mut window = Window::unlocked();
    window.press(Key::Down);
    window.press(Key::Down);
    assert_eq!(
        window.state().open().unwrap().selected.as_deref(),
        Some("github")
    );
    window.press(Key::Command('n'));
    assert!(window.state().entry_form().is_some());
    window.press(Key::Escape);
    assert!(window.state().open().unwrap().dialog.is_none());
    window.press(Key::Command('l'));
    assert!(window.state().open().is_none());
}

#[test]
fn the_lock_shortcut_works_in_dialogs_and_their_fields() {
    for (dialog, field) in [
        ("add", Some("entry-key")),
        ("add", Some("entry-value")),
        ("add", Some("new-tag")),
        ("delete", None),
        ("preferences", None),
    ] {
        let mut window = Window::unlocked();
        window.click("github");
        window.click(dialog);
        if let Some(field) = field {
            window.type_into(field, "typed");
        }
        window.press(Key::Command('l'));
        assert!(window.shows("password"), "{dialog} {field:?} did not lock");
        assert!(window.state().open().is_none());
    }
}

#[test]
fn damaged_files_are_reported_and_kept() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.dat");
    std::fs::write(&path, "{ not a vault").unwrap();
    std::fs::write(directory.path().join("gui.toml"), "auto_lock_minutes = 0").unwrap();
    let mut window = Window::start_in(directory);
    assert!(matches!(window.state().screen, Screen::Failed(_)));
    assert!(window.shows("retry"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ not a vault");
    // A setting cannot switch locking off.
    assert_eq!(window.state().settings.auto_lock_minutes, 1);
}

#[test]
fn trying_again_reads_a_repaired_configuration() {
    // One that cannot be read, and one that names the wrong file.
    for broken in ["not toml", "[default]\npath = 'DIRECTORY'"] {
        trying_again_after(broken);
    }
}

fn trying_again_after(broken: &str) {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.toml");
    let broken = broken.replace("DIRECTORY", &directory.path().display().to_string());
    std::fs::write(&config, broken).unwrap();
    let vault = directory.path().join("elsewhere.dat");
    let (find_vault, _) = files(Some(config.clone()), false);
    let mut window = Window::build_with(app(), directory, false, find_vault);
    window.click("retry");
    assert!(matches!(window.state().screen, Screen::Failed(_)));

    std::fs::write(&config, format!("[default]\npath = '{}'", vault.display())).unwrap();
    window.click("retry");
    assert!(window.shows("create"));
    assert_eq!(window.state().path, vault);
}

#[test]
fn development_builds_stay_away_from_the_users_files() {
    let (find_vault, settings) = files(None, true);
    assert_eq!(settings, None);
    let vault = find_vault().unwrap();
    let directory = vault.parent().unwrap();
    assert_eq!(directory.parent(), Some(std::env::temp_dir().as_path()));
    assert_eq!(std::fs::read_dir(directory).unwrap().count(), 0);
    // Trying again after a failure asks once more, and must not switch vaults.
    assert_eq!(find_vault().unwrap(), vault);
    std::fs::remove_dir(directory).unwrap();
    assert_eq!(config_file(None, true), None);

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.toml");
    let vault = directory.path().join("elsewhere.dat");
    std::fs::write(&config, format!("[default]\npath = '{}'", vault.display())).unwrap();
    assert_eq!(
        config_file(Some(config.clone()), true),
        Some(config.clone())
    );
    let (find_vault, settings) = files(Some(config.clone()), true);
    assert_eq!((find_vault().unwrap(), settings), (vault.clone(), None));

    // Only looked at, never opened.
    let (find_vault, settings) = files(Some(config), false);
    assert_eq!(find_vault().unwrap(), vault);
    assert_eq!(settings, Settings::default_path());
}

#[test]
fn preferences_survive_a_restart() {
    let mut window = Window::unlocked();
    window.state().set_auto_lock(15, &mut Tx::at(0.0));
    window.state().set_clear_clipboard(60);
    let saved = Settings::load(&window.directory.path().join("gui.toml")).unwrap();
    assert_eq!(
        (saved.auto_lock_minutes, saved.clear_clipboard_seconds),
        (15, 60)
    );
}

/// Drive frames until `done`, as background work reports back between frames.
fn wait_for(window: &mut Window, done: impl Fn(&mut State) -> bool) {
    wait_until(window, done);
    window.settle();
}

/// Like `wait_for`, but stops there, with the next background work still running.
fn wait_until(window: &mut Window, done: impl Fn(&mut State) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done(window.state()) {
        assert!(Instant::now() < deadline, "background work never finished");
        std::thread::sleep(Duration::from_millis(5));
        window.runtime.frame(1.0 / 60.0);
    }
}

#[test]
fn background_work_reports_back_but_never_reopens_a_locked_vault() {
    let Window { directory, .. } = Window::start(Some(Some(PASSWORD)));
    let mut window = Window::build(directory, true);
    window.type_into("password", PASSWORD);
    // No frame runs before the lock, so the result is still on its way.
    window.state().unlock(&mut Tx::at(0.0));
    // The window may not close on unfinished work.
    assert!(window.state().busy.is_some());
    assert!(!window.state().may_close());
    window.state().lock(&mut Tx::at(0.0));
    wait_for(&mut window, State::may_close);
    assert!(matches!(window.state().screen, Screen::Unlock(_)));
    window.type_into("password", PASSWORD);
    window.runtime.click("unlock");
    wait_for(&mut window, |state| state.open().is_some());

    // Locking right after pressing Save loses the form, not the save.
    window.click("github");
    window.click("delete");
    window.state().delete_entry(&mut Tx::at(0.0));
    window.state().lock(&mut Tx::at(0.0));
    wait_for(&mut window, State::may_close);
    assert!(window.state().open().is_none());
    assert_eq!(window.saved_value("github"), None);
}

#[test]
fn closing_and_quitting_wait_for_a_save_and_stay_open_if_it_fails() {
    let ask: [fn(&mut Window) -> bool; 2] = [
        |window| window.runtime.request_close() == CloseResponse::Defer,
        |window| window.runtime.request_quit(QuitReason::User) == QuitResponse::Defer,
    ];
    for deferred in ask {
        let mut window = Window::unlocked_threaded();
        window.click("github");
        window.click("edit");
        window.type_into("new-tag", "mine");
        // This also makes the app load the vault again, which succeeds.
        window.change_outside(|v| v.insert_entry(entry("cli", "x", &[])));
        window.state().save_entry(&mut Tx::at(0.0));
        assert!(deferred(&mut window));
        wait_for(&mut window, |state| state.busy.is_none());
        assert!(window.visible().contains(&"cli".into()));
        assert_eq!(window.runtime.shell_request, None);
        assert!(!window.form_error().is_empty());
        let form = window.state().entry_form().unwrap();
        assert!(form.tags.contains("mine"));

        window.state().save_entry(&mut Tx::at(0.0));
        assert!(deferred(&mut window));
        wait_for(&mut window, |state| state.busy.is_none());
        assert_eq!(window.runtime.shell_request, Some(Shell::Quit));
        assert!(
            window.saved(Some(PASSWORD)).vault().entries["github"]
                .tags
                .contains("mine")
        );
    }
}

#[test]
fn a_session_that_ends_waits_for_the_running_save_but_not_forever() {
    for stuck in [false, true] {
        // Windows does not ask whether the session may end, so neither may this.
        let mut app = app();
        app.on_quit_request = None;
        let mut window = Window::unlocked_threaded_with(app);
        window.click("github");
        window.click("delete");
        let lock = stuck.then(|| {
            window.state().finish_saving_within = Duration::from_millis(50);
            // Saving waits up to ten seconds for this.
            Vault::set_vault_path(window.path()).unwrap();
            Vault::acquire_lock().unwrap()
        });
        window.state().delete_entry(&mut Tx::at(0.0));
        let started = Instant::now();
        // No frame runs any more, so nothing but the hook can wait for the save.
        let answer = window.runtime.request_quit(QuitReason::SessionEnd);
        assert_eq!(answer, QuitResponse::Quit);
        if stuck {
            let waited = started.elapsed();
            assert!(waited >= Duration::from_millis(50) && waited < Duration::from_secs(5));
            drop(lock);
            window.state().finish_saving_within = Duration::from_secs(20);
            window.state().finish_saving();
        }
        assert_eq!(window.saved_value("github"), None);
    }
}

#[test]
fn closing_the_window_locks_the_vault() {
    let mut window = Window::unlocked();
    window.click("github");
    window.click("copy");
    assert_eq!(window.runtime.request_close(), CloseResponse::Close);
    assert!(window.state().open().is_none());
    assert!(window.clipboard_is_empty());
}

#[test]
fn sleep_screen_lock_and_another_session_lock_the_vault() {
    for event in [
        PowerEvent::WillSleep,
        PowerEvent::ScreenLocked,
        PowerEvent::SessionInactive,
    ] {
        let mut window = Window::unlocked();
        window.click("github");
        window.click("copy");
        window.power(event);
        assert!(window.state().open().is_none(), "{event:?}");
        assert!(window.clipboard_is_empty(), "{event:?}");
    }

    // Waking up locks only if enough time went by.
    let mut window = Window::unlocked();
    window.power(PowerEvent::DidWake { user: true });
    assert!(window.state().open().is_some());
    window.activity.set(ago(0, 6 * 60));
    window.power(PowerEvent::DidWake { user: true });
    assert!(window.state().open().is_none());
}

#[test]
fn returning_to_the_window_shows_changes_made_elsewhere() {
    let mut window = Window::unlocked();
    window.runtime.window_focus(false);
    window.change_outside(|v| v.insert_entry(entry("cli", "x", &[])));
    window.settle();
    assert!(!window.visible().contains(&"cli".into()));
    window.runtime.window_focus(true);
    window.settle();
    assert!(window.visible().contains(&"cli".into()));
}

#[test]
fn an_idle_app_wakes_itself_to_lock() {
    let seconds = Duration::from_secs;
    let mut window = Window::unlocked();
    // Often enough to notice a sleep nobody announced.
    assert_eq!(window.next_wake(), seconds(60));
    window.activity.set(ago(4 * 60 + 50, 4 * 60 + 50));
    let wake = window.next_wake();
    assert!(wake > seconds(5) && wake <= seconds(10), "{wake:?}");
    window.activity.touch();
    window.click("github");
    window.click("copy");
    assert!(window.next_wake() <= seconds(1));

    // Waking up is enough to lock it.
    window.activity.set(ago(5 * 60, 5 * 60));
    window.runtime.frame(1.0 / 60.0);
    assert!(window.state().open().is_none());

    // A typed password is discarded in time too.
    window.activity.touch();
    window.type_into("password", PASSWORD);
    assert!(window.next_wake() <= seconds(5 * 60));
}

#[test]
fn a_save_that_fails_after_locking_is_reported_on_the_locked_screen() {
    let mut window = Window::unlocked_threaded();
    // Losing a mere look at the vault is not worth a word.
    window.state().check_for_outside_changes(&mut Tx::at(0.0));
    window.state().lock(&mut Tx::at(0.0));
    wait_for(&mut window, State::may_close);
    assert!(window.state().notice.is_none());
    window.type_into("password", PASSWORD);
    window.runtime.click("unlock");
    wait_for(&mut window, |state| state.open().is_some());

    window.click("github");
    window.click("delete");
    window.change_outside(|v| v.insert_entry(entry("cli", "x", &[])));
    window.state().delete_entry(&mut Tx::at(0.0));
    window.state().lock(&mut Tx::at(0.0));
    wait_for(&mut window, |state| state.notice.is_some());
    // The screen locking on top of that must not hide it.
    window.state().lock(&mut Tx::at(0.0));
    window.settle();
    assert!(window.shows("password"));
    let shown = window.accessible_text();
    assert!(shown.contains("could not be saved"));
    assert!(window.notice_height() > 60.0, "cut off");
    assert!(!shown.contains("github"));
    assert!(window.saved_value("github").is_some());
}

#[test]
fn arguments_are_checked() {
    let parse = |arguments: &[&str]| parse(arguments.iter().map(ToString::to_string));
    let Ok(Some(Arguments { config, .. })) = parse(&["--config", "a.toml"]) else {
        panic!()
    };
    assert_eq!(config, Some(PathBuf::from("a.toml")));
    assert!(parse(&["--config"]).is_err());
    assert!(parse(&["--inspect"]).is_err());
}

#[test]
fn arrow_keys_move_through_the_entry_list() {
    let mut window = Window::unlocked();
    let keys = window.visible();
    window.click(&keys[0]);
    window.press(Key::Down);
    let selected = |window: &mut Window| window.state().open().unwrap().selected.clone();
    assert_eq!(selected(&mut window), Some(keys[1].clone()));
    window.press(Key::Up);
    assert_eq!(selected(&mut window), Some(keys[0].clone()));
    // Moving on hides a value that was being shown.
    window.click("reveal");
    window.click(&keys[0]);
    window.press(Key::Down);
    assert!(window.state().open().unwrap().revealed_until.is_none());
}

/// A QR code for `SETUP_KEY`.
const SETUP_PICTURE: &[u8] = include_bytes!("../../tests/fixtures/setup-code.png");

impl Window {
    /// The entry form of "github", asking for a setup key.
    fn entering_a_key(mut self) -> Self {
        self.runtime.click("github");
        self.settle();
        self.click("edit");
        self.click("otp-setup");
        self
    }

    fn picture(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.directory.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn drop_on_form(&mut self, paths: Vec<PathBuf>) {
        let ([x, y, width, height], _) = self.runtime.presented("otp-entry").unwrap();
        let middle = (x + width / 2.0, y + height / 2.0);
        self.runtime.drop_files(paths, Some(middle));
        self.settle();
    }

    fn copy_picture(&self) {
        let image = clipboard::ClipboardImage::from_png(SETUP_PICTURE).unwrap();
        self.clipboard
            .set_content(rune::ClipboardContent::default().with_image(image));
    }

    fn assert_scanned_and_save(&mut self) {
        assert_eq!(self.form_error(), "");
        assert!(self.shows("otp-preview") && !self.shows("otp-key"));
        assert!(!self.accessible_text().contains(SETUP_KEY));
        self.click("confirm");
        assert_eq!(self.saved_otp(Some(PASSWORD)), Some(otp(SETUP_KEY)));
    }
}

#[test]
fn a_setup_key_is_read_from_a_chosen_picture() {
    let mut window = Window::unlocked().entering_a_key();
    window.click("otp-picture");
    let (_, options) = window.runtime.file_dialog().unwrap();
    assert!(!options.add_to_recent);
    window.runtime.resolve_file_dialog(None).unwrap();
    window.settle();
    assert!(window.shows("otp-key"));

    window.click("otp-picture");
    let picture = window.picture("code.png", SETUP_PICTURE);
    window.runtime.resolve_file_dialog(Some(picture)).unwrap();
    window.settle();
    window.assert_scanned_and_save();
}

#[test]
fn a_picture_chosen_too_late_is_ignored() {
    let mut window = Window::unlocked().entering_a_key();
    window.click("otp-picture");
    window.state().close_dialog();
    window.settle();
    window.click("wifi");
    window.click("edit");
    window.click("otp-setup");
    let picture = window.picture("code.png", SETUP_PICTURE);
    window.runtime.resolve_file_dialog(Some(picture)).unwrap();
    window.settle();
    assert!(window.shows("otp-key") && !window.shows("otp-preview"));
}

#[test]
fn a_setup_key_is_read_from_a_dropped_picture() {
    let mut window = Window::unlocked().entering_a_key();
    let junk = window.picture("junk.png", b"not a picture");
    window.drop_on_form(vec![junk.clone()]);
    assert!(window.form_error().contains("not a PNG"));
    let picture = window.picture("code.png", SETUP_PICTURE);
    window.drop_on_form(vec![junk, picture.clone()]);
    assert!(window.form_error().contains("one picture"));
    window.drop_on_form(vec![picture]);
    window.assert_scanned_and_save();
}

#[test]
fn a_setup_key_is_read_from_a_copied_picture() {
    let mut window = Window::unlocked().entering_a_key();
    window.clipboard.set_text("just text");
    window.click("otp-paste");
    assert!(window.form_error().contains("no picture"));
    window.copy_picture();
    window.click("otp-paste");
    window.assert_scanned_and_save();

    // Pasting it into the field works as well, and so does a file copied in a file manager.
    let mut window = Window::unlocked().entering_a_key();
    window.copy_picture();
    window.click("otp-key");
    window.press(Key::Command('v'));
    window.assert_scanned_and_save();

    let mut window = Window::unlocked().entering_a_key();
    let picture = window.picture("code.png", SETUP_PICTURE);
    window
        .clipboard
        .set_content(rune::ClipboardContent::default().with_files([picture]));
    window.click("otp-paste");
    window.assert_scanned_and_save();
}

#[test]
fn a_scanned_key_can_be_taken_back() {
    let mut window = Window::unlocked().entering_a_key();
    window.copy_picture();
    window.click("otp-paste");
    window.click("otp-again");
    assert!(window.shows("otp-key") && !window.shows("otp-preview"));
    window.click("otp-paste");
    window.click("otp-cancel");
    window.click("confirm");
    assert_eq!(window.saved_otp(Some(PASSWORD)), None);
}

/// Cameras that send what the test tells them to.
#[derive(Clone, Default)]
struct FakeCamera {
    on_event: Arc<Mutex<Option<OnScanEvent>>>,
    /// The one that is on.
    on: Arc<Mutex<Option<String>>>,
}

struct TurnsOff(FakeCamera, String);

impl Drop for TurnsOff {
    fn drop(&mut self) {
        // Another one may have been turned on since.
        self.0.on.lock().unwrap().take_if(|on| *on == self.1);
    }
}

impl FakeCamera {
    fn cameras(&self, names: &'static [&str]) -> Cameras {
        let fake = self.clone();
        Cameras {
            list: Box::new(|| {
                let camera = |name: &&str| CameraInfo {
                    id: name.to_string(),
                    name: name.to_string(),
                };
                names.iter().map(camera).collect()
            }),
            start: Box::new(move |id, on_event| {
                *fake.on_event.lock().unwrap() = Some(on_event);
                *fake.on.lock().unwrap() = Some(id.clone());
                Ok(Box::new(TurnsOff(fake.clone(), id)))
            }),
        }
    }

    fn send(&self, event: ScanEvent) {
        self.on_event.lock().unwrap().as_mut().unwrap()(event);
    }

    fn is_on(&self) -> bool {
        self.on.lock().unwrap().is_some()
    }
}

fn scanning(names: &'static [&str]) -> (Window, FakeCamera) {
    let fake = FakeCamera::default();
    // Events come from another thread, as in the real app.
    let mut window = Window::unlocked_threaded();
    window.state().set_cameras(fake.cameras(names));
    let mut window = window.entering_a_key();
    window.click("otp-camera");
    (window, fake)
}

fn frame() -> ScanEvent {
    let (width, height) = (64, 36);
    ScanEvent::Frame(Frame {
        width,
        height,
        rgb: vec![90; width * height * 3].into(),
    })
}

fn camera_problem(state: &mut State) -> Option<String> {
    let form = state.entry_form().unwrap();
    form.camera.as_ref().unwrap().problem.clone()
}

#[test]
fn a_setup_key_is_scanned_with_the_camera() {
    let (mut window, fake) = scanning(&["front"]);
    assert!(fake.is_on() && window.shows("camera"));
    assert!(!window.shows("camera-next"));
    fake.send(frame());
    wait_for(&mut window, |state| {
        let form = state.entry_form().unwrap();
        form.camera.as_ref().is_some_and(|camera| camera.started)
    });
    let form = window.state().entry_form().unwrap();
    assert_eq!(form.camera.as_ref().unwrap().pixels.size(), (640, 360));

    // Saving now would forget the codes.
    window.state().save_entry(&mut Tx::at(0.0));
    assert!(window.shows("camera"));

    fake.send(ScanEvent::Rejected(QrError::OtherCode));
    wait_for(&mut window, |state| camera_problem(state).is_some());
    assert!(fake.is_on());

    // The picture stays for a moment, with a word on what happened.
    let camera = fake.clone();
    let scan = std::thread::spawn(move || camera.send(ScanEvent::Found(otp(SETUP_KEY))));
    wait_for(&mut window, |state| {
        let form = state.entry_form().unwrap();
        form.camera.as_ref().is_some_and(|camera| camera.found)
    });
    window.settle();
    assert!(window.shows("camera") && window.accessible_text().contains("Found the QR code."));
    wait_for(&mut window, |state| {
        state.entry_form().unwrap().otp_scanned.is_some()
    });
    scan.join().unwrap();
    assert!(!fake.is_on());
    window.settle();
    assert!(window.shows("otp-preview") && !window.shows("camera"));
    window.runtime.click("confirm");
    wait_for(&mut window, |state| state.open().unwrap().dialog.is_none());
    assert_eq!(window.saved_otp(Some(PASSWORD)), Some(otp(SETUP_KEY)));
}

#[test]
fn the_camera_goes_off_with_whatever_showed_it() {
    let ways: [fn(&mut Window); 4] = [
        |window| window.click("camera-stop"),
        |window| window.click("cancel"),
        |window| window.power(PowerEvent::ScreenLocked),
        |window| window.press(Key::Command('l')),
    ];
    for turn_off in ways {
        let (mut window, fake) = scanning(&["front"]);
        assert!(fake.is_on());
        turn_off(&mut window);
        assert!(!fake.is_on());
        // What it still had to say comes too late.
        fake.send(ScanEvent::Found(otp(SETUP_KEY)));
        window.settle();
        if let Some(form) = window.state().entry_form() {
            assert!(form.otp_scanned.is_none());
        }
    }
}

#[test]
fn another_camera_can_be_used() {
    let (mut window, fake) = scanning(&["front", "back"]);
    for expected in ["back", "front"] {
        window.click("camera-next");
        assert_eq!(fake.on.lock().unwrap().as_deref(), Some(expected));
    }
}

#[test]
fn a_missing_or_failing_camera_leaves_the_other_ways() {
    let (mut window, _) = scanning(&[]);
    assert!(window.form_error().contains("No camera"));
    assert!(window.shows("otp-key"));

    for (error, message) in [
        (CameraError::Busy, "Another program"),
        (CameraError::Denied, "does not allow access"),
    ] {
        let (mut window, fake) = scanning(&["front"]);
        fake.send(ScanEvent::Failed(error));
        wait_for(&mut window, |state| {
            state.entry_form().unwrap().camera.is_none()
        });
        assert!(!fake.is_on() && window.form_error().contains(message));
        window.settle();
        assert!(window.shows("otp-key") && window.shows("otp-picture"));
    }
}
