//! What the app knows and what it does. Nothing here draws; see `view`.
//!
//! Opening and saving an encrypted vault derives a key, which is slow on purpose, so that
//! work runs on another thread and its result comes back through [`State::run`]. Locking
//! starts a new epoch, and results from an earlier epoch are dropped, so a save that
//! finishes late can never bring a locked vault back on screen.

use crate::settings::Settings;
use keyrex::backup::plaintext_recovery_copies;
use keyrex::camera::{self, CameraInfo, Frame, ScanEvent};
use keyrex::config::{Config, ConfigError, UnencryptedOtp};
use keyrex::crypto::{CryptoError, UnlockThrottle, validate_password_strength};
use keyrex::generator::PasswordRecipe;
use keyrex::otp::{Otp, OtpError};
use keyrex::qr::{self, QrError};
use keyrex::unlocked::{UnlockedVault, VaultStatus};
use keyrex::vault::{Entry, Vault, VaultError};
use rune::edit::SecretInput;
use rune::{
    AppHandle, ClipboardContent, FileDialogOptions, Key, KeyEvent, Pixels, SecretCopy, SecretState,
    TextEdit, Tx, WakeKey,
};
use secrecy::{ExposeSecret, SecretString};
use std::any::Any;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a revealed value stays on screen.
pub const REVEAL_FOR: Duration = Duration::from_secs(30);
const NOTICE_FOR: Duration = Duration::from_secs(6);
const TICK: WakeKey = WakeKey::new(1);
/// Only true once the latest version really is loaded.
const CHANGED_OUTSIDE: &str = "Another program changed the vault, so nothing was saved. The latest version is now loaded. Check your change and save it again.";
const ENTRY_CHANGED_OUTSIDE: &str = "Another program changed this entry, so nothing was saved. What you had not changed yourself now shows the latest version. Check it and save again.";
const UNENCRYPTED_OTP_REFUSED: &str = "This vault is not encrypted, and your preferences do not allow two-factor keys in it. Encrypt the vault first.";
pub const NOT_SAVED: &str =
    "The last change could not be saved. Open the vault again to see what it contains.";
/// Longer than any save should take, but not so long that it holds up a shutdown for good.
const FINISH_SAVING: Duration = Duration::from_secs(10);
/// Timers stand still while the computer sleeps, so an open vault looks at the time this often.
const CHECK_CLOCK: Duration = Duration::from_secs(60);

/// A point in time on two clocks. On Linux and macOS the steady one stops while the computer
/// sleeps, and the user or the network can turn the other one back.
#[derive(Clone, Copy)]
pub struct Moment {
    pub steady: Instant,
    pub wall: SystemTime,
}

impl Moment {
    pub fn now() -> Self {
        Self {
            steady: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// The longer of what the two clocks say, so that neither flaw keeps a secret around.
    fn since(self, earlier: Self) -> Duration {
        let wall = self.wall.duration_since(earlier.wall).unwrap_or_default();
        self.steady
            .saturating_duration_since(earlier.steady)
            .max(wall)
    }
}

/// When a secret has to be hidden or cleared.
#[derive(Clone, Copy)]
pub struct Deadline {
    pub from: Moment,
    pub after: Duration,
}

impl Deadline {
    fn after(after: Duration) -> Self {
        Self {
            from: Moment::now(),
            after,
        }
    }

    pub fn left(&self, now: Moment) -> Duration {
        self.after.saturating_sub(now.since(self.from))
    }
}

/// Finds the vault file. Asked again after a failure, as the configuration may be repaired by then.
pub type FindVault = Box<dyn Fn() -> Result<PathBuf, ConfigError>>;

/// Hears from a running camera, on the camera's own thread.
pub type OnScanEvent = Box<dyn FnMut(ScanEvent) + Send>;

/// Keeps a camera on until it is dropped.
pub type Running = Box<dyn Any>;
type StartCamera = dyn Fn(String, OnScanEvent) -> std::io::Result<Running>;

/// How to reach the computer's cameras. Tests and rendered scenes have none, so they can never
/// turn on a real one.
pub struct Cameras {
    pub list: Box<dyn Fn() -> Vec<CameraInfo>>,
    /// Turns on the camera with this id.
    pub start: Box<StartCamera>,
}

impl Default for Cameras {
    fn default() -> Self {
        Self {
            list: Box::new(Vec::new),
            start: Box::new(|_, _| Err(std::io::ErrorKind::Unsupported.into())),
        }
    }
}

impl Cameras {
    pub fn real() -> Self {
        Self {
            list: Box::new(camera::list),
            start: Box::new(|id, on_event| Ok(Box::new(camera::start(Some(id), on_event)?))),
        }
    }
}

/// The picture is shown smaller than this, so more pixels would only cost time.
const CAMERA_VIEW: (usize, usize) = (640, 480);
/// How long the picture stays after the code was found: enough to notice.
const FOUND_FOR: Duration = Duration::from_millis(600);
pub const PICTURE_TYPES: [&str; 6] = ["png", "jpg", "jpeg", "webp", "bmp", "gif"];

/// A camera looking for a QR code. Dropping this turns it off.
pub struct CameraView {
    /// Tells its events from those of a camera that was turned off already.
    id: u64,
    pub pixels: Pixels,
    /// Whether there is a picture yet.
    pub started: bool,
    /// Whether it has read the code, which is shown for a moment.
    pub found: bool,
    /// Why the last code it saw cannot be used.
    pub problem: Option<String>,
    cameras: Vec<CameraInfo>,
    current: usize,
    _running: Running,
}

impl CameraView {
    pub fn has_alternative(&self) -> bool {
        self.cameras.len() > 1
    }
}

/// A setup key read from a QR code. It is not shown, only the code it makes.
pub struct Scanned {
    pub otp: Otp,
    /// It came from a picture, which the user should delete.
    pub from_picture: bool,
}

/// When the user last touched the window.
#[derive(Clone)]
pub struct Activity {
    last: Rc<Cell<Moment>>,
    /// The longest pause since the last check. Without it, the first touch after the computer
    /// slept would hide how long it slept.
    pause: Rc<Cell<Duration>>,
}

impl Default for Activity {
    fn default() -> Self {
        Self {
            last: Rc::new(Cell::new(Moment::now())),
            pause: Rc::default(),
        }
    }
}

impl Activity {
    pub fn touch(&self) {
        let now = Moment::now();
        self.pause.set(self.pause.get().max(self.idle(now)));
        self.last.set(now);
    }

    fn idle(&self, now: Moment) -> Duration {
        now.since(self.last.get())
    }

    /// The longest time without a touch since this was last asked.
    fn take_pause(&self, now: Moment) -> Duration {
        self.pause.take().max(self.idle(now))
    }

    #[cfg(test)]
    pub fn set(&self, at: Moment) {
        self.last.set(at);
    }
}

pub enum Screen {
    /// The vault cannot be located or read at all.
    Failed(String),
    Create(Box<CreateForm>),
    /// An encrypted vault waiting for its password.
    Unlock(Box<UnlockForm>),
    /// An unencrypted vault that was locked: hidden, but one press opens it.
    Closed,
    Open(Box<OpenVault>),
}

#[derive(Default)]
pub struct CreateForm {
    pub password: SecretInput,
    pub confirm: SecretInput,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct UnlockForm {
    pub password: SecretInput,
    pub error: Option<String>,
}

pub struct OpenVault {
    pub vault: Arc<UnlockedVault>,
    pub search: TextEdit,
    pub tag: Option<String>,
    /// Keys that match the search and tag, in display order.
    pub visible: Vec<String>,
    /// Every tag and how many entries carry it.
    pub tags: Vec<(String, usize)>,
    pub selected: Option<String>,
    pub revealed_until: Option<Deadline>,
    pub dialog: Option<Dialog>,
}

pub enum Dialog {
    Entry(Box<EntryForm>),
    Delete(Box<DeleteForm>),
    Tag(Box<TagForm>),
    Password(Box<PasswordForm>),
    Preferences,
    /// Unencrypted copies still on disk after the vault was encrypted.
    Leftovers(Vec<PathBuf>),
}

/// What another program did to the entry in the form that saving would undo.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Conflict {
    /// It changed the value, and so did the user.
    Value,
    /// It deleted the entry, or gave it another key.
    Gone,
}

pub struct EntryForm {
    /// The entry being edited as the vault holds it, or `None` for a new entry.
    pub original: Option<Entry>,
    /// Saving waits until the user has decided about this.
    pub conflict: Option<Conflict>,
    pub key: TextEdit,
    pub value: SecretInput,
    pub tags: BTreeSet<String>,
    pub new_tag: TextEdit,
    /// The two-factor codes the entry will have, unless a new setup key is typed.
    pub otp: Option<Otp>,
    /// A new setup key or link. One that is already saved is never shown again.
    pub otp_input: SecretInput,
    pub otp_open: bool,
    /// Takes the place of `otp_input`.
    pub otp_scanned: Option<Scanned>,
    pub camera: Option<CameraView>,
    /// Another program changed the codes, and so did the user. Saving waits for a decision.
    pub otp_conflict: bool,
    /// Asking whether the setup key may be stored unencrypted. Saving waits for the answer.
    pub otp_question: bool,
    otp_unencrypted_accepted: bool,
    pub recipe: PasswordRecipe,
    pub generator_open: bool,
    pub error: Option<String>,
}

pub struct DeleteForm {
    /// The entry as it was when the user was asked.
    pub entry: Entry,
    /// Another program changed it since, so the question has to be answered again.
    pub changed: bool,
    pub error: Option<String>,
}

pub struct TagForm {
    pub tag: String,
    pub name: TextEdit,
    /// The entries that carried the tag when the user was last asked.
    pub entries: BTreeSet<String>,
    /// Another program gave the tag to more entries. Removing it would undo that.
    pub spread: bool,
    pub error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PasswordTask {
    Change,
    Encrypt,
    Remove,
}

pub struct PasswordForm {
    pub task: PasswordTask,
    pub current: SecretInput,
    pub new: SecretInput,
    pub confirm: SecretInput,
    pub error: Option<String>,
}

pub struct Notice {
    pub text: String,
    pub is_error: bool,
    /// `None` keeps it until the vault is opened or the user closes it.
    until: Option<Instant>,
}

pub struct Copied {
    pub key: String,
    /// The entry's two-factor code rather than its value.
    pub is_code: bool,
    pub until: Deadline,
    copy: SecretCopy,
}

/// Why the unencrypted-vault card is showing. It stays while any of these holds, so the
/// pointer can travel from the label to the card's buttons.
#[derive(Default)]
pub struct WarningCard {
    pub over_label: bool,
    pub over_card: bool,
    pub focused: bool,
    pub pressed: bool,
}

impl WarningCard {
    pub fn is_open(&self) -> bool {
        self.over_label || self.over_card || self.focused || self.pressed
    }
}

pub struct State {
    pub path: PathBuf,
    pub settings: Settings,
    pub screen: Screen,
    pub throttle: UnlockThrottle,
    /// What the app is waiting for. Actions that change the vault are off meanwhile.
    pub busy: Option<&'static str>,
    pub notice: Option<Notice>,
    pub copied: Option<Copied>,
    /// "Dismiss" on the unencrypted-vault warning, until the app is restarted.
    pub warning_dismissed: bool,
    pub warning: WarningCard,
    find_vault: FindVault,
    settings_path: Option<PathBuf>,
    /// keyrex's own configuration, shared with the CLI.
    config_file: Option<PathBuf>,
    /// What that configuration says, as last read.
    pub unencrypted_otp: UnencryptedOtp,
    activity: Activity,
    handle: Option<AppHandle<State>>,
    cameras: Cameras,
    /// How many times a camera was turned on.
    scans: u64,
    /// The countdowns as last drawn, so the screen is redrawn once a second, not per frame.
    /// The last one is the clock itself, while a two-factor code that depends on it is shown.
    countdowns: [u64; 3],
    epoch: u64,
    /// Vault writes in flight, counted across locks so closing can wait for them.
    writes: usize,
    close_when_saved: bool,
    /// Every running save holds a clone, so quitting can wait without the event loop.
    saving: Arc<()>,
    /// How long quitting waits for them.
    pub finish_saving_within: Duration,
}

/// What background work does to the vault file, which decides what is lost if it goes wrong.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    /// Reads the vault again after a refused write. That change is lost already, and the user
    /// learns why only from the outcome.
    Recheck,
}

/// A countdown as shown: whole seconds, never "0 s" while time is left.
pub fn seconds(left: Duration) -> u64 {
    left.as_millis().div_ceil(1000) as u64
}

fn secret(input: &SecretInput) -> SecretString {
    input.expose_secret(|text| SecretString::from(text))
}

/// Typed passwords are wiped as soon as they are read, whatever happens next.
fn take(input: &mut SecretInput) -> SecretString {
    let taken = secret(input);
    input.clear_and_hide();
    taken
}

/// Both fields hold the same acceptable password.
fn check_new_password(new: &SecretInput, confirm: &SecretInput) -> Result<(), String> {
    new.expose_secret(validate_password_strength)
        .map_err(|error| describe(&error.into()))?;
    if new.ct_eq(confirm) {
        Ok(())
    } else {
        Err("The passwords do not match.".into())
    }
}

fn is_wrong_password(error: &VaultError) -> bool {
    matches!(
        error,
        VaultError::EncryptionError(CryptoError::DecryptionFailed)
    )
}

pub fn describe(error: &VaultError) -> String {
    match error {
        VaultError::EncryptionError(CryptoError::DecryptionFailed) => {
            "Wrong password, or the vault file is damaged.".into()
        }
        VaultError::EncryptionError(CryptoError::WeakPassword(reason)) => format!("{reason}."),
        VaultError::InvalidInput(reason) => format!("{reason}."),
        VaultError::ConcurrentModification => {
            "Another program changed the vault, so nothing was saved.".into()
        }
        VaultError::NotFound => {
            "The vault file is missing. It may have been moved or deleted.".into()
        }
        other => format!("{other}."),
    }
}

impl OpenVault {
    fn new(vault: UnlockedVault) -> Self {
        let mut open = Self {
            vault: Arc::new(vault),
            search: TextEdit::default(),
            tag: None,
            visible: Vec::new(),
            tags: Vec::new(),
            selected: None,
            revealed_until: None,
            dialog: None,
        };
        open.refresh();
        open
    }

    fn replace(&mut self, vault: UnlockedVault) {
        self.vault = Arc::new(vault);
        self.refresh();
    }

    pub fn entries(&self) -> &HashMap<String, Entry> {
        &self.vault.vault().entries
    }

    pub fn selected_entry(&self) -> Option<&Entry> {
        self.entries().get(self.selected.as_deref()?)
    }

    /// Recompute the list and tags. Values are never searched: a match would tell anyone
    /// looking at the screen part of a value.
    pub fn refresh(&mut self) {
        let mut tags: BTreeMap<&str, usize> = BTreeMap::new();
        for entry in self.entries().values() {
            for tag in &entry.tags {
                *tags.entry(tag).or_default() += 1;
            }
        }
        let tags: Vec<_> = tags
            .into_iter()
            .map(|(tag, n)| (tag.to_owned(), n))
            .collect();
        if let Some(tag) = &self.tag
            && !tags.iter().any(|(name, _)| name == tag)
        {
            self.tag = None;
        }

        let query = self.search.text.trim().to_lowercase();
        let mut visible: Vec<String> = self
            .entries()
            .values()
            .filter(|entry| self.tag.as_ref().is_none_or(|tag| entry.tags.contains(tag)))
            .filter(|entry| {
                entry.key.to_lowercase().contains(&query)
                    || entry
                        .tags
                        .iter()
                        .any(|tag| tag.to_lowercase().contains(&query))
            })
            .map(|entry| entry.key.clone())
            .collect();
        visible.sort_by_cached_key(|key| (key.to_lowercase(), key.clone()));

        self.tags = tags;
        self.visible = visible;
        if self
            .selected
            .as_ref()
            .is_some_and(|key| !self.visible.contains(key))
        {
            self.select(None);
        }
    }

    fn select(&mut self, key: Option<String>) {
        if self.selected != key {
            self.revealed_until = None;
            self.selected = key;
        }
    }
}

impl EntryForm {
    fn new(entry: Option<&Entry>) -> Self {
        Self {
            original: entry.cloned(),
            conflict: None,
            key: TextEdit::new(entry.map_or("", |entry| &entry.key)),
            value: entry
                .map_or_else(SecretInput::empty, |entry| {
                    SecretInput::new(entry.value.as_str())
                })
                .multiline(),
            tags: entry.map(|entry| entry.tags.clone()).unwrap_or_default(),
            new_tag: TextEdit::default(),
            otp: entry.and_then(|entry| entry.otp.clone()),
            otp_input: SecretInput::empty(),
            otp_open: false,
            otp_scanned: None,
            camera: None,
            otp_conflict: false,
            otp_question: false,
            otp_unencrypted_accepted: false,
            recipe: PasswordRecipe::default(),
            generator_open: false,
            error: None,
        }
    }

    pub fn add_tag(&mut self) {
        let tag = self.new_tag.text.trim().to_owned();
        if !tag.is_empty() {
            self.tags.insert(tag);
            self.new_tag = TextEdit::default();
        }
    }

    fn entry_key(&self) -> &str {
        // Stray spaces around a name are nearly always a paste accident, but a name that
        // already has them must not change just because the entry was opened.
        match &self.original {
            Some(original) if original.key == self.key.text => &self.key.text,
            _ => self.key.text.trim(),
        }
    }

    /// The codes the entry gets if it is saved now.
    pub fn chosen_otp(&self) -> Result<Option<Otp>, OtpError> {
        if let Some(scanned) = &self.otp_scanned {
            Ok(Some(scanned.otp.clone()))
        } else if self.otp_input.is_empty() {
            Ok(self.otp.clone())
        } else {
            self.otp_input.expose_secret(Otp::parse).map(Some)
        }
    }

    /// Forget a setup key that was entered but not saved, and turn the camera off.
    fn clear_otp_input(&mut self) {
        self.otp_input.clear_and_hide();
        self.otp_scanned = None;
        self.camera = None;
    }

    /// Start over with entering a setup key.
    pub fn open_otp(&mut self) {
        self.clear_otp_input();
        self.otp_open = true;
        self.otp_question = false;
        self.error = None;
    }

    /// Stop entering a setup key and use `otp` instead.
    pub fn set_otp(&mut self, otp: Option<Otp>) {
        self.otp = otp;
        self.clear_otp_input();
        self.otp_open = false;
        self.otp_question = false;
    }

    /// Whether saving has to wait for an answer.
    pub fn is_blocked(&self) -> bool {
        self.conflict.is_some()
            || self.otp_conflict
            || self.otp_question
            // Saving now would leave out the codes the user is about to add.
            || self.camera.is_some()
    }

    fn entry(&self, otp: Option<Otp>) -> Entry {
        Entry {
            key: self.entry_key().to_owned(),
            value: self.value.expose_secret(str::to_owned),
            tags: self.tags.clone(),
            otp,
        }
    }

    /// Catch up after another program changed the vault: show its version of what the user has
    /// not touched, and ask about what both changed.
    fn catch_up(&mut self, entries: &HashMap<String, Entry>) {
        if let Some(old) = &self.original {
            let Some(new) = entries.get(&old.key) else {
                self.conflict = Some(Conflict::Gone);
                self.error = None;
                return;
            };
            if new != old {
                // Each tag was added or removed by one side or by both, so none can conflict.
                self.tags
                    .retain(|tag| new.tags.contains(tag) || !old.tags.contains(tag));
                self.tags.extend(new.tags.difference(&old.tags).cloned());

                let shows = |entry: &Entry| self.value.expose_secret(|value| value == entry.value);
                self.error = Some(ENTRY_CHANGED_OUTSIDE.into());
                if new.value != old.value && !shows(new) {
                    if shows(old) {
                        self.value.replace_str(&new.value);
                    } else {
                        self.conflict = Some(Conflict::Value);
                        self.error = None;
                    }
                }
                if new.otp != old.otp {
                    let mine = self.chosen_otp();
                    if mine.as_ref() == Ok(&old.otp) || mine.as_ref() == Ok(&new.otp) {
                        let otp = new.otp.clone();
                        // Not `set_otp`: `old` still borrows the form.
                        self.otp = otp;
                        self.otp_input.clear_and_hide();
                        self.otp_scanned = None;
                        self.camera = None;
                        self.otp_open = false;
                    } else {
                        self.otp_conflict = true;
                        self.error = None;
                    }
                }
                self.original = Some(new.clone());
            }
        }
        let key = self.entry_key();
        if self.original.as_ref().is_none_or(|entry| entry.key != key) && entries.contains_key(key)
        {
            self.error = Some(format!(
                "Another program added \"{key}\", so nothing was saved. Choose another key."
            ));
        }
    }
}

fn tagged(entries: &HashMap<String, Entry>, tag: &str) -> BTreeSet<String> {
    let tagged = entries.values().filter(|entry| entry.tags.contains(tag));
    tagged.map(|entry| entry.key.clone()).collect()
}

impl TagForm {
    /// Renaming keeps what another program tagged; only removing the tag would undo it.
    fn catch_up(&mut self, entries: &HashMap<String, Entry>) {
        let tagged = tagged(entries, &self.tag);
        if !tagged.is_subset(&self.entries) {
            self.spread = true;
            self.error = None;
        }
        self.entries = tagged;
    }
}

impl PasswordForm {
    fn new(task: PasswordTask) -> Self {
        Self {
            task,
            current: SecretInput::empty(),
            new: SecretInput::empty(),
            confirm: SecretInput::empty(),
            error: None,
        }
    }
}

// Starting, opening, and locking.
impl State {
    pub fn start(
        find_vault: FindVault,
        settings_path: Option<PathBuf>,
        activity: Activity,
        handle: Option<AppHandle<State>>,
    ) -> Self {
        let mut state = Self {
            path: PathBuf::new(),
            settings: Settings::default(),
            screen: Screen::Closed,
            throttle: UnlockThrottle::default(),
            busy: None,
            notice: None,
            copied: None,
            warning_dismissed: false,
            warning: WarningCard::default(),
            find_vault,
            settings_path,
            config_file: None,
            unencrypted_otp: UnencryptedOtp::default(),
            activity,
            handle,
            cameras: Cameras::default(),
            scans: 0,
            countdowns: [0; 3],
            epoch: 0,
            writes: 0,
            close_when_saved: false,
            saving: Arc::default(),
            finish_saving_within: FINISH_SAVING,
        };
        if let Some(path) = &state.settings_path {
            match Settings::load(path) {
                Ok(settings) => state.settings = settings,
                Err(error) => {
                    state.warn(format!(
                        "Preferences could not be read, using the defaults: {error}"
                    ));
                }
            }
        }
        match (state.find_vault)() {
            Ok(path) => {
                state.path = path;
                state.screen = state.locked_screen();
                if matches!(state.screen, Screen::Closed) {
                    state.screen = match UnlockedVault::open(&state.path, None) {
                        Ok(vault) => Screen::Open(Box::new(OpenVault::new(vault))),
                        Err(error) => Screen::Failed(describe(&error)),
                    };
                }
            }
            Err(error) => state.config_failed(&error),
        }
        state
    }

    /// Read and change the settings shared with the CLI in this file.
    pub fn with_config_file(mut self, file: Option<PathBuf>) -> Self {
        if let (Some(handle), Some(path)) = (self.handle.clone(), &file)
            && Config::read(path).is_ok_and(|config| config.updates.check)
        {
            let _ = rune::task::spawn("keyrex updates", move || {
                if let Some(message) = keyrex::updates::check() {
                    handle.update(move |state, tx| {
                        if state.notice.is_none() {
                            state.inform(message, tx);
                        }
                    });
                }
            });
        }
        self.config_file = file;
        self
    }

    pub fn with_cameras(mut self, cameras: Cameras) -> Self {
        self.set_cameras(cameras);
        self
    }

    pub fn set_cameras(&mut self, cameras: Cameras) {
        self.cameras = cameras;
    }

    fn config_failed(&mut self, error: &ConfigError) {
        self.screen = Screen::Failed(format!(
            "The keyrex configuration could not be read: {error}"
        ));
    }

    fn locked_screen(&self) -> Screen {
        match VaultStatus::of(&self.path) {
            Ok(VaultStatus::Missing) => Screen::Create(Box::default()),
            Ok(VaultStatus::Encrypted) => Screen::Unlock(Box::default()),
            Ok(VaultStatus::Plaintext) => Screen::Closed,
            Err(error) => Screen::Failed(describe(&error)),
        }
    }

    /// Start over after a failure. The configuration may have been what was wrong, even if it
    /// could be read: it may have named the wrong file.
    pub fn retry(&mut self, tx: &mut Tx) {
        match (self.find_vault)() {
            Ok(path) => self.path = path,
            Err(error) => return self.config_failed(&error),
        }
        self.screen = self.locked_screen();
        self.focus_first_field(tx);
    }

    pub fn open(&self) -> Option<&OpenVault> {
        match &self.screen {
            Screen::Open(open) => Some(open),
            _ => None,
        }
    }

    pub fn open_mut(&mut self) -> Option<&mut OpenVault> {
        match &mut self.screen {
            Screen::Open(open) => Some(open),
            _ => None,
        }
    }

    pub fn create_form(&mut self) -> Option<&mut CreateForm> {
        match &mut self.screen {
            Screen::Create(form) => Some(form),
            _ => None,
        }
    }

    pub fn unlock_form(&mut self) -> Option<&mut UnlockForm> {
        match &mut self.screen {
            Screen::Unlock(form) => Some(form),
            _ => None,
        }
    }

    pub fn entry_form(&mut self) -> Option<&mut EntryForm> {
        match self.open_mut()?.dialog.as_mut()? {
            Dialog::Entry(form) => Some(form),
            _ => None,
        }
    }

    fn delete_form(&mut self) -> Option<&mut DeleteForm> {
        match self.open_mut()?.dialog.as_mut()? {
            Dialog::Delete(form) => Some(form),
            _ => None,
        }
    }

    pub fn tag_form(&mut self) -> Option<&mut TagForm> {
        match self.open_mut()?.dialog.as_mut()? {
            Dialog::Tag(form) => Some(form),
            _ => None,
        }
    }

    pub fn password_form(&mut self) -> Option<&mut PasswordForm> {
        match self.open_mut()?.dialog.as_mut()? {
            Dialog::Password(form) => Some(form),
            _ => None,
        }
    }

    fn focus_first_field(&self, tx: &mut Tx) {
        let key = match &self.screen {
            Screen::Create(_) => "new-password",
            Screen::Unlock(_) => "password",
            Screen::Closed => "open-vault",
            Screen::Open(_) => "search",
            Screen::Failed(_) => "retry",
        };
        tx.focus_when_shown(key, false);
    }

    /// Create the vault, encrypted with the typed password or, if the user chose so, not.
    pub fn create(&mut self, encrypted: bool, tx: &mut Tx) {
        if self.busy.is_some() {
            return;
        }
        let Some(form) = self.create_form() else {
            return;
        };
        let password = if encrypted {
            if let Err(message) = check_new_password(&form.password, &form.confirm) {
                form.error = Some(message);
                return;
            }
            Some(take(&mut form.password))
        } else {
            None
        };
        form.password.clear_and_hide();
        form.confirm.clear_and_hide();
        form.error = None;
        let path = self.path.clone();
        self.run(
            "Creating the vault…",
            Access::Write,
            tx,
            move || UnlockedVault::create(&path, password),
            |state, result, tx| match result {
                Ok(vault) => state.show(vault, tx),
                Err(error) => {
                    // Another keyrex may have created it first.
                    state.screen = state.locked_screen();
                    state.warn(describe(&error));
                    state.focus_first_field(tx);
                }
            },
        );
    }

    pub fn unlock(&mut self, tx: &mut Tx) {
        if self.busy.is_some() || !self.throttle.wait(Instant::now()).is_zero() {
            return;
        }
        let Some(form) = self.unlock_form() else {
            return;
        };
        if form.password.is_empty() {
            return;
        }
        let password = take(&mut form.password);
        form.error = None;
        let path = self.path.clone();
        self.run(
            "Unlocking…",
            Access::Read,
            tx,
            move || UnlockedVault::open(&path, Some(password)),
            |state, result, tx| match result {
                Ok(vault) if vault.is_encrypted() => {
                    state.throttle.reset();
                    state.show(vault, tx);
                }
                // The file was replaced since the password was asked for. Do not slip an
                // unencrypted vault in where an encrypted one is expected.
                Ok(_) => {
                    state.screen = state.locked_screen();
                    state.warn("This vault is no longer encrypted.");
                }
                Err(error) => {
                    if is_wrong_password(&error) {
                        state.throttle.record_failure(Instant::now());
                    }
                    if matches!(error, VaultError::NotFound) {
                        state.screen = state.locked_screen();
                    }
                    if let Some(form) = state.unlock_form() {
                        form.error = Some(describe(&error));
                    }
                    state.focus_first_field(tx);
                    state.schedule(tx);
                }
            },
        );
    }

    pub fn open_unencrypted(&mut self, tx: &mut Tx) {
        if self.busy.is_some() || !matches!(self.screen, Screen::Closed) {
            return;
        }
        let path = self.path.clone();
        self.run(
            "Opening…",
            Access::Read,
            tx,
            move || UnlockedVault::open(&path, None),
            |state, result, tx| match result {
                Ok(vault) => state.show(vault, tx),
                // It was encrypted, moved, or damaged since; show what is there now.
                Err(error) => {
                    state.screen = state.locked_screen();
                    if matches!(state.screen, Screen::Closed) {
                        state.screen = Screen::Failed(describe(&error));
                    }
                    state.focus_first_field(tx);
                }
            },
        );
    }

    fn show(&mut self, vault: UnlockedVault, tx: &mut Tx) {
        self.screen = Screen::Open(Box::new(OpenVault::new(vault)));
        self.activity.touch();
        // Whoever opened the vault has a message that waited for them in front of them.
        if let Some(notice) = &mut self.notice {
            notice
                .until
                .get_or_insert_with(|| Instant::now() + NOTICE_FOR * 2);
        }
        self.focus_first_field(tx);
        self.schedule(tx);
    }

    /// Forget the vault, its password, every form, and any value still on the clipboard.
    pub fn lock(&mut self, tx: &mut Tx) {
        self.epoch += 1;
        self.busy = None;
        self.notice.take_if(|notice| notice.until.is_some());
        self.copied = None;
        self.warning = WarningCard::default();
        tx.clear_secret_clipboard();
        if !matches!(self.screen, Screen::Failed(_)) {
            self.screen = self.locked_screen();
            self.focus_first_field(tx);
        }
    }
}

// Changing the vault.
impl State {
    /// Run `work` on another thread, then `done` here unless the vault was locked meanwhile.
    fn run<T: Send + 'static>(
        &mut self,
        label: &'static str,
        access: Access,
        tx: &mut Tx,
        work: impl FnOnce() -> Result<T, VaultError> + Send + 'static,
        done: impl FnOnce(&mut State, Result<T, VaultError>, &mut Tx) + Send + 'static,
    ) {
        self.busy = Some(label);
        self.writes += 1;
        let epoch = self.epoch;
        let guarded = move || {
            // A panic must not leave the window waiting forever.
            catch_unwind(AssertUnwindSafe(work))
                .unwrap_or_else(|_| Err(std::io::Error::other("unexpected internal error").into()))
        };
        let finish = move |state: &mut State, result: Result<T, VaultError>, tx: &mut Tx| {
            state.writes -= 1;
            let lost = match access {
                Access::Read => false,
                Access::Write => result.is_err(),
                Access::Recheck => true,
            };
            if lost {
                // Closing now would take the change and its error message along.
                state.close_when_saved = false;
            }
            if state.epoch == epoch {
                state.busy = None;
                done(state, result, tx);
            } else if lost {
                state.warn_until_opened(NOT_SAVED);
                state.schedule(tx);
            }
            if state.close_when_saved && state.writes == 0 {
                tx.quit();
            }
        };
        let Some(handle) = self.handle.clone() else {
            // Tests have no event loop to come back to.
            let result = guarded();
            return finish(self, result, tx);
        };
        let saving = (access == Access::Write).then(|| self.saving.clone());
        let spawned = rune::task::spawn("keyrex vault", move || {
            let result = guarded();
            drop(saving);
            handle.update(move |state, tx| finish(state, result, tx));
        });
        if let Err(error) = spawned {
            self.writes -= 1;
            self.busy = None;
            self.warn(format!("The system could not start a thread: {error}"));
        }
    }

    /// Save a change to the open vault. `done` runs once it is on disk; until then, and if
    /// it fails, the old contents and any open form stay as they were.
    fn edit(
        &mut self,
        tx: &mut Tx,
        change: impl FnOnce(&mut Vault) -> Result<(), VaultError> + Send + 'static,
        done: impl FnOnce(&mut State, &mut Tx) + Send + 'static,
    ) {
        if self.busy.is_some() {
            return;
        }
        let Some(vault) = self.open().map(|open| open.vault.clone()) else {
            return;
        };
        self.run(
            "Saving…",
            Access::Write,
            tx,
            move || vault.edit(change).map(|(vault, ())| vault),
            |state, result, tx| match result {
                Ok(vault) => {
                    if let Some(open) = state.open_mut() {
                        open.replace(vault);
                    }
                    done(state, tx);
                }
                Err(error) => state.edit_failed(error, tx),
            },
        );
    }

    fn edit_failed(&mut self, error: VaultError, tx: &mut Tx) {
        self.report(describe(&error));
        if matches!(error, VaultError::ConcurrentModification) {
            self.reload(Access::Recheck, tx);
        }
        self.schedule(tx);
    }

    /// Where the open form shows what went wrong.
    fn form_error(&mut self) -> Option<&mut Option<String>> {
        match self.open_mut()?.dialog.as_mut()? {
            Dialog::Entry(form) => Some(&mut form.error),
            Dialog::Delete(form) => Some(&mut form.error),
            Dialog::Tag(form) => Some(&mut form.error),
            Dialog::Password(form) => Some(&mut form.error),
            Dialog::Preferences | Dialog::Leftovers(_) => None,
        }
    }

    /// Say why a change failed, in the form it came from if that is still open.
    fn report(&mut self, message: String) {
        match self.form_error() {
            Some(error) => *error = Some(message),
            None => self.warn(message),
        }
    }

    /// Pick up changes the CLI or a sync tool made while the app was in the background.
    pub fn check_for_outside_changes(&mut self, tx: &mut Tx) {
        if self.busy.is_none() && self.open().is_some_and(|open| open.dialog.is_none()) {
            self.reload(Access::Read, tx);
        }
    }

    /// Compare the open form with what another program made of the vault.
    fn catch_up(&mut self, tx: &mut Tx) {
        let Some(open) = self.open_mut() else { return };
        let entries = &open.vault.vault().entries;
        match &mut open.dialog {
            Some(Dialog::Entry(form)) => form.catch_up(entries),
            Some(Dialog::Tag(form)) => form.catch_up(entries),
            Some(Dialog::Delete(form)) => match entries.get(&form.entry.key) {
                Some(entry) if *entry == form.entry => {}
                Some(entry) => {
                    form.entry = entry.clone();
                    form.changed = true;
                    form.error = None;
                    tx.focus_when_shown("cancel", false);
                }
                None => {
                    let text = format!(
                        "Another program already deleted or renamed \"{}\".",
                        form.entry.key
                    );
                    open.dialog = None;
                    self.warn(text);
                    self.schedule(tx);
                }
            },
            _ => {}
        }
    }

    /// Lock because the vault's protection changed, which also drops any open form.
    fn lock_out(&mut self, reason: &str, access: Access, tx: &mut Tx) {
        let unsaved = access == Access::Recheck || self.form_error().is_some();
        self.lock(tx);
        if unsaved {
            self.warn_until_opened(format!(
                "{reason} The change you were making was not saved."
            ));
        } else {
            self.warn(reason);
        }
        self.schedule(tx);
    }

    fn reload(&mut self, access: Access, tx: &mut Tx) {
        let Some(vault) = self.open().map(|open| open.vault.clone()) else {
            return;
        };
        let was_encrypted = vault.is_encrypted();
        self.run(
            "Checking the vault…",
            access,
            tx,
            move || vault.reload(),
            move |state, result, tx| match result {
                Ok(None) => {}
                Ok(Some(vault)) if vault.is_encrypted() == was_encrypted => {
                    if let Some(open) = state.open_mut() {
                        open.replace(vault);
                    }
                    if access == Access::Recheck {
                        state.report(CHANGED_OUTSIDE.into());
                    }
                    state.catch_up(tx);
                }
                // Carrying on would save new secrets unencrypted without the user's say.
                Ok(Some(_)) => state.lock_out(
                    "Another program removed the vault's encryption, so it was locked.",
                    access,
                    tx,
                ),
                Err(error) if is_wrong_password(&error) => state.lock_out(
                    "The vault's password was changed elsewhere. Unlock it with the new one.",
                    access,
                    tx,
                ),
                Err(VaultError::PasswordRequired) => state.lock_out(
                    "The vault was encrypted elsewhere. Unlock it with its password.",
                    access,
                    tx,
                ),
                // The contents stay on screen: they may be the only copy left.
                Err(error) => {
                    let reason = describe(&error);
                    if access == Access::Recheck {
                        state.report(format!("Nothing was saved. {reason}"));
                    } else {
                        state.warn(reason);
                    }
                    state.schedule(tx);
                }
            },
        );
    }

    pub fn save_entry(&mut self, tx: &mut Tx) {
        if self.busy.is_some() {
            return;
        }
        let Some(form) = self.entry_form() else {
            return;
        };
        if form.is_blocked() {
            return;
        }
        form.add_tag();
        form.error = None;
        let otp = match form.chosen_otp() {
            Ok(otp) => otp,
            Err(error) => {
                form.error = Some(format!("{error}."));
                return;
            }
        };
        let entry = form.entry(otp);
        if let Err(error) = entry.validate() {
            form.error = Some(describe(&error));
            return;
        }
        let had = form.original.as_ref().and_then(|entry| entry.otp.as_ref());
        let adds_otp = entry.otp.is_some() && entry.otp.as_ref() != had;
        if adds_otp && !self.may_store_otp() {
            return;
        }
        let Some(form) = self.entry_form() else {
            return;
        };
        let original = form.original.as_ref().map(|entry| entry.key.clone());
        let key = entry.key.clone();
        self.edit(
            tx,
            move |vault| match original {
                Some(original) => vault.replace_entry(&original, entry),
                None => vault.insert_entry(entry),
            },
            move |state, tx| {
                if let Some(open) = state.open_mut() {
                    open.dialog = None;
                    // A search or tag filter could otherwise hide what was just saved.
                    if !open.visible.contains(&key) {
                        open.search = TextEdit::default();
                        open.tag = None;
                        open.refresh();
                    }
                    open.revealed_until = None;
                    open.select(Some(key));
                }
                state.inform("Saved.", tx);
            },
        );
    }

    /// Whether the open form may save a new setup key in this vault. If not, the form says why
    /// or asks.
    fn may_store_otp(&mut self) -> bool {
        if self.open().is_none_or(|open| open.vault.is_encrypted()) {
            return true;
        }
        let setting = self.read_unencrypted_otp();
        let Some(form) = self.entry_form() else {
            return false;
        };
        match setting {
            Ok(UnencryptedOtp::Allow) => return true,
            Ok(UnencryptedOtp::Confirm) if form.otp_unencrypted_accepted => return true,
            Ok(UnencryptedOtp::Confirm) => form.otp_question = true,
            Ok(UnencryptedOtp::Refuse) => form.error = Some(UNENCRYPTED_OTP_REFUSED.into()),
            Err(error) => {
                form.error = Some(format!(
                    "The keyrex configuration could not be read: {error}"
                ));
            }
        }
        false
    }

    pub fn store_otp_unencrypted(&mut self, tx: &mut Tx) {
        if let Some(form) = self.entry_form() {
            form.otp_question = false;
            form.otp_unencrypted_accepted = true;
        }
        self.save_entry(tx);
    }

    /// Settle a conflict over the two-factor codes. Nothing is written before they press Save.
    pub fn settle_otp(&mut self, keep_mine: bool, tx: &mut Tx) {
        if let Some(form) = self.entry_form() {
            if !keep_mine {
                form.set_otp(form.original.as_ref().and_then(|entry| entry.otp.clone()));
            }
            form.otp_conflict = false;
            tx.focus("entry-key", false);
        }
    }

    /// Settle a conflict in the user's favor. Nothing is written before they press Save.
    pub fn keep_mine(&mut self, tx: &mut Tx) {
        if let Some(form) = self.entry_form() {
            if form.conflict.take() == Some(Conflict::Gone) {
                form.original = None;
            }
            tx.focus("entry-value", false);
        }
    }

    /// Settle a conflict over the value in the other program's favor.
    pub fn use_theirs(&mut self, tx: &mut Tx) {
        if let Some(form) = self.entry_form()
            && let Some(entry) = &form.original
        {
            form.value.replace_str(&entry.value);
            form.conflict = None;
            tx.focus("entry-value", false);
        }
    }

    pub fn delete_entry(&mut self, tx: &mut Tx) {
        let Some(form) = self.delete_form() else {
            return;
        };
        if form.changed {
            return;
        }
        let (key, name) = (form.entry.key.clone(), form.entry.key.clone());
        self.edit(
            tx,
            move |vault| match vault.remove_entry(&key) {
                Some(_) => Ok(()),
                None => Err(VaultError::InvalidInput(format!(
                    "\"{key}\" no longer exists"
                ))),
            },
            move |state, tx| {
                state.close_dialog();
                state.inform(format!("Deleted \"{name}\"."), tx);
            },
        );
    }

    /// Delete the entry although another program just changed it.
    pub fn delete_changed(&mut self, tx: &mut Tx) {
        if let Some(form) = self.delete_form() {
            form.changed = false;
        }
        self.delete_entry(tx);
    }

    pub fn rename_tag(&mut self, tx: &mut Tx) {
        let Some(form) = self.tag_form() else { return };
        let (old, new) = (form.tag.clone(), form.name.text.trim().to_owned());
        if old == new {
            return self.close_dialog();
        }
        form.error = None;
        let shown = new.clone();
        self.edit(
            tx,
            move |vault| vault.rename_tag(&old, &new).map(drop),
            move |state, tx| {
                if let Some(open) = state.open_mut() {
                    open.dialog = None;
                    open.tag = Some(shown);
                    open.refresh();
                }
                state.inform("Tag renamed.", tx);
            },
        );
    }

    /// Take a tag off every entry. The entries themselves stay.
    pub fn remove_tag(&mut self, tx: &mut Tx) {
        let Some(form) = self.tag_form() else { return };
        if form.spread {
            return;
        }
        let tag = form.tag.clone();
        self.edit(
            tx,
            move |vault| vault.remove_tag(&tag).map(drop),
            |state, tx| {
                state.close_dialog();
                state.inform("Tag removed. Its entries were kept.", tx);
            },
        );
    }

    /// Remove the tag also from the entries another program just gave it to.
    pub fn remove_spread_tag(&mut self, tx: &mut Tx) {
        if let Some(form) = self.tag_form() {
            form.spread = false;
        }
        self.remove_tag(tx);
    }

    /// Change, set, or remove the master password, as the open form says.
    pub fn save_password(&mut self, tx: &mut Tx) {
        if self.busy.is_some() {
            return;
        }
        if !self.throttle.wait(Instant::now()).is_zero() {
            return;
        }
        let Some(form) = self.password_form() else {
            return;
        };
        let task = form.task;
        if task == PasswordTask::Remove
            && self.open().is_some_and(|open| open.vault.vault().has_otp())
        {
            let refusal = match self.read_unencrypted_otp() {
                Ok(UnencryptedOtp::Refuse) => Some(
                    "The vault holds two-factor keys, and your preferences do not allow storing them unencrypted.".into(),
                ),
                Ok(_) => None,
                Err(error) => Some(format!(
                    "The keyrex configuration could not be read: {error}"
                )),
            };
            if refusal.is_some() {
                self.password_form().unwrap().error = refusal;
                return;
            }
        }
        let Some(form) = self.password_form() else {
            return;
        };
        if task != PasswordTask::Remove
            && let Err(message) = check_new_password(&form.new, &form.confirm)
        {
            form.error = Some(message);
            return;
        }
        let new = (task != PasswordTask::Remove).then(|| secret(&form.new));
        let current = (task != PasswordTask::Encrypt).then(|| take(&mut form.current));
        form.error = None;
        let Some(vault) = self.open().map(|open| open.vault.clone()) else {
            return;
        };
        self.run(
            "Saving…",
            Access::Write,
            tx,
            move || vault.set_password(current.as_ref(), new),
            move |state, result, tx| match result {
                Ok(vault) => {
                    if let Some(open) = state.open_mut() {
                        open.replace(vault);
                        open.dialog = None;
                    }
                    state.throttle.reset();
                    state.password_saved(task, tx);
                }
                Err(error) if is_wrong_password(&error) => {
                    state.throttle.record_failure(Instant::now());
                    if let Some(form) = state.password_form() {
                        form.error = Some("The current password is wrong.".into());
                    }
                    tx.focus_when_shown("current-password", false);
                    state.schedule(tx);
                }
                Err(error) => state.edit_failed(error, tx),
            },
        );
    }

    fn password_saved(&mut self, task: PasswordTask, tx: &mut Tx) {
        match task {
            PasswordTask::Change => self.inform("Master password changed.", tx),
            PasswordTask::Remove => {
                self.warning_dismissed = false;
                self.inform("The vault is no longer encrypted.", tx);
            }
            PasswordTask::Encrypt => {
                // Dismissing the warning was about this vault as it was. If encryption is
                // removed again later, that deserves a fresh warning.
                if self
                    .settings
                    .unencrypted_warning_dismissed
                    .remove(&self.path)
                {
                    self.save_settings();
                }
                let leftovers = plaintext_recovery_copies(&self.path).unwrap_or_default();
                if let Some(open) = self.open_mut()
                    && !leftovers.is_empty()
                {
                    open.dialog = Some(Dialog::Leftovers(leftovers));
                }
                self.inform("The vault is now encrypted.", tx);
            }
        }
    }
}

// Reading a setup key from a QR code.
impl State {
    /// Turn on the first camera, or the one after the camera that is on.
    pub fn scan(&mut self, tx: &mut Tx) {
        let Some(form) = self.entry_form().filter(|form| form.otp_open) else {
            return;
        };
        let next = form.camera.take().map_or(0, |camera| camera.current + 1);
        form.open_otp();
        let cameras = (self.cameras.list)();
        if cameras.is_empty() {
            return self.report("No camera was found.".into());
        }
        let current = next % cameras.len();

        self.scans += 1;
        let id = self.scans;
        let pixels = Pixels::new();
        let (handle, picture) = (self.handle.clone(), pixels.clone());
        let mut last = None;
        let on_event = Box::new(move |event| {
            // Redraws the picture alone. The rest of the window has not changed.
            let show = |small: &Frame| {
                picture.set(small.width as u32, small.height as u32, small.rgba());
            };
            if let ScanEvent::Frame(frame) = &event {
                let (width, height) = frame.fit(CAMERA_VIEW.0, CAMERA_VIEW.1);
                let mut small = frame.preview(width, height);
                small.mark(false);
                show(&small);
                if last.replace(small).is_some() {
                    return;
                }
            }
            if let (ScanEvent::Found(_), Some(small), Some(handle)) = (&event, &mut last, &handle) {
                small.mark(true);
                show(small);
                handle.update(move |state: &mut State, _| state.scan_found(id));
                // On the camera's thread, which has nothing left to do: the camera is off.
                std::thread::sleep(FOUND_FOR);
            }
            if let Some(handle) = &handle {
                handle.update(move |state: &mut State, tx| state.scan_event(id, event, tx));
            }
        });
        let running = (self.cameras.start)(cameras[current].id.clone(), on_event);
        match running {
            Ok(running) => {
                if let Some(form) = self.entry_form() {
                    form.camera = Some(CameraView {
                        id,
                        pixels,
                        started: false,
                        found: false,
                        problem: None,
                        cameras,
                        current,
                        _running: running,
                    });
                }
                tx.focus_when_shown("camera-stop", false);
            }
            Err(error) => self.report(format!("The camera could not be started: {error}.")),
        }
    }

    fn scan_found(&mut self, id: u64) {
        let camera = self.entry_form().and_then(|form| form.camera.as_mut());
        if let Some(camera) = camera.filter(|camera| camera.id == id) {
            camera.found = true;
        }
    }

    pub fn scan_event(&mut self, id: u64, event: ScanEvent, tx: &mut Tx) {
        let Some(form) = self.entry_form() else {
            return;
        };
        let Some(camera) = form.camera.as_mut().filter(|camera| camera.id == id) else {
            return;
        };
        match event {
            ScanEvent::Frame(_) => camera.started = true,
            ScanEvent::Rejected(error) => camera.problem = Some(format!("{error}.")),
            ScanEvent::Found(otp) => self.scanned(otp, false, tx),
            ScanEvent::Failed(error) => {
                form.camera = None;
                form.error = Some(format!("{error}."));
            }
        }
    }

    fn scanned(&mut self, otp: Otp, from_picture: bool, tx: &mut Tx) {
        let Some(form) = self.entry_form() else {
            return;
        };
        form.open_otp();
        form.otp_scanned = Some(Scanned { otp, from_picture });
        let next = if form.key.text.trim().is_empty() {
            "entry-key"
        } else {
            "confirm"
        };
        tx.focus_when_shown(next, false);
        self.schedule(tx);
    }

    /// The form a picture is meant for, as answers may come after it was closed.
    fn picture_target(&mut self) -> Option<(u64, Option<String>)> {
        let epoch = self.epoch;
        let form = self.entry_form().filter(|form| form.otp_open)?;
        let key = form.original.as_ref().map(|entry| entry.key.clone());
        Some((epoch, key))
    }

    pub fn choose_picture(&mut self, tx: &mut Tx) {
        let Some(target) = self.picture_target() else {
            return;
        };
        let options = FileDialogOptions {
            title: "Choose a picture of the QR code".into(),
            // It holds a secret, so it should not turn up in lists of recent files.
            add_to_recent: false,
            ..FileDialogOptions::default()
        }
        .filter("Pictures", &PICTURE_TYPES);
        tx.open_file(options, move |state: &mut State, answer, tx| {
            if state.picture_target().as_ref() != Some(&target) {
                return;
            }
            match answer {
                Ok(Some(path)) => state.read_picture(tx, move || qr::read_file(&path)),
                Ok(None) => {}
                Err(error) => state.report(format!("The file dialog could not open: {error}.")),
            }
        });
    }

    pub fn drop_pictures(&mut self, paths: &[PathBuf], tx: &mut Tx) {
        match paths {
            [path] => {
                let path = path.clone();
                self.read_picture(tx, move || qr::read_file(&path));
            }
            _ => self.report("Drop one picture at a time.".into()),
        }
    }

    pub fn paste_picture(&mut self, tx: &mut Tx) {
        let Some(target) = self.picture_target() else {
            return;
        };
        tx.read_clipboard(move |state: &mut State, content, tx| {
            if state.picture_target().as_ref() == Some(&target) && !state.paste_content(content, tx)
            {
                state.report("There is no picture on the clipboard.".into());
            }
        });
    }

    /// Whether there was a picture to read.
    pub fn paste_content(&mut self, content: &ClipboardContent, tx: &mut Tx) -> bool {
        if let Some(image) = content.image() {
            let image = image.clone();
            self.read_picture(tx, move || qr::read_bytes(image.png()));
        } else if let [path] = content.files() {
            // Copied in a file manager.
            let path = path.clone();
            self.read_picture(tx, move || qr::read_file(&path));
        } else {
            return false;
        }
        true
    }

    fn read_picture(
        &mut self,
        tx: &mut Tx,
        read: impl FnOnce() -> Result<Otp, QrError> + Send + 'static,
    ) {
        if self.busy.is_some() {
            return;
        }
        let Some(form) = self.entry_form().filter(|form| form.otp_open) else {
            return;
        };
        form.open_otp();
        self.run(
            "Reading the picture…",
            Access::Read,
            tx,
            move || Ok(read()),
            |state, result, tx| match result {
                Ok(Ok(otp)) => state.scanned(otp, true, tx),
                Ok(Err(error)) => state.report(format!("{error}.")),
                Err(error) => state.report(describe(&error)),
            },
        );
    }
}

// Looking at the vault.
impl State {
    pub fn select(&mut self, key: &str) {
        if let Some(open) = self.open_mut() {
            open.select(Some(key.to_owned()));
        }
    }

    /// Move the selection through the visible list.
    pub fn step(&mut self, down: bool) {
        let Some(open) = self.open_mut() else { return };
        let current = open
            .selected
            .as_ref()
            .and_then(|key| open.visible.iter().position(|other| other == key));
        let next = match (current, down) {
            (None, _) => 0,
            (Some(index), true) => index + 1,
            (Some(index), false) => index.saturating_sub(1),
        };
        if let Some(key) = open.visible.get(next).cloned() {
            open.select(Some(key));
        }
    }

    pub fn filter_by(&mut self, tag: Option<&str>) {
        if let Some(open) = self.open_mut() {
            open.tag = tag.map(str::to_owned);
            open.refresh();
        }
    }

    pub fn toggle_reveal(&mut self, tx: &mut Tx) {
        let Some(open) = self.open_mut() else { return };
        if open.selected.is_none() {
            return;
        }
        let reveal = open.revealed_until.is_none();
        open.revealed_until = reveal.then(|| Deadline::after(REVEAL_FOR));
        if reveal {
            self.record_access();
        }
        self.schedule(tx);
    }

    /// Copy the selected value without showing it.
    pub fn copy_selected(&mut self, tx: &mut Tx) {
        let Some(entry) = self.open().and_then(OpenVault::selected_entry) else {
            return;
        };
        if entry.value.is_empty() {
            return self.copy_code(tx);
        }
        let (key, value) = (entry.key.clone(), SecretString::from(entry.value.as_str()));
        self.copy(key, false, &value, tx);
    }

    /// Copy the selected entry's current two-factor code.
    pub fn copy_code(&mut self, tx: &mut Tx) {
        let Some(entry) = self.open().and_then(OpenVault::selected_entry) else {
            return;
        };
        let Some(otp) = &entry.otp else { return };
        let key = entry.key.clone();
        match otp.code_at(SystemTime::now()) {
            Ok(code) => {
                let code = SecretString::from(code.code.as_str());
                self.copy(key, true, &code, tx);
            }
            Err(error) => {
                self.warn(format!("{error}."));
                self.schedule(tx);
            }
        }
    }

    fn copy(&mut self, key: String, is_code: bool, secret: &SecretString, tx: &mut Tx) {
        let clear_after = self.settings.clear_clipboard();
        self.copied = Some(Copied {
            key,
            is_code,
            until: Deadline::after(clear_after),
            copy: tx.copy_secret(secret.expose_secret(), clear_after),
        });
        self.record_access();
        self.schedule(tx);
    }

    pub fn clear_clipboard(&mut self, tx: &mut Tx) {
        self.copied = None;
        tx.clear_secret_clipboard();
    }

    /// Bookkeeping for "last accessed". It is not worth interrupting anyone over.
    fn record_access(&self) {
        let Some(vault) = self.open().map(|open| open.vault.clone()) else {
            return;
        };
        let work = move || drop(vault.record_access());
        if self.handle.is_some() {
            let _ = rune::task::spawn("keyrex access time", work);
        } else {
            work();
        }
    }

    fn show_dialog(&mut self, dialog: Dialog, focus: &str, tx: &mut Tx) {
        if self.busy.is_some() {
            return;
        }
        self.warning = WarningCard::default();
        if let Some(open) = self.open_mut() {
            open.revealed_until = None;
            open.dialog = Some(dialog);
            tx.focus_when_shown(focus, false);
        }
    }

    pub fn close_dialog(&mut self) {
        // While saving, the form must stay to receive an error.
        if self.busy.is_none()
            && let Some(open) = self.open_mut()
        {
            open.dialog = None;
        }
    }

    pub fn add_entry(&mut self, tx: &mut Tx) {
        let mut form = EntryForm::new(None);
        // Adding while looking at a tag most likely means adding to it.
        form.tags
            .extend(self.open().and_then(|open| open.tag.clone()));
        self.show_dialog(Dialog::Entry(Box::new(form)), "entry-key", tx);
    }

    pub fn edit_entry(&mut self, tx: &mut Tx) {
        if let Some(entry) = self.open().and_then(OpenVault::selected_entry) {
            let form = EntryForm::new(Some(entry));
            self.show_dialog(Dialog::Entry(Box::new(form)), "entry-key", tx);
        }
    }

    pub fn ask_delete(&mut self, tx: &mut Tx) {
        if let Some(entry) = self.open().and_then(OpenVault::selected_entry) {
            let form = DeleteForm {
                entry: entry.clone(),
                changed: false,
                error: None,
            };
            self.show_dialog(Dialog::Delete(Box::new(form)), "cancel", tx);
        }
    }

    pub fn manage_tag(&mut self, tag: &str, tx: &mut Tx) {
        let Some(open) = self.open() else { return };
        let form = TagForm {
            entries: tagged(open.entries(), tag),
            spread: false,
            tag: tag.to_owned(),
            name: TextEdit::new(tag),
            error: None,
        };
        self.show_dialog(Dialog::Tag(Box::new(form)), "tag-name", tx);
    }

    pub fn ask_password(&mut self, task: PasswordTask, tx: &mut Tx) {
        let focus = match task {
            PasswordTask::Encrypt => "new-password",
            PasswordTask::Change | PasswordTask::Remove => "current-password",
        };
        self.show_dialog(
            Dialog::Password(Box::new(PasswordForm::new(task))),
            focus,
            tx,
        );
    }

    pub fn show_preferences(&mut self, tx: &mut Tx) {
        // The CLI or an editor may have changed it.
        if let Err(error) = self.read_unencrypted_otp() {
            self.warn(format!(
                "The keyrex configuration could not be read: {error}"
            ));
        }
        self.show_dialog(Dialog::Preferences, "preferences-done", tx);
    }

    /// Fill the form with a new random password, hidden until the user looks.
    pub fn generate(&mut self) {
        let Some(form) = self.entry_form() else {
            return;
        };
        match form.recipe.generate() {
            Ok(password) => {
                form.value.replace_str(&password);
                form.error = None;
            }
            Err(error) => form.error = Some(format!("{error}.")),
        }
    }
}

// The unencrypted-vault warning, preferences, and messages.
impl State {
    pub fn shows_unencrypted_warning(&self) -> bool {
        self.open().is_some_and(|open| !open.vault.is_encrypted())
            && !self.warning_dismissed
            && !self
                .settings
                .unencrypted_warning_dismissed
                .contains(&self.path)
    }

    pub fn dismiss_warning(&mut self, forever: bool) {
        self.warning = WarningCard::default();
        self.warning_dismissed = true;
        if forever {
            self.settings
                .unencrypted_warning_dismissed
                .insert(self.path.clone());
            self.save_settings();
        }
    }

    pub fn set_auto_lock(&mut self, minutes: u64, tx: &mut Tx) {
        self.settings.auto_lock_minutes = minutes;
        self.save_settings();
        self.schedule(tx);
    }

    pub fn set_clear_clipboard(&mut self, seconds: u64) {
        self.settings.clear_clipboard_seconds = seconds;
        self.save_settings();
    }

    fn read_unencrypted_otp(&mut self) -> Result<UnencryptedOtp, ConfigError> {
        if let Some(file) = &self.config_file {
            self.unencrypted_otp = Config::unencrypted_otp(file)?;
        }
        Ok(self.unencrypted_otp)
    }

    /// Kept in keyrex's configuration, so that the CLI follows it too.
    pub fn set_unencrypted_otp(&mut self, setting: UnencryptedOtp) {
        if let Some(file) = &self.config_file
            && let Err(error) = Config::set_unencrypted_otp(file, setting)
        {
            return self.warn(format!("Preferences could not be saved: {error}"));
        }
        self.unencrypted_otp = setting;
    }

    fn save_settings(&mut self) {
        if let Some(path) = &self.settings_path
            && let Err(error) = self.settings.save(path)
        {
            self.warn(format!("Preferences could not be saved: {error}"));
        }
    }

    fn inform(&mut self, text: impl Into<String>, tx: &mut Tx) {
        // Never cover an error the user has not had time to read.
        if !self.notice.as_ref().is_some_and(|notice| notice.is_error) {
            self.notice = Some(Notice {
                text: text.into(),
                is_error: false,
                until: Some(Instant::now() + NOTICE_FOR),
            });
        }
        self.schedule(tx);
    }

    fn warn(&mut self, text: impl Into<String>) {
        self.notice = Some(Notice {
            text: text.into(),
            is_error: true,
            until: Some(Instant::now() + NOTICE_FOR * 2),
        });
    }

    /// Whoever locked the vault may have walked away, so the message waits for them.
    pub fn warn_until_opened(&mut self, text: impl Into<String>) {
        self.warn(text);
        if self.open().is_none()
            && let Some(notice) = &mut self.notice
        {
            notice.until = None;
        }
    }
}

// Time, keys, and closing.
impl State {
    /// Do whatever is due. Returns whether the screen changed.
    pub fn tick(&mut self, tx: &mut Tx) -> bool {
        let now = Moment::now();
        let mut changed = false;

        let limit = self.settings.auto_lock();
        if self.activity.take_pause(now) >= limit && self.open().is_some() {
            self.lock(tx);
            changed = true;
        }
        if self.activity.idle(now) >= limit {
            match &mut self.screen {
                // A password typed and then walked away from.
                Screen::Create(form) if !form.password.is_empty() || !form.confirm.is_empty() => {
                    form.password.clear_and_hide();
                    form.confirm.clear_and_hide();
                    changed = true;
                }
                Screen::Unlock(form) if !form.password.is_empty() => {
                    form.password.clear_and_hide();
                    changed = true;
                }
                _ => {}
            }
        }
        if let Some(open) = self.open_mut()
            && open
                .revealed_until
                .is_some_and(|until| until.left(now).is_zero())
        {
            open.revealed_until = None;
            changed = true;
        }
        if let Some(copied) = &self.copied {
            let held = matches!(
                copied.copy.state(),
                SecretState::Pending | SecretState::Holding
            );
            let expired = copied.until.left(now).is_zero();
            if expired || !held {
                self.copied = None;
                if expired {
                    // Rune's own timer stands still while the computer sleeps.
                    tx.clear_secret_clipboard();
                }
                changed = true;
            }
        }
        if self
            .notice
            .as_ref()
            .and_then(|notice| notice.until)
            .is_some_and(|until| until <= now.steady)
        {
            self.notice = None;
            changed = true;
        }
        let countdowns = [
            self.throttle.wait(now.steady),
            self.copied
                .as_ref()
                .map_or(Duration::ZERO, |copied| copied.until.left(now)),
        ]
        .map(seconds);
        let clock = if self.shows_code() {
            now.wall.duration_since(UNIX_EPOCH).unwrap_or_default()
        } else {
            Duration::ZERO
        };
        let countdowns = [countdowns[0], countdowns[1], clock.as_secs()];
        changed |= countdowns != self.countdowns;
        self.countdowns = countdowns;
        self.schedule(tx);
        changed
    }

    /// Whether a two-factor code, which changes with the clock, may be on screen.
    fn shows_code(&self) -> bool {
        self.open().is_some_and(|open| {
            open.selected_entry()
                .is_some_and(|entry| entry.otp.is_some())
                || matches!(&open.dialog, Some(Dialog::Entry(form)) if form.otp_open)
        })
    }

    /// Wake up again when the next thing is due.
    pub fn schedule(&self, tx: &mut Tx) {
        let now = Moment::now();
        let mut next = self
            .settings
            .auto_lock()
            .saturating_sub(self.activity.idle(now));
        if next.is_zero() {
            // Already locked for inactivity; the next input starts the clock again.
            next = self.settings.auto_lock();
        }
        if let Some(open) = self.open() {
            next = next.min(CHECK_CLOCK);
            if let Some(until) = open.revealed_until {
                next = next.min(until.left(now));
            }
        }
        if let Some(until) = self.notice.as_ref().and_then(|notice| notice.until) {
            next = next.min(until.saturating_duration_since(now.steady));
        }
        // Countdowns on screen.
        if self.copied.is_some() || !self.throttle.wait(now.steady).is_zero() {
            next = next.min(Duration::from_secs(1));
        }
        if self.shows_code() {
            // As the second turns, so that an expired code is not left on screen.
            let into = now.wall.duration_since(UNIX_EPOCH).unwrap_or_default();
            let into = Duration::from_nanos(into.subsec_nanos().into());
            next = next.min(Duration::from_millis(1001) - into);
        }
        tx.wake_after_key(TICK, next.max(Duration::from_millis(50)));
    }

    /// Keys no focused control used.
    pub fn shortcut(&mut self, event: &KeyEvent, tx: &mut Tx) -> bool {
        let Some(open) = self.open() else {
            return false;
        };
        // Locking must work whatever is open; the rest would act behind the dialog.
        if event.key == Key::Command('l') {
            self.lock(tx);
            return true;
        }
        if open.dialog.is_some() {
            return false;
        }
        match event.key {
            Key::Command('n') => self.add_entry(tx),
            Key::Command('f') => tx.focus("search", true),
            Key::Command('e') => self.edit_entry(tx),
            Key::Command('c') => self.copy_selected(tx),
            Key::Command('t') => self.copy_code(tx),
            Key::Command(',') => self.show_preferences(tx),
            Key::Down => self.step(true),
            Key::Up => self.step(false),
            Key::Delete => self.ask_delete(tx),
            _ => return false,
        }
        true
    }

    /// Whether the window may close now. If a save is running, it closes once that is done.
    pub fn may_close(&mut self) -> bool {
        self.close_when_saved = self.writes > 0;
        !self.close_when_saved
    }

    /// Wait for running saves when the app is ending and cannot be asked to stay.
    pub fn finish_saving(&self) {
        let started = Instant::now();
        while Arc::strong_count(&self.saving) > 1 && started.elapsed() < self.finish_saving_within {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
