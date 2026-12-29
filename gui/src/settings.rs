//! Preferences of the desktop app.
//!
//! They live beside keyrex's `config.toml` rather than in it, as that file is the user's. The
//! exception is what the CLI must follow too, which `keyrex::config` changes in place. Nothing
//! secret is stored here.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Minutes without input before the vault locks.
pub const AUTO_LOCK_MINUTES: [u64; 4] = [1, 5, 15, 60];
/// Seconds a copied value stays on the clipboard.
pub const CLEAR_CLIPBOARD_SECONDS: [u64; 4] = [15, 30, 60, 120];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub auto_lock_minutes: u64,
    pub clear_clipboard_seconds: u64,
    /// Unencrypted vaults whose owner chose "Dismiss forever" on the warning.
    pub unencrypted_warning_dismissed: BTreeSet<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 5,
            clear_clipboard_seconds: 30,
            unencrypted_warning_dismissed: BTreeSet::new(),
        }
    }
}

impl Settings {
    pub fn default_path() -> Option<PathBuf> {
        Some(dirs::config_dir()?.join("keyrex").join("gui.toml"))
    }

    /// Read the settings, or the defaults when there is no file yet.
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        let mut settings: Self = toml::from_str(&text).map_err(io::Error::other)?;
        // A typo in the file must not turn either protection off.
        settings.auto_lock_minutes = settings.auto_lock_minutes.clamp(1, 24 * 60);
        settings.clear_clipboard_seconds = settings.clear_clipboard_seconds.clamp(5, 10 * 60);
        Ok(settings)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let text = toml::to_string_pretty(self).map_err(io::Error::other)?;
        let directory = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(directory)?;
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(text.as_bytes())?;
        file.persist(path)?;
        Ok(())
    }

    pub fn auto_lock(&self) -> Duration {
        Duration::from_secs(self.auto_lock_minutes * 60)
    }

    pub fn clear_clipboard(&self) -> Duration {
        Duration::from_secs(self.clear_clipboard_seconds)
    }
}
