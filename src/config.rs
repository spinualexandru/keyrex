//! Configuration management
//!
//! This module handles configuration loading from multiple sources with the following priority:
//! 1. Command-line argument (`--config` flag)
//! 2. Config file at platform-specific location
//! 3. Default fallback path
//!
//! ## Configuration File Locations
//!
//! - **Linux/Unix**: `$XDG_CONFIG_HOME/keyrex/config.toml` or `~/.config/keyrex/config.toml`
//! - **macOS**: `~/Library/Application Support/keyrex/config.toml`
//! - **Windows**: `%APPDATA%\keyrex\config.toml`
//!
//! ## Configuration Format
//!
//! ```toml
//! [default]
//! path = "/path/to/vault.dat"
//!
//! [otp]
//! unencrypted = "confirm"
//!
//! [updates]
//! check = false
//! ```

use crate::storage;
use serde::Deserialize;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tracing::{debug, warn};

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("Failed to read config file: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Failed to parse config file: {0}")]
    ParseError(#[from] toml::de::Error),

    #[error("Could not determine config directory")]
    ConfigDirNotFound,

    #[error("Could not determine home directory")]
    HomeDirNotFound,

    #[error("Invalid path in config: {0}")]
    InvalidPath(String),

    /// Falling back to the default vault would run the command on a vault nobody named.
    #[error("{} does not say where the vault is; add a path under [default]", .0.display())]
    MissingPath(PathBuf),

    #[error("Failed to edit config file: {0}")]
    EditError(#[from] toml_edit::TomlError),

    #[error("The [otp] section of the config file is not a table")]
    InvalidOtpSection,
}

/// What to do before storing two-factor secrets in a vault that is not encrypted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnencryptedOtp {
    /// Ask each time.
    #[default]
    Confirm,
    Allow,
    Refuse,
}

impl UnencryptedOtp {
    fn name(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Allow => "allow",
            Self::Refuse => "refuse",
        }
    }
}

/// Unknown settings are errors here: a misspelled one would leave a protection off unnoticed.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OtpConfig {
    #[serde(default)]
    pub unencrypted: UnencryptedOtp,
}

#[derive(Debug, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub default: DefaultConfig,
    #[serde(default)]
    pub otp: OtpConfig,
    #[serde(default)]
    pub updates: UpdateConfig,
}

#[derive(Debug, Deserialize, Default)]
pub struct UpdateConfig {
    #[serde(default)]
    pub check: bool,
}

#[derive(Debug, Deserialize, Default)]
pub struct DefaultConfig {
    pub path: Option<String>,
}

impl Config {
    /// Load configuration from file or use defaults
    ///
    /// Priority order:
    /// 1. Explicit config path provided via CLI (`--config`)
    /// 2. Platform-specific config directory
    /// 3. Default vault path
    pub fn load(explicit_config_path: Option<PathBuf>) -> Result<PathBuf, ConfigError> {
        // Try explicit config path first (highest priority)
        if let Some(config_path) = explicit_config_path {
            debug!(path = %config_path.display(), "Loading config from explicit path");
            return Self::load_from_file(&config_path)?
                .ok_or(ConfigError::MissingPath(config_path));
        }

        // Try platform-specific config location
        if let Ok(config_path) = Self::get_config_file_path() {
            if config_path.exists() {
                debug!(path = %config_path.display(), "Loading config from platform default location");
                if let Some(vault_path) = Self::load_from_file(&config_path)? {
                    return Ok(vault_path);
                }
                debug!("Config file does not specify a vault path");
            } else {
                debug!(path = %config_path.display(), "Config file not found at platform location");
            }
        }

        // Fall back to default vault path
        debug!("Using default vault path");
        Self::get_default_vault_path()
    }

    /// Get the platform-specific configuration file path
    ///
    /// - Linux/Unix: `$XDG_CONFIG_HOME/keyrex/config.toml` or `~/.config/keyrex/config.toml`
    /// - macOS: `~/Library/Application Support/keyrex/config.toml`
    /// - Windows: `%APPDATA%\keyrex\config.toml`
    fn get_config_file_path() -> Result<PathBuf, ConfigError> {
        let mut config_dir = dirs::config_dir().ok_or(ConfigError::ConfigDirNotFound)?;
        config_dir.push("keyrex");
        config_dir.push("config.toml");
        Ok(config_dir)
    }

    /// The configuration file in use, whether or not it exists.
    pub fn file(explicit_config_path: Option<PathBuf>) -> Result<PathBuf, ConfigError> {
        explicit_config_path.map_or_else(Self::get_config_file_path, Ok)
    }

    /// Read settings, using defaults when the file does not exist.
    pub fn read(file: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(file) {
            Ok(contents) => Ok(toml::from_str(&contents)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn unencrypted_otp(file: &Path) -> Result<UnencryptedOtp, ConfigError> {
        Ok(Self::read(file)?.otp.unencrypted)
    }

    /// Change the `[otp]` setting, creating the file if needed. The user maintains this file, so
    /// everything else in it, comments included, stays as it was.
    pub fn set_unencrypted_otp(file: &Path, setting: UnencryptedOtp) -> Result<(), ConfigError> {
        // Dotfile managers link to this file; replacing the link would disconnect it.
        let file = storage::resolve_link(file)?;
        let (contents, permissions) = match fs::read_to_string(&file) {
            Ok(contents) => (contents, Some(fs::metadata(&file)?.permissions())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (String::new(), None),
            Err(error) => return Err(error.into()),
        };
        let mut document: toml_edit::DocumentMut = contents.parse()?;
        let section = document
            .entry("otp")
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .ok_or(ConfigError::InvalidOtpSection)?;
        match section
            .get_mut("unencrypted")
            .and_then(|it| it.as_value_mut())
        {
            Some(value) => {
                let decor = value.decor().clone();
                *value = setting.name().into();
                *value.decor_mut() = decor;
            }
            None => {
                section.insert("unencrypted", toml_edit::value(setting.name()));
            }
        }

        let directory = file.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(directory)?;
        let mut staged = tempfile::NamedTempFile::new_in(directory)?;
        staged.write_all(document.to_string().as_bytes())?;
        if let Some(permissions) = permissions {
            staged.as_file().set_permissions(permissions)?;
        }
        staged.persist(&file).map_err(|error| error.error)?;
        Ok(())
    }

    /// Load and parse configuration from a file. `None` if it does not name a vault.
    fn load_from_file(path: &PathBuf) -> Result<Option<PathBuf>, ConfigError> {
        let contents = fs::read_to_string(path)?;
        let config: Config = toml::from_str(&contents)?;

        if let Some(vault_path) = config.default.path {
            debug!(vault_path = %vault_path, "Parsed vault path from config");

            // Expand environment variables in path
            let expanded_path = Self::expand_path(&vault_path)?;
            debug!(expanded_path = %expanded_path.display(), "Expanded vault path");

            Ok(Some(expanded_path))
        } else {
            Ok(None)
        }
    }

    /// Get the default vault path
    ///
    /// Returns: `~/.keyrex/vault.dat`
    fn get_default_vault_path() -> Result<PathBuf, ConfigError> {
        let mut path = dirs::home_dir().ok_or(ConfigError::HomeDirNotFound)?;
        path.push(".keyrex");

        // Ensure directory exists
        if let Err(e) = fs::create_dir_all(&path) {
            warn!(error = %e, path = %path.display(), "Failed to create vault directory");
        }

        path.push("vault.dat");
        Ok(path)
    }

    /// Expand environment variables and ~ in paths
    fn expand_path(path_str: &str) -> Result<PathBuf, ConfigError> {
        let expanded = shellexpand::full(path_str)
            .map_err(|e| ConfigError::InvalidPath(format!("Failed to expand path: {}", e)))?;

        Ok(PathBuf::from(expanded.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("config.toml");
        fs::write(&file, contents).unwrap();
        (directory, file)
    }

    #[test]
    fn update_checks_require_explicit_opt_in() {
        for contents in [
            "",
            "[default]\npath = 'x'",
            "[updates]",
            "[updates]\ncheck = false",
        ] {
            let (_dir, file) = config(contents);
            assert!(!Config::read(&file).unwrap().updates.check);
        }
        let (_dir, file) = config("[updates]\ncheck = true");
        assert!(Config::read(&file).unwrap().updates.check);
        fs::write(&file, "[updates]\ncheck = 'true'").unwrap();
        assert!(Config::read(&file).is_err());
        fs::remove_file(&file).unwrap();
        assert!(!Config::read(&file).unwrap().updates.check);
    }

    /// It used to open the default vault, with only a warning in the log.
    #[test]
    fn a_named_config_file_must_name_a_vault() {
        for contents in ["", "vault_path = 'x'", "[otp]\nunencrypted = 'allow'"] {
            let (_directory, file) = config(contents);
            assert!(matches!(
                Config::load(Some(file.clone())),
                Err(ConfigError::MissingPath(path)) if path == file
            ));
        }
        let (_directory, file) = config("[default]\npath = '/tmp/x.dat'");
        assert_eq!(Config::load(Some(file)).unwrap(), Path::new("/tmp/x.dat"));
    }

    #[test]
    fn the_unencrypted_otp_setting_is_read_strictly() {
        let read = |contents: &str| {
            let (_directory, file) = config(contents);
            Config::unencrypted_otp(&file)
        };
        assert_eq!(read("").unwrap(), UnencryptedOtp::Confirm);
        for setting in [
            UnencryptedOtp::Confirm,
            UnencryptedOtp::Allow,
            UnencryptedOtp::Refuse,
        ] {
            let contents = format!("[otp]\nunencrypted = '{}'", setting.name());
            assert_eq!(read(&contents).unwrap(), setting);
        }
        assert!(read("[otp]\nunencrypted = 'never'").is_err());
        assert!(read("[otp]\nunencripted = 'refuse'").is_err());
        assert_eq!(
            Config::unencrypted_otp(Path::new("/nonexistent/config.toml")).unwrap(),
            UnencryptedOtp::Confirm
        );
    }

    #[test]
    fn changing_the_setting_keeps_the_rest_of_the_file() {
        let (_directory, file) = config("# Mine\n[default]\npath = '/tmp/x.dat' # here\n");
        Config::set_unencrypted_otp(&file, UnencryptedOtp::Refuse).unwrap();
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "# Mine\n[default]\npath = '/tmp/x.dat' # here\n\n[otp]\nunencrypted = \"refuse\"\n"
        );

        let (_directory, file) = config("[otp]\n# Why\nunencrypted = 'refuse' # because\n");
        Config::set_unencrypted_otp(&file, UnencryptedOtp::Allow).unwrap();
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "[otp]\n# Why\nunencrypted = \"allow\" # because\n"
        );

        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("new").join("config.toml");
        Config::set_unencrypted_otp(&file, UnencryptedOtp::Allow).unwrap();
        assert_eq!(
            Config::unencrypted_otp(&file).unwrap(),
            UnencryptedOtp::Allow
        );

        for broken in ["otp = 1", "not toml"] {
            let (_directory, file) = config(broken);
            assert!(Config::set_unencrypted_otp(&file, UnencryptedOtp::Allow).is_err());
            assert_eq!(fs::read_to_string(&file).unwrap(), broken);
        }
    }

    #[cfg(unix)]
    #[test]
    fn changing_the_setting_keeps_links_and_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (directory, file) = config("");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        let link = directory.path().join("link.toml");
        symlink(&file, &link).unwrap();
        Config::set_unencrypted_otp(&link, UnencryptedOtp::Refuse).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(
            Config::unencrypted_otp(&file).unwrap(),
            UnencryptedOtp::Refuse
        );
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    #[test]
    fn test_default_path_is_valid() {
        let path = Config::get_default_vault_path();
        assert!(path.is_ok());
        let path = path.unwrap();
        assert!(path.to_string_lossy().contains(".keyrex"));
        assert!(path.to_string_lossy().ends_with("vault.dat"));
    }

    #[test]
    fn test_expand_path_with_home() {
        let result = Config::expand_path("${HOME}/.keyrex/test.dat");
        assert!(result.is_ok());
        let path = result.unwrap();
        assert!(!path.to_string_lossy().contains("${HOME}"));
    }

    #[test]
    fn test_expand_path_with_tilde() {
        let result = Config::expand_path("~/.keyrex/test.dat");
        assert!(result.is_ok());
        let path = result.unwrap();
        assert!(!path.to_string_lossy().contains("~"));
    }
}
