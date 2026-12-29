//! An open vault for long-running programs such as the desktop app.
//!
//! The CLI opens a vault, runs one command, and exits, so `session` keeps its password in a
//! global and ends the process when a save fails. A program that stays open needs to lock
//! again, change passwords, and survive failures. `UnlockedVault` therefore owns its path,
//! contents, and password, returns every error, and wipes its secrets when dropped.
//!
//! It is immutable: every change returns a new value once it is safely on disk. Callers can
//! run slow key derivation on another thread and keep showing the old contents meanwhile.

use crate::crypto::{self, CryptoError};
use crate::vault::{Vault, VaultError};
use secrecy::{ExposeSecret, SecretString};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

/// What is stored at a vault path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultStatus {
    Missing,
    Plaintext,
    Encrypted,
}

impl VaultStatus {
    pub fn of(path: &Path) -> Result<Self, VaultError> {
        Ok(match Vault::is_encrypted_at(path)? {
            None => Self::Missing,
            Some(false) => Self::Plaintext,
            Some(true) => Self::Encrypted,
        })
    }
}

pub struct UnlockedVault {
    path: PathBuf,
    vault: Vault,
    password: Option<SecretString>,
}

impl UnlockedVault {
    /// Create an empty vault, unencrypted when `password` is `None`. Fails if one exists.
    pub fn create(path: &Path, password: Option<SecretString>) -> Result<Self, VaultError> {
        if let Some(password) = &password {
            crypto::validate_password_strength(password.expose_secret())?;
        }
        if VaultStatus::of(path)? != VaultStatus::Missing {
            return Err(VaultError::AlreadyExists);
        }
        // Loading a missing vault remembers that it was missing, so a vault created by
        // another process before the save is reported instead of overwritten.
        let vault = Vault::load_at(path, None)?;
        Self::store(path, vault, password)
    }

    /// Open the vault at `path`. `password` is ignored if the vault is not encrypted. Wrong
    /// passwords fail without a delay; callers should space attempts out with
    /// [`crypto::UnlockThrottle`].
    pub fn open(path: &Path, password: Option<SecretString>) -> Result<Self, VaultError> {
        let password = match VaultStatus::of(path)? {
            VaultStatus::Missing => return Err(VaultError::NotFound),
            VaultStatus::Plaintext => None,
            VaultStatus::Encrypted => Some(password.ok_or(VaultError::PasswordRequired)?),
        };
        let vault = Vault::load_at(path, password.as_ref().map(ExposeSecret::expose_secret))?;
        Ok(Self {
            path: path.to_path_buf(),
            vault,
            password,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    pub fn is_encrypted(&self) -> bool {
        self.password.is_some()
    }

    /// Apply `change` to a copy and save it. On any failure the vault file is untouched and
    /// this value still describes it.
    pub fn edit<T>(
        &self,
        change: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<(Self, T), VaultError> {
        let mut vault = self.vault.clone();
        let output = change(&mut vault)?;
        let saved = Self::store(&self.path, vault, self.password.clone())?;
        Ok((saved, output))
    }

    /// Set, change, or (with `None`) remove the vault password. An encrypted vault requires
    /// its current password again, so an unattended window is not enough to replace it.
    pub fn set_password(
        &self,
        current: Option<&SecretString>,
        new: Option<SecretString>,
    ) -> Result<Self, VaultError> {
        if let Some(password) = &self.password {
            let current = current.ok_or(VaultError::PasswordRequired)?;
            let matches: bool = current
                .expose_secret()
                .as_bytes()
                .ct_eq(password.expose_secret().as_bytes())
                .into();
            if !matches {
                return Err(CryptoError::DecryptionFailed.into());
            }
        }
        if let Some(new) = &new {
            crypto::validate_password_strength(new.expose_secret())?;
        }
        Self::store(&self.path, self.vault.clone(), new)
    }

    /// Read the vault again if another process changed it. `None` means it is up to date.
    pub fn reload(&self) -> Result<Option<Self>, VaultError> {
        if self.vault.is_current_at(&self.path)? {
            return Ok(None);
        }
        Self::open(&self.path, self.password.clone()).map(Some)
    }

    /// Record that a secret was read. Kept beside the vault, so this never rewrites it.
    pub fn record_access(&self) -> Result<(), VaultError> {
        Vault::record_access_at(&self.path, chrono::Utc::now())
    }

    fn store(
        path: &Path,
        vault: Vault,
        password: Option<SecretString>,
    ) -> Result<Self, VaultError> {
        vault.save_at(path, password.as_ref().map(ExposeSecret::expose_secret))?;
        Ok(Self {
            path: path.to_path_buf(),
            vault,
            password,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Entry;
    use std::collections::BTreeSet;

    const PASSWORD: &str = "Correct-Horse-9";

    fn secret(value: &str) -> SecretString {
        SecretString::from(value)
    }

    fn entry(key: &str, value: &str) -> Entry {
        Entry {
            key: key.into(),
            value: value.into(),
            tags: BTreeSet::new(),
            otp: None,
        }
    }

    fn vault_path() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.dat");
        (directory, path)
    }

    fn value_of(vault: &UnlockedVault, key: &str) -> Option<String> {
        vault.vault().entries.get(key).map(|e| e.value.clone())
    }

    #[test]
    fn encrypted_vaults_create_edit_and_reopen() {
        let (_directory, path) = vault_path();
        let vault = UnlockedVault::create(&path, Some(secret(PASSWORD))).unwrap();
        assert_eq!(VaultStatus::of(&path).unwrap(), VaultStatus::Encrypted);
        vault
            .edit(|v| v.insert_entry(entry("token", "s3cret")))
            .unwrap();

        assert!(matches!(
            UnlockedVault::open(&path, None),
            Err(VaultError::PasswordRequired)
        ));
        assert!(matches!(
            UnlockedVault::open(&path, Some(secret("wrong"))),
            Err(VaultError::EncryptionError(CryptoError::DecryptionFailed))
        ));
        let reopened = UnlockedVault::open(&path, Some(secret(PASSWORD))).unwrap();
        assert_eq!(value_of(&reopened, "token").as_deref(), Some("s3cret"));
    }

    #[test]
    fn plaintext_vaults_are_allowed() {
        let (_directory, path) = vault_path();
        let vault = UnlockedVault::create(&path, None).unwrap();
        assert!(!vault.is_encrypted());
        assert_eq!(VaultStatus::of(&path).unwrap(), VaultStatus::Plaintext);
        // A vault decrypted since it was last seen still opens.
        let opened = UnlockedVault::open(&path, Some(secret(PASSWORD))).unwrap();
        assert!(!opened.is_encrypted());
    }

    #[test]
    fn creating_never_replaces_a_vault_or_accepts_a_weak_password() {
        let (_directory, path) = vault_path();
        assert!(UnlockedVault::create(&path, Some(secret("weak"))).is_err());
        assert_eq!(VaultStatus::of(&path).unwrap(), VaultStatus::Missing);
        UnlockedVault::create(&path, None).unwrap();
        assert!(matches!(
            UnlockedVault::create(&path, None),
            Err(VaultError::AlreadyExists)
        ));
        assert!(matches!(
            UnlockedVault::open(&path.with_file_name("other.dat"), None),
            Err(VaultError::NotFound)
        ));
    }

    /// The configured path used to be thread-local, so work moved to another thread fell
    /// back to the user's default vault.
    #[test]
    fn edits_from_another_thread_reach_the_same_vault() {
        let (_directory, path) = vault_path();
        let vault = UnlockedVault::create(&path, Some(secret(PASSWORD))).unwrap();
        let vault = std::thread::spawn(move || {
            vault
                .edit(|v| v.insert_entry(entry("threaded", "value")))
                .unwrap()
                .0
        })
        .join()
        .unwrap();
        assert_eq!(vault.path(), path);
        let reopened = UnlockedVault::open(&path, Some(secret(PASSWORD))).unwrap();
        assert_eq!(value_of(&reopened, "threaded").as_deref(), Some("value"));
    }

    #[test]
    fn failed_changes_leave_the_vault_alone() {
        let (_directory, path) = vault_path();
        let vault = UnlockedVault::create(&path, None).unwrap();
        let (vault, ()) = vault.edit(|v| v.insert_entry(entry("a", "1"))).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(vault.edit(|v| v.insert_entry(entry("a", "2"))).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(value_of(&vault, "a").as_deref(), Some("1"));
    }

    #[test]
    fn changing_the_password_requires_the_current_one() {
        let (_directory, path) = vault_path();
        let vault = UnlockedVault::create(&path, Some(secret(PASSWORD))).unwrap();
        let (vault, ()) = vault.edit(|v| v.insert_entry(entry("a", "1"))).unwrap();
        let new = "Another-Pass-42";
        assert!(vault.set_password(None, Some(secret(new))).is_err());
        assert!(vault
            .set_password(Some(&secret("wrong")), Some(secret(new)))
            .is_err());
        assert!(vault
            .set_password(Some(&secret(PASSWORD)), Some(secret("weak")))
            .is_err());

        let vault = vault
            .set_password(Some(&secret(PASSWORD)), Some(secret(new)))
            .unwrap();
        assert!(UnlockedVault::open(&path, Some(secret(PASSWORD))).is_err());
        let reopened = UnlockedVault::open(&path, Some(secret(new))).unwrap();
        assert_eq!(value_of(&reopened, "a").as_deref(), Some("1"));

        // The returned value keeps saving with the new password.
        vault.edit(|v| v.insert_entry(entry("b", "2"))).unwrap();
        UnlockedVault::open(&path, Some(secret(new))).unwrap();
    }

    #[test]
    fn encryption_can_be_added_and_removed() {
        let (_directory, path) = vault_path();
        let vault = UnlockedVault::create(&path, None).unwrap();
        let vault = vault.set_password(None, Some(secret(PASSWORD))).unwrap();
        assert_eq!(VaultStatus::of(&path).unwrap(), VaultStatus::Encrypted);
        let vault = vault.set_password(Some(&secret(PASSWORD)), None).unwrap();
        assert!(!vault.is_encrypted());
        assert_eq!(VaultStatus::of(&path).unwrap(), VaultStatus::Plaintext);
    }

    #[test]
    fn outside_changes_are_reported_and_can_be_reloaded() {
        let (_directory, path) = vault_path();
        let ours = UnlockedVault::create(&path, Some(secret(PASSWORD))).unwrap();
        assert!(ours.reload().unwrap().is_none());

        let theirs = UnlockedVault::open(&path, Some(secret(PASSWORD))).unwrap();
        theirs
            .edit(|v| v.insert_entry(entry("theirs", "1")))
            .unwrap();
        assert!(matches!(
            ours.edit(|v| v.insert_entry(entry("ours", "2"))),
            Err(VaultError::ConcurrentModification)
        ));
        let ours = ours.reload().unwrap().unwrap();
        let (ours, ()) = ours.edit(|v| v.insert_entry(entry("ours", "2"))).unwrap();
        assert_eq!(ours.vault().entry_count(), 2);
    }

    #[test]
    fn reading_a_secret_never_rewrites_the_vault() {
        let (_directory, path) = vault_path();
        let vault = UnlockedVault::create(&path, None).unwrap();
        let before = std::fs::read(&path).unwrap();
        vault.record_access().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(vault.reload().unwrap().is_none());
    }
}
