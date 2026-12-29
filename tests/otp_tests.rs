//! Two-factor codes through the real CLI and backups, each test in its own directory.

use keyrex::backup::{BackupDocument, BackupError, ConflictPolicy, ImportMode, VaultFile};
use keyrex::otp::Otp;
use keyrex::vault::Vault;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const SETUP_KEY: &str = "JBSWY3DPEHPK3PXP";
const PASSWORD: &str = "Backup-Password-123!";

struct Environment {
    root: TempDir,
    config: PathBuf,
    vault: PathBuf,
}

impl Environment {
    /// `setting` is what the config file says about unencrypted vaults, if anything.
    fn new(setting: Option<&str>) -> Self {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config.toml");
        let vault = root.path().join("vault.dat");
        let mut contents = format!("[default]\npath = '{}'\n", vault.display());
        if let Some(setting) = setting {
            contents += &format!("[otp]\nunencrypted = '{setting}'\n");
        }
        fs::write(&config, contents).unwrap();
        Self {
            root,
            config,
            vault,
        }
    }

    fn cli(&self, args: &[&str], input: impl AsRef<[u8]>) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keyrex"))
            .arg("--config")
            .arg(&self.config)
            .args(args)
            // Nothing here may reach the vault of whoever runs the tests.
            .env("HOME", self.root.path())
            .env("XDG_CONFIG_HOME", self.root.path())
            .current_dir(self.root.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that never reads its input closes the pipe early.
        let _ = child.stdin.take().unwrap().write_all(input.as_ref());
        child.wait_with_output().unwrap()
    }

    fn succeed(&self, args: &[&str], input: impl AsRef<[u8]>) -> String {
        let output = self.cli(args, input);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {error}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn fail(&self, args: &[&str], input: impl AsRef<[u8]>) -> String {
        let output = self.cli(args, input);
        assert!(!output.status.success(), "{args:?} succeeded");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(!error.contains(SETUP_KEY));
        error
    }

    fn load(&self) -> Vault {
        VaultFile::read(&self.vault).unwrap().decode(None).unwrap()
    }

    fn write(&self, vault: &Vault, password: Option<&str>) {
        Vault::set_vault_path(self.vault.clone()).unwrap();
        match password {
            Some(password) => vault.save_encrypted(password).unwrap(),
            None => vault.save().unwrap(),
        }
        Vault::clear_vault_path_override();
    }

    fn backup(&self, vault: &Vault, password: Option<&str>) -> (PathBuf, BackupDocument) {
        let path = self.root.path().join("backup.json");
        let _ = fs::remove_file(&path);
        let document = BackupDocument::from_vault(vault, password).unwrap();
        document.write_new(&path).unwrap();
        (path, document)
    }
}

/// A screenshot of a QR code that says `text`.
fn screenshot(text: &str) -> Vec<u8> {
    let code = qrcode::QrCode::new(text).unwrap();
    let colors = code.to_colors();
    let (width, scale) = (code.width() as u32, 6);
    let picture = image::GrayImage::from_fn((width + 8) * scale, (width + 8) * scale, |x, y| {
        let (x, y) = ((x / scale).wrapping_sub(4), (y / scale).wrapping_sub(4));
        let dark =
            x < width && y < width && colors[(y * width + x) as usize] == qrcode::Color::Dark;
        image::Luma([if dark { 0 } else { 255 }])
    });
    let mut bytes = std::io::Cursor::new(Vec::new());
    picture
        .write_to(&mut bytes, image::ImageFormat::Png)
        .unwrap();
    bytes.into_inner()
}

fn otp() -> Otp {
    Otp::parse(SETUP_KEY).unwrap()
}

fn vault_with_otp() -> Vault {
    let mut vault = Vault::new();
    vault
        .add_entry("github".into(), "backup-value".into())
        .unwrap();
    vault.set_otp("github", otp(), false).unwrap();
    vault
}

const OVERWRITE: ImportMode = ImportMode::Merge {
    on_conflict: ConflictPolicy::Overwrite,
};

#[test]
fn codes_are_set_up_shown_and_removed() {
    let env = Environment::new(None);
    env.succeed(&["add", "github", "hunter2"], "");
    let added = env.succeed(&["otp", "add", "github", "--stdin", "--yes"], SETUP_KEY);
    assert!(added.contains("Current code: "));
    assert!(!added.contains(SETUP_KEY));

    // A script gets the code and nothing else.
    let shown = env.cli(&["otp", "github"], "");
    let code = String::from_utf8(shown.stdout).unwrap();
    assert_eq!(code.len(), 7);
    assert!(code.trim_end().bytes().all(|byte| byte.is_ascii_digit()));
    assert!(String::from_utf8_lossy(&shown.stderr).contains("Expires in"));

    // No other command shows the setup key.
    for args in [
        &["get", "github"][..],
        &["list", "--values"],
        &["search", "git", "--values"],
        &["info"],
        &["otp", "--list"],
    ] {
        let output = env.succeed(args, "");
        assert!(!output.contains(SETUP_KEY), "{args:?}");
    }
    assert!(env
        .succeed(&["search", SETUP_KEY], "")
        .contains("No entries"));
    assert_eq!(env.succeed(&["otp", "--list"], ""), "github\n");

    // Codes in use are not replaced by accident.
    assert!(env
        .fail(&["otp", "add", "github", "--stdin", "--yes"], SETUP_KEY)
        .contains("already has"));
    env.succeed(
        &["otp", "add", "github", "--stdin", "--yes", "--replace"],
        "otpauth://totp/x?secret=KBSWY3DPEHPK3PXP",
    );
    assert_ne!(env.load().entries["github"].otp, Some(otp()));

    // Declining keeps them.
    let before = fs::read(&env.vault).unwrap();
    assert!(env
        .succeed(&["otp", "remove", "github"], "n\n")
        .contains("Cancelled"));
    assert_eq!(fs::read(&env.vault).unwrap(), before);
    env.succeed(&["otp", "remove", "github"], "y\n");
    assert_eq!(env.succeed(&["get", "github"], ""), "hunter2\n");
    assert!(env.fail(&["otp", "github"], "").contains("no two-factor"));
}

#[test]
fn an_entry_may_hold_codes_only() {
    let env = Environment::new(Some("allow"));
    env.succeed(&["otp", "add", "github", "--stdin"], SETUP_KEY);
    assert!(env
        .fail(&["get", "github"], "")
        .contains("keyrex otp github"));
    assert!(env
        .succeed(&["list", "--values"], "")
        .contains("two-factor codes only"));
    assert!(env
        .fail(&["otp", "remove", "github", "--yes"], "")
        .contains("remove the entry"));
    env.succeed(&["update", "github", "hunter2"], "");
    assert_eq!(env.load().entries["github"].otp, Some(otp()));
}

#[test]
fn a_bad_setup_key_is_refused_without_repeating_it() {
    let env = Environment::new(Some("allow"));
    env.succeed(&["add", "github", "hunter2"], "");
    let before = fs::read(&env.vault).unwrap();
    for input in ["", "JBSWY3DPEHPK3PX1", "otpauth://hotp/x?secret=JBSWY3DP"] {
        let error = env.fail(&["otp", "add", "github", "--stdin"], input);
        assert!(input.is_empty() || !error.contains(input));
    }
    assert_eq!(fs::read(&env.vault).unwrap(), before);
}

#[test]
fn unencrypted_vaults_follow_the_setting() {
    // Without --yes there is no way to answer when the key comes from standard input.
    for setting in [None, Some("confirm")] {
        let env = Environment::new(setting);
        env.succeed(&["add", "github", "hunter2"], "");
        let add = ["otp", "add", "github", "--stdin"];
        assert!(env.fail(&add, SETUP_KEY).contains("--yes"));
        // Declining stops before the setup key is asked for.
        assert!(env
            .succeed(&["otp", "add", "github"], "n\n")
            .contains("Cancelled"));
        assert_eq!(env.load().entries["github"].otp, None);
        env.succeed(&[&add[..], &["--yes"]].concat(), SETUP_KEY);
    }

    let env = Environment::new(Some("refuse"));
    env.succeed(&["add", "github", "hunter2"], "");
    let add = ["otp", "add", "github", "--stdin", "--yes"];
    assert!(env.fail(&add, SETUP_KEY).contains("keyrex encrypt"));
    assert_eq!(env.load().entries["github"].otp, None);

    let env = Environment::new(Some("sometimes"));
    assert!(env.fail(&["list"], "").contains("configuration"));
}

#[test]
fn imports_follow_the_setting() {
    for password in [None, Some(PASSWORD)] {
        let env = Environment::new(None);
        env.write(&Vault::new(), None);
        let before = fs::read(&env.vault).unwrap();
        let (path, document) = env.backup(&vault_with_otp(), password);
        let refused = VaultFile::read(&env.vault)
            .unwrap()
            .refuse_unencrypted_otp()
            .import(&path, &document, password, OVERWRITE, None);
        assert!(matches!(refused, Err(BackupError::UnencryptedOtp)));
        assert_eq!(fs::read(&env.vault).unwrap(), before);
    }

    // Into an encrypted vault there is nothing to refuse.
    let env = Environment::new(None);
    env.write(&Vault::new(), Some(PASSWORD));
    let (path, document) = env.backup(&vault_with_otp(), None);
    VaultFile::read(&env.vault)
        .unwrap()
        .refuse_unencrypted_otp()
        .import(&path, &document, None, OVERWRITE, Some(PASSWORD))
        .unwrap();

    let import = ["vault", "import", "backup.json", "--merge"];
    let env = Environment::new(None);
    env.write(&Vault::new(), None);
    env.backup(&vault_with_otp(), None);
    env.fail(&import, "n\n");
    assert!(env.load().entries.is_empty());
    env.succeed(&import, "y\n");
    assert_eq!(env.load().entries["github"].otp, Some(otp()));

    // --yes answers questions; it does not override the setting.
    let yes = [&import[..], &["--yes"]].concat();
    for (setting, allowed) in [("allow", true), ("refuse", false)] {
        for import in [&import[..], &yes] {
            let env = Environment::new(Some(setting));
            env.write(&Vault::new(), None);
            env.backup(&vault_with_otp(), None);
            assert_eq!(env.cli(import, "").status.success(), allowed);
        }
    }
}

#[test]
fn backups_carry_codes_and_never_erase_local_ones() {
    let env = Environment::new(None);
    for password in [None, Some(PASSWORD)] {
        let (path, _) = env.backup(&vault_with_otp(), password);
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.contains(SETUP_KEY), password.is_none());
        let restored = BackupDocument::read(&path)
            .unwrap()
            .decode(password)
            .unwrap();
        assert_eq!(restored.entries, vault_with_otp().entries);
    }

    // A backup from before the codes were set up.
    let mut old = Vault::new();
    old.add_entry("github".into(), "backup-value".into())
        .unwrap();
    let (path, document) = env.backup(&old, None);
    let mut local = vault_with_otp();
    local.update_entry("github", "local-value".into()).unwrap();
    env.write(&local, None);
    let import = || {
        VaultFile::read(&env.vault)
            .unwrap()
            .import(&path, &document, None, OVERWRITE, None)
            .unwrap()
    };
    let outcome = import();
    assert_eq!((outcome.overwritten, outcome.kept_otp), (1, 1));
    assert_eq!(env.load().entries, vault_with_otp().entries);
    // The second time nothing is left to change.
    let outcome = import();
    assert_eq!((outcome.unchanged, outcome.changed), (1, false));
}

#[test]
fn a_config_file_without_a_vault_is_an_error() {
    let env = Environment::new(None);
    fs::write(&env.config, "vault_path = 'x'").unwrap();
    assert!(env.fail(&["add", "a", "b"], "").contains("[default]"));
    assert!(!env.root.path().join(".keyrex").exists());
}

#[test]
fn logs_never_contain_arguments() {
    let env = Environment::new(None);
    let output = Command::new(env!("CARGO_BIN_EXE_keyrex"))
        .arg("--config")
        .arg(&env.config)
        .args(["add", "github", "hunter2"])
        .env("HOME", env.root.path())
        .env("RUST_LOG", "trace")
        .output()
        .unwrap();
    assert!(output.status.success());
    let log = [output.stdout, output.stderr].concat();
    let log = String::from_utf8_lossy(&log);
    assert!(log.contains("Starting KeyRex") && !log.contains("hunter2"));
}

#[test]
fn codes_are_set_up_from_a_picture() {
    let env = Environment::new(None);
    let picture = screenshot(&format!("otpauth://totp/GitHub:me?secret={SETUP_KEY}"));
    let path = env.root.path().join("code.png");
    fs::write(&path, &picture).unwrap();
    let path = path.to_str().unwrap();

    let added = env.succeed(&["otp", "add", "github", "--image", path, "--yes"], "");
    assert!(added.contains("Current code") && added.contains("The picture file still holds"));
    assert!(!added.contains(SETUP_KEY));
    assert_eq!(env.load().entries["github"].otp, Some(otp()));

    let piped = ["otp", "add", "gitlab", "--image", "-", "--yes"];
    let added = env.succeed(&piped, &picture);
    assert!(!added.contains("still holds"));
    assert_eq!(env.load().entries["gitlab"].otp, Some(otp()));

    // The question about the unencrypted vault cannot be answered by the picture.
    let error = env.fail(&["otp", "add", "other", "--image", "-"], &picture);
    assert!(error.contains("--yes"));
}

#[test]
fn a_picture_without_a_setup_code_changes_nothing() {
    let env = Environment::new(None);
    let piped = ["otp", "add", "github", "--image", "-", "--yes"];
    for (picture, reason) in [
        (screenshot("https://example.com"), "not for setting up"),
        (b"not a picture".to_vec(), "not a PNG"),
        (Vec::new(), "not a PNG"),
    ] {
        assert!(env.fail(&piped, picture).contains(reason));
    }
    let missing = ["otp", "add", "github", "--image", "missing.png", "--yes"];
    assert!(env.fail(&missing, "").contains("could not be read"));
    assert!(!env.load().entries.contains_key("github"));
}

/// Which also keeps this test from turning on the camera of whoever runs it.
#[test]
fn the_camera_stays_off_without_a_terminal() {
    let env = Environment::new(None);
    let error = env.fail(&["otp", "add", "github", "--camera", "--yes"], "");
    assert!(error.contains("needs a terminal"), "{error}");
}
