//! Two-factor codes: showing, setting up, and removing them.

use crate::camera;
use crate::cli::{OtpArgs, OtpCommand, OtpSource};
use crate::clipboard::{self, ClipboardImage};
use crate::config::UnencryptedOtp;
use crate::crypto;
use crate::otp::{Otp, OtpCode};
use crate::output;
use crate::qr;
use crate::security;
use crate::session;
use crate::vault::Vault;
use crate::viewfinder::{self, Preview};
use colored::Colorize;
use std::error::Error;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::time::SystemTime;
use zeroize::Zeroizing;

/// Longer than any setup key or link, so a wrong file piped in is not read to its end.
const MAX_INPUT: u64 = 16 * 1024;

pub fn handle_otp(
    vault: &mut Vault,
    args: OtpArgs,
    is_encrypted: bool,
    unencrypted_otp: UnencryptedOtp,
) {
    if let Ok(path) = Vault::get_user_vault_path() {
        security::check_file_permissions_warn(&path);
    }
    let result = match args.command {
        Some(OtpCommand::Add {
            key,
            source,
            preview,
            replace,
            yes,
        }) => {
            let stdin = source.stdin || source.image.as_deref() == Some(Path::new("-"));
            check_encryption(is_encrypted, unencrypted_otp, stdin, yes).and_then(|proceed| {
                if !proceed || !add(vault, &key, replace, source, preview, is_encrypted)? {
                    println!("{}", "Cancelled.".yellow());
                }
                Ok(())
            })
        }
        Some(OtpCommand::Remove { key, yes }) => remove(vault, &key, yes, is_encrypted),
        None if args.list => {
            list(vault);
            Ok(())
        }
        None => {
            let key = args
                .key
                .expect("clap requires a key unless listing or using a subcommand");
            show(vault, &key, args.copy)
        }
    };
    if let Err(error) = result {
        eprintln!("{}", format!("✗ {error}").red().bold());
        std::process::exit(1);
    }
}

/// Whether to go ahead and store a setup key in this vault.
fn check_encryption(
    is_encrypted: bool,
    unencrypted_otp: UnencryptedOtp,
    stdin: bool,
    yes: bool,
) -> Result<bool, Box<dyn Error>> {
    if is_encrypted || unencrypted_otp == UnencryptedOtp::Allow {
        return Ok(true);
    }
    if unencrypted_otp == UnencryptedOtp::Refuse {
        return Err("This vault is not encrypted, and your settings do not allow two-factor secrets in it. Run 'keyrex encrypt' first.".into());
    }
    if yes {
        return Ok(true);
    }
    eprintln!(
        "{}",
        "⚠ This vault is not encrypted: anyone who can read the file could generate your codes. 'keyrex encrypt' protects it."
            .yellow()
            .bold()
    );
    if stdin {
        // The answer would be read from the setup key.
        return Err("Pass --yes to store the setup key unencrypted".into());
    }
    Ok(output::confirm("Store the setup key unencrypted? [y/N]")?)
}

/// Where a setup key is read from.
enum Source {
    Camera(Option<String>),
    /// `-` is standard input.
    Picture(PathBuf),
    Clipboard,
    Stdin,
    Prompt,
}

impl From<OtpSource> for Option<Source> {
    fn from(source: OtpSource) -> Self {
        let camera = source.camera.map(Source::Camera);
        camera
            .or(source.image.map(Source::Picture))
            .or(source.clipboard.then_some(Source::Clipboard))
            .or(source.stdin.then_some(Source::Stdin))
    }
}

/// Let the user pick. `None` if they would rather not.
fn choose_source(key: &str, offer_camera: bool) -> io::Result<Option<Source>> {
    if !viewfinder::is_available() {
        return Ok(Some(Source::Prompt));
    }
    let mut choices = vec![
        (
            "Read a picture or screenshot file",
            Source::Picture(PathBuf::new()),
        ),
        ("Read a copied screenshot", Source::Clipboard),
        ("Type or paste the setup key", Source::Prompt),
    ];
    if offer_camera && !camera::list().is_empty() {
        let label = "Scan the QR code with the camera";
        choices.insert(0, (label, Source::Camera(None)));
    }
    println!("How do you want to set up two-factor codes for '{key}'?");
    for (index, (label, _)) in choices.iter().enumerate() {
        println!("  {}. {label}", index + 1);
    }
    loop {
        let Some(answer) = ask("Choice [1]: ")? else {
            return Ok(None);
        };
        let number = if answer.is_empty() {
            Ok(1)
        } else {
            answer.parse::<usize>()
        };
        match number {
            Ok(number) if (1..=choices.len()).contains(&number) => {
                let (_, source) = choices.swap_remove(number - 1);
                if !matches!(source, Source::Picture(_)) {
                    return Ok(Some(source));
                }
                return Ok(ask("Picture file: ")?
                    .filter(|path| !path.is_empty())
                    .map(|path| Source::Picture(typed_path(&path))));
            }
            _ => println!("Enter a number from 1 to {}.", choices.len()),
        }
    }
}

/// `None` at the end of input.
fn ask(prompt: &str) -> io::Result<Option<String>> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer)? == 0 {
        println!();
        return Ok(None);
    }
    Ok(Some(answer.trim().to_owned()))
}

/// A path as typed, or as terminals write it when a file is dragged into them: quoted for a
/// shell, which is not there to take the quotes off again.
fn typed_path(text: &str) -> PathBuf {
    let quoted = ['\'', '"'].iter().find_map(|quote| {
        let inner = text.strip_prefix(*quote)?.strip_suffix(*quote)?;
        Some(PathBuf::from(inner))
    });
    if let Some(path) = quoted {
        return path;
    }
    let path = PathBuf::from(shellexpand::tilde(text).as_ref());
    if cfg!(unix) && !path.exists() {
        let mut plain = String::with_capacity(text.len());
        let mut letters = text.chars();
        while let Some(letter) = letters.next() {
            plain.extend(if letter == '\\' {
                letters.next()
            } else {
                Some(letter)
            });
        }
        return PathBuf::from(shellexpand::tilde(&plain).as_ref());
    }
    path
}

/// `None` if the user cancels.
fn read_setup_key(source: Source, preview: Preview) -> Result<Option<Otp>, Box<dyn Error>> {
    Ok(Some(match source {
        Source::Camera(name) => return scan(name, preview),
        Source::Picture(path) if path == Path::new("-") => qr::read_from(io::stdin().lock())?,
        Source::Picture(path) => qr::read_file(&path)?,
        Source::Clipboard => match clipboard::paste_image()? {
            ClipboardImage::Encoded(bytes) => qr::read_bytes(&bytes)?,
            ClipboardImage::Rgba {
                width,
                height,
                pixels,
            } => qr::read_rgba(width, height, pixels)?,
        },
        Source::Stdin => {
            let mut input = Zeroizing::new(String::with_capacity(MAX_INPUT as usize));
            io::stdin().take(MAX_INPUT).read_to_string(&mut input)?;
            Otp::parse(&input)?
        }
        Source::Prompt => Otp::parse(&Zeroizing::new(crypto::prompt_password(
            "Setup key or otpauth:// link: ",
        )?))?,
    }))
}

fn scan(name: Option<String>, preview: Preview) -> Result<Option<Otp>, Box<dyn Error>> {
    // Turning the camera on only to find that there is nothing to show it in would be rude.
    if !viewfinder::is_available() {
        return Err("The camera needs a terminal to show its picture in".into());
    }
    let (events, received) = sync_channel(1);
    let _camera = camera::start(name, move |event| {
        // A frame the terminal has no time for is skipped. Anything else has to arrive.
        if let Err(TrySendError::Full(event)) = events.try_send(event) {
            if !matches!(event, camera::ScanEvent::Frame(_)) {
                let _ = events.send(event);
            }
        }
    })?;
    viewfinder::show(&received, preview)
}

/// Whether codes were set up. If not, the user changed their mind.
fn add(
    vault: &mut Vault,
    key: &str,
    replace: bool,
    source: OtpSource,
    preview: Preview,
    is_encrypted: bool,
) -> Result<bool, Box<dyn Error>> {
    // Do not ask for a secret only to refuse it.
    let existing = vault.entries.get(key);
    if existing.is_some_and(|entry| entry.otp.is_some()) && !replace {
        return Err(format!(
            "Entry '{key}' already has two-factor codes. Use --replace to set up new ones."
        )
        .into());
    }
    let mut given: Option<Source> = source.into();
    let has_menu = given.is_none();
    let mut offer_camera = true;
    let (otp, leftover) = loop {
        let source = match given.take() {
            Some(source) => source,
            None => match choose_source(key, offer_camera)? {
                Some(source) => source,
                None => return Ok(false),
            },
        };
        let is_camera = matches!(source, Source::Camera(_));
        let leftover = match &source {
            Source::Picture(path) if path != Path::new("-") => Some("picture file"),
            Source::Clipboard => Some("copied screenshot"),
            _ => None,
        };
        match read_setup_key(source, preview) {
            Ok(Some(otp)) => break (otp, leftover),
            Ok(None) => return Ok(false),
            // The other ways need no camera, nor permission to use one.
            Err(error) if is_camera && has_menu => {
                eprintln!("{}", format!("⚠ {error}.").yellow());
                offer_camera = false;
            }
            Err(error) => return Err(error),
        }
    };
    // Without a working clock the codes would be useless, so find out before saving.
    let code = otp.code_at(SystemTime::now())?;
    let created = vault.set_otp(key, otp, replace)?;
    session::save_vault(vault, is_encrypted);

    let message = if created {
        format!("✓ Added entry '{key}' with two-factor codes")
    } else {
        format!("✓ Set up two-factor codes for '{key}'")
    };
    println!("{}", message.green().bold());
    println!("Current code: {}", code.grouped().bold());
    println!("Enter it on the site to finish, and keep the site's recovery codes somewhere safe.");
    if let Some(leftover) = leftover {
        let warning = format!(
            "⚠ The {leftover} still holds the setup key. Delete it: anyone who finds it can generate your codes."
        );
        println!("{}", warning.yellow());
    }
    Ok(true)
}

fn remove(
    vault: &mut Vault,
    key: &str,
    yes: bool,
    is_encrypted: bool,
) -> Result<(), Box<dyn Error>> {
    // Fails before asking if there is nothing to remove. Nothing is saved until the end.
    vault.remove_otp(key)?;
    if !yes
        && !output::confirm(&format!(
            "Remove the two-factor codes of '{key}'? You may lose access to the account if it still asks for them. [y/N]"
        ))?
    {
        println!("{}", "Cancelled.".yellow());
        return Ok(());
    }
    session::save_vault(vault, is_encrypted);
    println!(
        "{}",
        format!("✓ Removed the two-factor codes of '{key}'")
            .green()
            .bold()
    );
    Ok(())
}

fn list(vault: &Vault) {
    let mut keys: Vec<_> = vault
        .entries
        .values()
        .filter(|entry| entry.otp.is_some())
        .map(|entry| entry.key.as_str())
        .collect();
    keys.sort_unstable();
    if keys.is_empty() {
        println!("No entries have two-factor codes.");
    }
    for key in keys {
        println!("{key}");
    }
}

/// Only the code goes to stdout, so scripts can use it as it is.
fn show(vault: &mut Vault, key: &str, copy: bool) -> Result<(), Box<dyn Error>> {
    let entry = vault
        .get_entry(key)
        .ok_or_else(|| format!("Entry '{key}' not found"))?;
    let otp = entry.otp.as_ref().ok_or_else(|| {
        format!("Entry '{key}' has no two-factor codes. Use 'keyrex otp add {key}' to set them up.")
    })?;
    let OtpCode { code, seconds_left } = otp.code_at(SystemTime::now())?;
    if copy {
        clipboard::copy_text(&code)
            .map_err(|error| format!("Failed to copy to clipboard: {error}"))?;
        println!(
            "{}",
            format!("✓ Code copied to clipboard (expires in {seconds_left} s)")
                .green()
                .bold()
        );
    } else {
        println!("{}", *code);
        eprintln!("{}", format!("Expires in {seconds_left} s").bright_black());
    }
    if let Err(error) = vault.record_access() {
        tracing::debug!(%error, "Could not record vault access time");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dragged_and_typed_paths_are_understood() {
        let is = |text: &str, path: &str| assert_eq!(typed_path(text), PathBuf::from(path));
        is("code.png", "code.png");
        is("'/tmp/my code.png'", "/tmp/my code.png");
        is("\"/tmp/my code.png\"", "/tmp/my code.png");
        is("'", "'");
        #[cfg(unix)]
        {
            is("/tmp/my\\ code\\(1\\).png", "/tmp/my code(1).png");
            assert!(!typed_path("~/code.png").starts_with("~"));
            // A name that really has a backslash.
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("a\\b.png");
            std::fs::write(&path, "").unwrap();
            assert_eq!(typed_path(path.to_str().unwrap()), path);
        }
    }
}
