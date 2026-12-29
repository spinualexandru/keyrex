//! Two-factor codes: showing, setting up, and removing them.

use crate::cli::{OtpArgs, OtpCommand};
use crate::clipboard;
use crate::config::UnencryptedOtp;
use crate::crypto;
use crate::otp::{Otp, OtpCode};
use crate::output;
use crate::security;
use crate::session;
use crate::vault::Vault;
use colored::Colorize;
use std::error::Error;
use std::io::{self, Read};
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
            replace,
            stdin,
            yes,
        }) => check_encryption(is_encrypted, unencrypted_otp, stdin, yes).and_then(|proceed| {
            if proceed {
                add(vault, &key, replace, stdin, is_encrypted)
            } else {
                println!("{}", "Cancelled.".yellow());
                Ok(())
            }
        }),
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

fn add(
    vault: &mut Vault,
    key: &str,
    replace: bool,
    stdin: bool,
    is_encrypted: bool,
) -> Result<(), Box<dyn Error>> {
    // Do not ask for a secret only to refuse it.
    let existing = vault.entries.get(key);
    if existing.is_some_and(|entry| entry.otp.is_some()) && !replace {
        return Err(format!(
            "Entry '{key}' already has two-factor codes. Use --replace to set up new ones."
        )
        .into());
    }
    let input = if stdin {
        let mut input = Zeroizing::new(String::with_capacity(MAX_INPUT as usize));
        io::stdin().take(MAX_INPUT).read_to_string(&mut input)?;
        input
    } else {
        Zeroizing::new(crypto::prompt_password("Setup key or otpauth:// link: ")?)
    };
    let otp = Otp::parse(&input)?;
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
    Ok(())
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
