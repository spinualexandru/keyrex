//! CRUD (Create, Read, Update, Delete) operations for vault entries

use crate::clipboard;
use crate::output;
use crate::security;
use crate::session;
use crate::vault::Vault;
use colored::Colorize;

pub fn handle_add(vault: &mut Vault, key: String, value: String, is_encrypted: bool) {
    // Check file permissions before CRUD operation
    if let Ok(path) = Vault::get_user_vault_path() {
        security::check_file_permissions_warn(&path);
    }
    if vault.entries.contains_key(&key) {
        eprintln!(
            "{}",
            format!(
                "✗ Entry '{}' already exists. Use 'update' to modify it.",
                key
            )
            .red()
            .bold()
        );
        std::process::exit(1);
    }

    match vault.add_entry(key.clone(), value) {
        Ok(()) => {
            session::save_vault(vault, is_encrypted);
            println!("{}", format!("✓ Added entry '{}'", key).green().bold());
        }
        Err(e) => {
            eprintln!("{}", format!("✗ Failed to add entry: {}", e).red().bold());
            std::process::exit(1);
        }
    }
}

pub fn handle_get(vault: &mut Vault, key: String, copy: bool) {
    // Check file permissions before CRUD operation
    if let Ok(path) = Vault::get_user_vault_path() {
        security::check_file_permissions_warn(&path);
    }
    if let Some(entry) = vault.get_entry(&key) {
        if entry.value.is_empty() && entry.otp.is_some() {
            eprintln!(
                "{}",
                format!(
                    "✗ Entry '{key}' has two-factor codes but no value. Use 'keyrex otp {key}' for a code."
                )
                .red()
                .bold()
            );
            std::process::exit(1);
        }
        if copy {
            match clipboard::copy_text(&entry.value) {
                Ok(()) => {
                    println!("{}", "✓ Value copied to clipboard".green().bold());
                    record_access(vault);
                    return; // Exit without printing value (secure)
                }
                Err(e) => {
                    eprintln!(
                        "{}",
                        format!("✗ Failed to copy to clipboard: {}", e).red().bold()
                    );
                    std::process::exit(1);
                }
            }
        }
        println!("{}", entry.value);
        record_access(vault);
    } else {
        eprintln!("{}", format!("✗ Entry '{}' not found", key).red().bold());
        std::process::exit(1);
    }
}

/// The value was already shown, so failing to record the access time is not an error.
fn record_access(vault: &Vault) {
    if let Err(error) = vault.record_access() {
        tracing::debug!(%error, "Could not record vault access time");
    }
}

pub fn handle_update(vault: &mut Vault, key: String, value: String, is_encrypted: bool) {
    // Check file permissions before CRUD operation
    if let Ok(path) = Vault::get_user_vault_path() {
        security::check_file_permissions_warn(&path);
    }

    match vault.update_entry(&key, value) {
        Ok(()) => {
            session::save_vault(vault, is_encrypted);
            println!("{}", format!("✓ Updated entry '{}'", key).green().bold());
        }
        Err(e) => {
            eprintln!("{}", format!("✗ {}", e).red().bold());
            std::process::exit(1);
        }
    }
}

pub fn handle_remove(vault: &mut Vault, key: String, yes: bool, is_encrypted: bool) {
    // Check file permissions before CRUD operation
    if let Ok(path) = Vault::get_user_vault_path() {
        security::check_file_permissions_warn(&path);
    }
    let Some(entry) = vault.entries.get(&key) else {
        eprintln!("{}", format!("✗ Entry '{}' not found", key).red().bold());
        std::process::exit(1);
    };

    if !yes {
        let question = if entry.otp.is_some() {
            format!("Remove entry '{key}' and its two-factor codes? You may lose access to the account if it still asks for them. [y/N]")
        } else {
            format!("Remove entry '{key}'? [y/N]")
        };
        match output::confirm(&question) {
            Ok(true) => {}
            Ok(false) => {
                println!("{}", "Cancelled.".yellow());
                return;
            }
            Err(e) => {
                eprintln!(
                    "{}",
                    format!("✗ Failed to read confirmation: {}", e).red().bold()
                );
                std::process::exit(1);
            }
        }
    }

    vault.remove_entry(&key);
    session::save_vault(vault, is_encrypted);
    println!("{}", format!("✓ Removed entry '{}'", key).green().bold());
}
