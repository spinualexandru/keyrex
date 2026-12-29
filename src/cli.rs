//! Command-line interface definitions
//!
//! This module defines the CLI structure using clap's derive API.
//! It includes all command definitions and their arguments.

use crate::backup::ConflictPolicy;
use crate::viewfinder::Preview;
use clap::{Args, Parser, Subcommand, ValueHint};
use clap_complete::Shell;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "keyrex")]
#[command(about = "A secure and simple key-value vault for your secrets", long_about = None)]
#[command(version)]
pub struct Cli {
    /// Path to configuration file
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    #[clap(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    #[command(about = "Add a new entry to KeyRex")]
    Add {
        #[arg(help = "The key for the entry")]
        key: String,
        #[arg(help = "The value to store")]
        value: String,
    },

    #[command(about = "Get an entry from KeyRex")]
    Get {
        #[arg(help = "The key to retrieve")]
        key: String,
        #[arg(short, long, help = "Copy value to clipboard (if available)")]
        copy: bool,
    },

    #[command(about = "Update an existing entry in KeyRex")]
    Update {
        #[arg(help = "The key to update")]
        key: String,
        #[arg(help = "The new value")]
        value: String,
    },

    #[command(about = "Remove an entry from KeyRex")]
    Remove {
        #[arg(help = "The key to remove")]
        key: String,
        #[arg(short, long, help = "Skip confirmation prompt")]
        yes: bool,
    },

    #[command(about = "List all entries in KeyRex")]
    List {
        #[arg(short, long, help = "Show values (default: keys only)")]
        values: bool,
        #[arg(short, long, help = "Sort entries alphabetically")]
        sort: bool,
    },

    #[command(about = "Search for entries by key or value")]
    Search {
        #[arg(help = "Pattern to search for")]
        pattern: String,
        #[arg(short, long, help = "Show values in results")]
        values: bool,
    },

    #[command(about = "Tag entries, find entries by tag, or manage tags")]
    Tag(TagArgs),

    #[command(about = "Show two-factor (2FA) codes, or set them up")]
    Otp(OtpArgs),

    #[command(about = "Export, restore, or merge portable vault backups")]
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },

    #[command(about = "Show KeyRex statistics and information")]
    Info,

    #[command(about = "Clear all entries from KeyRex")]
    Clear {
        #[arg(short, long, help = "Skip confirmation prompt")]
        yes: bool,
    },

    #[command(about = "Generate or install shell completions")]
    Completions {
        #[command(subcommand)]
        command: CompletionCommand,
    },

    #[command(about = "List keys only (for shell completion)", hide = true)]
    Keys,

    #[command(about = "Enable encryption on the KeyRex vault")]
    Encrypt,

    #[command(about = "Disable encryption on the KeyRex vault")]
    Decrypt,
}

#[derive(Subcommand, Debug)]
pub enum VaultCommand {
    #[command(about = "Export a logical backup (encrypted by default)")]
    Export {
        #[arg(value_name = "PATH", value_hint = ValueHint::FilePath,
            help = "Output file; defaults to keyrex-vault-<UTC timestamp>.json in the current directory")]
        path: Option<PathBuf>,
        #[arg(
            long,
            alias = "plain",
            help = "Export readable JSON containing plaintext secrets"
        )]
        plaintext: bool,
    },
    #[command(about = "Restore a backup, or merge it into the configured vault")]
    Import {
        #[arg(value_name = "PATH", value_hint = ValueHint::FilePath, help = "Backup file to import")]
        path: PathBuf,
        #[arg(
            long,
            conflicts_with = "merge",
            help = "Replace an existing vault after saving a recovery copy"
        )]
        replace: bool,
        #[arg(
            long,
            help = "Combine entries while keeping the local vault password and metadata"
        )]
        merge: bool,
        #[arg(
            long,
            value_enum,
            default_value = "error",
            requires = "merge",
            help = "How to handle duplicate keys during a merge; overwrite replaces values and tags"
        )]
        on_conflict: ConflictPolicy,
        #[arg(
            short,
            long,
            help = "Skip confirmation before storing currently encrypted secrets unencrypted"
        )]
        yes: bool,
    },
}

#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct TagArgs {
    #[arg(
        value_name = "NAME",
        required_unless_present = "list",
        help = "Entry name when editing tags; tag name when querying"
    )]
    pub name: Option<String>,

    #[arg(value_name = "TAG", help = "Tag to add, replace with, or detach")]
    pub tag: Option<String>,

    #[arg(long, conflicts_with_all = ["name", "tag", "replace", "remove", "include_keys"],
        help = "List all tags alphabetically")]
    pub list: bool,

    #[arg(long, requires = "tag", conflicts_with_all = ["remove", "include_keys"],
        help = "Replace all tags on the entry with TAG")]
    pub replace: bool,

    #[arg(
        long,
        conflicts_with = "include_keys",
        help = "Detach TAG from the entry, or all tags if TAG is omitted"
    )]
    pub remove: bool,

    #[arg(
        long,
        conflicts_with = "tag",
        help = "Include stored secret values in tag query results"
    )]
    pub include_keys: bool,

    #[command(subcommand)]
    pub command: Option<TagCommand>,
}

#[derive(Subcommand, Debug)]
pub enum TagCommand {
    #[command(about = "Rename a tag on every entry (merges into an existing tag)")]
    Rename { old: String, new: String },

    #[command(about = "Remove a tag from every entry, keeping the entries")]
    Remove { tag: String },
}

#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct OtpArgs {
    #[arg(
        value_name = "KEY",
        required_unless_present = "list",
        help = "The entry whose current code to show"
    )]
    pub key: Option<String>,

    #[arg(
        short,
        long,
        help = "Copy the code to the clipboard instead of printing it"
    )]
    pub copy: bool,

    #[arg(long, conflicts_with_all = ["key", "copy"],
        help = "List the entries that have two-factor codes")]
    pub list: bool,

    #[command(subcommand)]
    pub command: Option<OtpCommand>,
}

/// Setup keys are never arguments: those end up in the shell history and process list.
#[derive(Subcommand, Debug)]
pub enum OtpCommand {
    #[command(
        about = "Set up two-factor codes for an entry, creating it if needed",
        long_about = "Set up two-factor codes for an entry, creating it if needed.\n\n\
            Reads the QR code the site shows, with the camera or from a picture, or asks for the \
            setup key or otpauth:// link next to it. Then prints the current code so you can \
            confirm it on the site. Without an option, asks which of these to use."
    )]
    Add {
        #[arg(help = "The entry to set up")]
        key: String,
        #[command(flatten)]
        source: OtpSource,
        #[arg(
            long,
            value_enum,
            default_value_t,
            value_name = "STYLE",
            help = "How to show the camera's picture in the terminal"
        )]
        preview: Preview,
        #[arg(long, help = "Replace the codes the entry already has")]
        replace: bool,
        #[arg(
            short,
            long,
            help = "Skip confirmation before storing the setup key in an unencrypted vault"
        )]
        yes: bool,
    },

    #[command(about = "Remove the two-factor codes of an entry, keeping its value")]
    Remove {
        #[arg(help = "The entry to remove codes from")]
        key: String,
        #[arg(short, long, help = "Skip confirmation prompt")]
        yes: bool,
    },
}

/// Where the setup key comes from. Asked for if none is given.
#[derive(Args, Debug, Default)]
#[group(multiple = false)]
pub struct OtpSource {
    #[arg(
        long,
        value_name = "CAMERA",
        num_args = 0..=1,
        // `--camera github` would otherwise take the entry for a camera.
        require_equals = true,
        help = "Scan the QR code with the camera, or with a certain one: --camera=/dev/video2"
    )]
    pub camera: Option<Option<String>>,
    #[arg(
        long,
        value_name = "FILE",
        value_hint = ValueHint::FilePath,
        help = "Read the QR code from a picture or screenshot (\"-\" for standard input)"
    )]
    pub image: Option<PathBuf>,
    #[arg(long, help = "Read the QR code from a copied screenshot")]
    pub clipboard: bool,
    #[arg(long, help = "Read the setup key or link from standard input")]
    pub stdin: bool,
}

#[derive(Subcommand, Debug, Clone, Copy)]
pub enum CompletionCommand {
    #[command(about = "Generate Bash completions to stdout")]
    Bash,

    #[command(about = "Generate Elvish completions to stdout")]
    Elvish,

    #[command(about = "Generate Fish completions to stdout")]
    Fish,

    #[command(
        name = "powershell",
        about = "Generate PowerShell completions to stdout"
    )]
    PowerShell,

    #[command(about = "Generate Zsh completions to stdout")]
    Zsh,

    #[command(about = "Install completions for the current or selected shell")]
    Install {
        #[arg(
            long,
            value_enum,
            help = "Shell to install for; detects the current shell when omitted"
        )]
        shell: Option<Shell>,

        #[arg(
            long,
            help = "Replace an existing completion file not managed by KeyRex"
        )]
        force: bool,
    },
}

impl CompletionCommand {
    /// Return the shell selected by a completion generation command.
    pub fn generation_shell(self) -> Option<Shell> {
        match self {
            Self::Bash => Some(Shell::Bash),
            Self::Elvish => Some(Shell::Elvish),
            Self::Fish => Some(Shell::Fish),
            Self::PowerShell => Some(Shell::PowerShell),
            Self::Zsh => Some(Shell::Zsh),
            Self::Install { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper to parse CLI arguments
    fn parse_cli(args: &[&str]) -> Result<Cli, clap::error::Error> {
        let mut cli_args = vec!["keyrex"];
        cli_args.extend(args);
        Cli::try_parse_from(cli_args)
    }

    #[test]
    fn test_vault_transfer_arguments() {
        let Command::Vault {
            command: VaultCommand::Export { path, plaintext },
        } = parse_cli(&["vault", "export"]).unwrap().command
        else {
            panic!("Expected export");
        };
        assert!(path.is_none());
        assert!(!plaintext);
        let Command::Vault {
            command: VaultCommand::Export { path, plaintext },
        } = parse_cli(&["vault", "export", "backup.json", "--plaintext"])
            .unwrap()
            .command
        else {
            panic!("Expected plaintext export");
        };
        assert_eq!(path, Some(PathBuf::from("backup.json")));
        assert!(plaintext);
        let Command::Vault {
            command:
                VaultCommand::Import {
                    path,
                    replace,
                    merge,
                    on_conflict,
                    yes,
                },
        } = parse_cli(&["vault", "import", "backup.json"])
            .unwrap()
            .command
        else {
            panic!("Expected import");
        };
        assert_eq!(path, PathBuf::from("backup.json"));
        assert!(!replace && !merge && !yes);
        assert_eq!(on_conflict, ConflictPolicy::Error);
        let Command::Vault {
            command: VaultCommand::Import { yes, .. },
        } = parse_cli(&["vault", "import", "backup.json", "--replace", "-y"])
            .unwrap()
            .command
        else {
            panic!("Expected import with confirmation skipped");
        };
        assert!(yes);
        for policy in ["error", "skip", "overwrite"] {
            assert!(parse_cli(&[
                "vault",
                "import",
                "backup.json",
                "--merge",
                "--on-conflict",
                policy
            ])
            .is_ok());
        }
        assert!(parse_cli(&["vault", "import", "backup.json", "--replace"]).is_ok());
    }

    #[test]
    fn test_vault_transfer_invalid_arguments() {
        for args in [
            vec!["vault"],
            vec!["vault", "import"],
            vec!["vault", "import", "backup.json", "--merge", "--replace"],
            vec!["vault", "import", "backup.json", "--on-conflict", "skip"],
            vec![
                "vault",
                "import",
                "backup.json",
                "--merge",
                "--on-conflict",
                "invalid",
            ],
        ] {
            assert!(parse_cli(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn test_tag_commands() {
        for args in [
            vec!["tag", "mistral", "ai"],
            vec!["tag", "mistral", "europe", "--replace"],
            vec!["tag", "mistral", "ai", "--remove"],
            vec!["tag", "mistral", "--remove"],
            vec!["tag", "--list"],
            vec!["tag", "ai"],
            vec!["tag", "ai", "--include-keys"],
            vec!["tag", "rename", "aii", "ai"],
            vec!["tag", "remove", "ai"],
        ] {
            assert!(
                matches!(parse_cli(&args).unwrap().command, Command::Tag(_)),
                "{args:?}"
            );
        }
        let Command::Tag(args) = parse_cli(&["tag", "--", "rename", "ai"]).unwrap().command else {
            panic!("Expected Tag command");
        };
        assert_eq!(args.name.as_deref(), Some("rename"));
        assert_eq!(args.tag.as_deref(), Some("ai"));
        assert!(args.command.is_none());
    }

    #[test]
    fn test_invalid_tag_commands() {
        for args in [
            vec!["tag"],
            vec!["tag", "--remove"],
            vec!["tag", "--include-keys"],
            vec!["tag", "mistral", "--replace"],
            vec!["tag", "--list", "ai"],
            vec!["tag", "--list", "--remove"],
            vec!["tag", "--list", "--include-keys"],
            vec!["tag", "mistral", "ai", "--replace", "--remove"],
            vec!["tag", "mistral", "ai", "--include-keys"],
            vec!["tag", "mistral", "--remove", "--include-keys"],
            vec!["tag", "mistral", "ai", "europe"],
            vec!["tag", "rename", "ai"],
            vec!["tag", "remove"],
            vec!["tag", "--list", "remove", "ai"],
            vec!["tag", "--remove", "rename", "aii", "ai"],
        ] {
            assert!(
                parse_cli(&args).is_err(),
                "Accepted invalid command: {args:?}"
            );
        }
    }

    // Basic command parsing tests
    #[test]
    fn test_parse_add_command() {
        let cli = parse_cli(&["add", "mykey", "myvalue"]).unwrap();
        match cli.command {
            Command::Add { key, value } => {
                assert_eq!(key, "mykey");
                assert_eq!(value, "myvalue");
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_parse_get_command() {
        let cli = parse_cli(&["get", "mykey"]).unwrap();
        match cli.command {
            Command::Get { key, copy } => {
                assert_eq!(key, "mykey");
                assert!(!copy);
            }
            _ => panic!("Expected Get command"),
        }
    }

    #[test]
    fn test_parse_get_command_with_copy() {
        let cli = parse_cli(&["get", "mykey", "--copy"]).unwrap();
        match cli.command {
            Command::Get { key, copy } => {
                assert_eq!(key, "mykey");
                assert!(copy);
            }
            _ => panic!("Expected Get command with copy"),
        }
    }

    #[test]
    fn test_parse_get_command_with_copy_short() {
        let cli = parse_cli(&["get", "mykey", "-c"]).unwrap();
        match cli.command {
            Command::Get { key, copy } => {
                assert_eq!(key, "mykey");
                assert!(copy);
            }
            _ => panic!("Expected Get command with copy"),
        }
    }

    #[test]
    fn test_parse_update_command() {
        let cli = parse_cli(&["update", "mykey", "newvalue"]).unwrap();
        match cli.command {
            Command::Update { key, value } => {
                assert_eq!(key, "mykey");
                assert_eq!(value, "newvalue");
            }
            _ => panic!("Expected Update command"),
        }
    }

    #[test]
    fn test_parse_remove_command() {
        let cli = parse_cli(&["remove", "mykey"]).unwrap();
        match cli.command {
            Command::Remove { key, yes } => {
                assert_eq!(key, "mykey");
                assert!(!yes);
            }
            _ => panic!("Expected Remove command"),
        }
    }

    #[test]
    fn test_parse_remove_command_with_yes() {
        let cli = parse_cli(&["remove", "mykey", "--yes"]).unwrap();
        match cli.command {
            Command::Remove { key, yes } => {
                assert_eq!(key, "mykey");
                assert!(yes);
            }
            _ => panic!("Expected Remove command with yes"),
        }
    }

    #[test]
    fn test_parse_remove_command_with_yes_short() {
        let cli = parse_cli(&["remove", "mykey", "-y"]).unwrap();
        match cli.command {
            Command::Remove { key, yes } => {
                assert_eq!(key, "mykey");
                assert!(yes);
            }
            _ => panic!("Expected Remove command with yes"),
        }
    }

    #[test]
    fn otp_arguments() {
        let otp = |args: &[&str]| match parse_cli(&[&["otp"], args].concat()).map(|c| c.command) {
            Ok(Command::Otp(args)) => Ok(args),
            Ok(_) => panic!("Expected otp"),
            Err(error) => Err(error),
        };
        let args = otp(&["github", "-c"]).unwrap();
        assert_eq!(args.key.as_deref(), Some("github"));
        assert!(args.copy && !args.list && args.command.is_none());
        assert!(otp(&["--list"]).unwrap().list);
        assert!(otp(&[]).is_err());
        assert!(otp(&["github", "--list"]).is_err());

        assert!(matches!(
            otp(&["add", "github", "--replace", "--stdin", "-y"]).unwrap().command,
            Some(OtpCommand::Add { key, replace: true, source, yes: true, preview: Preview::Auto })
                if key == "github" && source.stdin
        ));
        assert!(matches!(
            otp(&["remove", "github"]).unwrap().command,
            Some(OtpCommand::Remove { key, yes: false }) if key == "github"
        ));
        let source = |args: &[&str]| match otp(&[&["add"], args].concat()).map(|it| it.command) {
            Ok(Some(OtpCommand::Add { key, source, .. })) if key == "github" => Ok(source),
            Ok(_) => panic!("Expected otp add github"),
            Err(error) => Err(error),
        };
        // The entry is not mistaken for a camera, whichever comes first.
        for args in [["--camera", "github"], ["github", "--camera"]] {
            assert_eq!(source(&args).unwrap().camera, Some(None));
        }
        assert_eq!(
            source(&["--camera=/dev/video2", "github"]).unwrap().camera,
            Some(Some("/dev/video2".into()))
        );
        assert_eq!(
            source(&["github", "--image", "-"]).unwrap().image,
            Some("-".into())
        );
        assert!(source(&["github", "--clipboard"]).unwrap().clipboard);
        assert!(source(&["github", "--clipboard", "--camera"]).is_err());
        assert!(source(&["github", "--stdin", "--image", "x.png"]).is_err());
        assert!(source(&["github", "--preview", "ascii"]).is_ok());
        // A setup key on the command line would stay in the shell history.
        assert!(otp(&["add", "github", "JBSWY3DPEHPK3PXP"]).is_err());
        // Entries named like a subcommand stay reachable, as with `tag`.
        assert_eq!(otp(&["--", "add"]).unwrap().key.as_deref(), Some("add"));
    }

    #[test]
    fn test_parse_list_command() {
        let cli = parse_cli(&["list"]).unwrap();
        match cli.command {
            Command::List { values, sort } => {
                assert!(!values, "secrets are only listed on request");
                assert!(!sort);
            }
            _ => panic!("Expected List command"),
        }
    }

    #[test]
    fn test_parse_list_command_with_values() {
        let cli = parse_cli(&["list", "--values"]).unwrap();
        match cli.command {
            Command::List { values, sort } => {
                assert!(values);
                assert!(!sort);
            }
            _ => panic!("Expected List command"),
        }
    }

    #[test]
    fn test_parse_list_command_with_sort() {
        let cli = parse_cli(&["list", "--sort"]).unwrap();
        match cli.command {
            Command::List { values, sort } => {
                assert!(!values);
                assert!(sort);
            }
            _ => panic!("Expected List command with sort"),
        }
    }

    #[test]
    fn test_parse_list_command_with_sort_short() {
        let cli = parse_cli(&["list", "-s"]).unwrap();
        match cli.command {
            Command::List { values, sort } => {
                assert!(!values);
                assert!(sort);
            }
            _ => panic!("Expected List command with sort"),
        }
    }

    #[test]
    fn test_parse_search_command() {
        let cli = parse_cli(&["search", "pattern"]).unwrap();
        match cli.command {
            Command::Search { pattern, values } => {
                assert_eq!(pattern, "pattern");
                assert!(!values);
            }
            _ => panic!("Expected Search command"),
        }
    }

    #[test]
    fn test_parse_search_command_with_values() {
        let cli = parse_cli(&["search", "pattern", "--values"]).unwrap();
        match cli.command {
            Command::Search { pattern, values } => {
                assert_eq!(pattern, "pattern");
                assert!(values);
            }
            _ => panic!("Expected Search command with values"),
        }
    }

    #[test]
    fn test_parse_search_command_with_values_short() {
        let cli = parse_cli(&["search", "pattern", "-v"]).unwrap();
        match cli.command {
            Command::Search { pattern, values } => {
                assert_eq!(pattern, "pattern");
                assert!(values);
            }
            _ => panic!("Expected Search command with values"),
        }
    }

    #[test]
    fn test_parse_info_command() {
        let cli = parse_cli(&["info"]).unwrap();
        match cli.command {
            Command::Info => {
                // Success - Info has no arguments
            }
            _ => panic!("Expected Info command"),
        }
    }

    #[test]
    fn test_parse_clear_command() {
        let cli = parse_cli(&["clear"]).unwrap();
        match cli.command {
            Command::Clear { yes } => {
                assert!(!yes);
            }
            _ => panic!("Expected Clear command"),
        }
    }

    #[test]
    fn test_parse_clear_command_with_yes() {
        let cli = parse_cli(&["clear", "--yes"]).unwrap();
        match cli.command {
            Command::Clear { yes } => {
                assert!(yes);
            }
            _ => panic!("Expected Clear command with yes"),
        }
    }

    #[test]
    fn test_parse_encrypt_command() {
        let cli = parse_cli(&["encrypt"]).unwrap();
        match cli.command {
            Command::Encrypt => {
                // Success
            }
            _ => panic!("Expected Encrypt command"),
        }
    }

    #[test]
    fn test_parse_decrypt_command() {
        let cli = parse_cli(&["decrypt"]).unwrap();
        match cli.command {
            Command::Decrypt => {
                // Success
            }
            _ => panic!("Expected Decrypt command"),
        }
    }

    #[test]
    fn test_parse_keys_command() {
        let cli = parse_cli(&["keys"]).unwrap();
        match cli.command {
            Command::Keys => {
                // Success
            }
            _ => panic!("Expected Keys command"),
        }
    }

    #[test]
    fn test_parse_with_config_option() {
        let cli = parse_cli(&["--config", "/path/to/config.toml", "info"]).unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("/path/to/config.toml")));
        match cli.command {
            Command::Info => {
                // Success
            }
            _ => panic!("Expected Info command"),
        }
    }

    #[test]
    fn test_parse_with_config_option_long() {
        let cli = parse_cli(&["--config=/path/to/config.toml", "list"]).unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("/path/to/config.toml")));
        match cli.command {
            Command::List { .. } => {
                // Success
            }
            _ => panic!("Expected List command"),
        }
    }

    #[test]
    fn test_parse_add_with_special_characters() {
        let cli = parse_cli(&["add", "api_key!@#$", "value!@#$%^&*()"]).unwrap();
        match cli.command {
            Command::Add { key, value } => {
                assert_eq!(key, "api_key!@#$");
                assert_eq!(value, "value!@#$%^&*()");
            }
            _ => panic!("Expected Add command with special characters"),
        }
    }

    #[test]
    fn test_parse_add_with_spaces() {
        let cli = parse_cli(&["add", "my key", "my value with spaces"]).unwrap();
        match cli.command {
            Command::Add { key, value } => {
                assert_eq!(key, "my key");
                assert_eq!(value, "my value with spaces");
            }
            _ => panic!("Expected Add command with spaces"),
        }
    }

    #[test]
    fn test_parse_search_with_special_pattern() {
        let cli = parse_cli(&["search", "*.example.com"]).unwrap();
        match cli.command {
            Command::Search { pattern, .. } => {
                assert_eq!(pattern, "*.example.com");
            }
            _ => panic!("Expected Search command with special pattern"),
        }
    }

    #[test]
    fn test_parse_missing_required_args_add() {
        let result = parse_cli(&["add", "onlykey"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_missing_required_args_get() {
        let result = parse_cli(&["get"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_missing_required_args_search() {
        let result = parse_cli(&["search"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_invalid_command() {
        let result = parse_cli(&["nonexistent"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_completions_bash() {
        let cli = parse_cli(&["completions", "bash"]).unwrap();
        match cli.command {
            Command::Completions { command } => {
                assert!(matches!(command, CompletionCommand::Bash));
            }
            _ => panic!("Expected Completions command"),
        }
    }

    #[test]
    fn test_parse_completions_zsh() {
        let cli = parse_cli(&["completions", "zsh"]).unwrap();
        match cli.command {
            Command::Completions { command } => {
                assert!(matches!(command, CompletionCommand::Zsh));
            }
            _ => panic!("Expected Completions command"),
        }
    }

    #[test]
    fn test_parse_completions_fish() {
        let cli = parse_cli(&["completions", "fish"]).unwrap();
        match cli.command {
            Command::Completions { command } => {
                assert!(matches!(command, CompletionCommand::Fish));
            }
            _ => panic!("Expected Completions command"),
        }
    }

    #[test]
    fn test_parse_completions_install_with_detection() {
        let cli = parse_cli(&["completions", "install"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Completions {
                command: CompletionCommand::Install {
                    shell: None,
                    force: false
                }
            }
        ));
    }

    #[test]
    fn test_parse_completions_install_with_shell_and_force() {
        let cli =
            parse_cli(&["completions", "install", "--shell", "powershell", "--force"]).unwrap();
        match cli.command {
            Command::Completions {
                command: CompletionCommand::Install { shell, force },
            } => {
                assert_eq!(shell, Some(Shell::PowerShell));
                assert!(force);
            }
            _ => panic!("Expected completions install command"),
        }
    }

    #[test]
    fn test_parse_multiple_flags_list() {
        let cli = parse_cli(&["list", "--sort"]).unwrap();
        match cli.command {
            Command::List { values, sort } => {
                assert!(!values);
                assert!(sort);
            }
            _ => panic!("Expected List command"),
        }
    }

    #[test]
    fn test_parse_config_and_command_order1() {
        let cli = parse_cli(&["--config", "config.toml", "add", "key", "value"]).unwrap();
        assert!(cli.config.is_some());
        match cli.command {
            Command::Add { key, value } => {
                assert_eq!(key, "key");
                assert_eq!(value, "value");
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_parse_config_and_command_order2() {
        let cli = parse_cli(&["add", "--config", "config.toml", "key", "value"]).unwrap();
        assert!(cli.config.is_some());
        match cli.command {
            Command::Add { key, value } => {
                assert_eq!(key, "key");
                assert_eq!(value, "value");
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_parse_empty_key_and_value() {
        // Empty strings are technically valid from CLI parsing perspective
        // Validation happens at the vault level
        let cli = parse_cli(&["add", "", ""]).unwrap();
        match cli.command {
            Command::Add { key, value } => {
                assert_eq!(key, "");
                assert_eq!(value, "");
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_parse_very_long_key_and_value() {
        let long_key = "k".repeat(500);
        let long_value = "v".repeat(70000);
        let cli = parse_cli(&["add", &long_key, &long_value]).unwrap();
        match cli.command {
            Command::Add { key, value } => {
                assert_eq!(key.len(), 500);
                assert_eq!(value.len(), 70000);
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_parse_unicode_key_and_value() {
        let cli = parse_cli(&["add", "key_🔑", "value_🔒"]).unwrap();
        match cli.command {
            Command::Add { key, value } => {
                assert_eq!(key, "key_🔑");
                assert_eq!(value, "value_🔒");
            }
            _ => panic!("Expected Add command with unicode"),
        }
    }
}
