
![KeyRex banner: Secure Rust vault CLI](./assets/banner.webp)

# KeyRex – Secure Local Key-Value Vault in Rust
**KeyRex** is a secure, lightweight key–value vault for managing sensitive information locally written in Rust.
It combines robust encryption, clear operational feedback, and a polished command-line interface to make secret management simple yet reliable.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg)](https://www.rust-lang.org)
[![CI](https://github.com/spinualexandru/keyrex/actions/workflows/ci.yml/badge.svg)](https://github.com/spinualexandru/keyrex/actions/workflows/ci.yml)

---

## Features

*  **Secure Local Storage** — Secrets are stored locally in `~/.keyrex/vault.dat`, never leaving your system.
*  **AES-256 Encryption** — Optional password-protected encryption with industry-standard algorithms.
*  **Elegant CLI** — A clean, color-coded interface designed for usability and clarity.
*  **Desktop App** — The same vault in a window, with auto-lock and a self-clearing clipboard. See [Desktop App](#desktop-app).
*  **Two-Factor Codes** — Generates the 2FA codes of your accounts, offline. See [Two-Factor Codes](#two-factor-codes).
*  **Search & Filter** — Quickly locate entries with pattern-based search.
*  **Vault Analytics** — Track creation, update, and access timestamps.
*  **Safety Mechanisms** — Built-in confirmation for destructive operations and duplicate prevention.
*  **High Performance** — Written in Rust for maximum speed and minimal overhead.

---

## Installation

### From Source (Recommended)

```bash
cargo install --path . --bin keyrex
```

This installs an executable named `keyrex` into your Cargo binary directory.
Ensure this directory is included in your system `PATH`.

The desktop app is a separate program, so the CLI does not depend on it:

```bash
cargo install --path gui --locked
```

This installs `keyrex-gui`.

### From Precompiled Binaries
Download the latest release for your platform from the Releases page. <TODO: add link>

---

## Shell Completions

```console
keyrex completions install
```

---

## Usage

### Basic Commands

| Command                       | Description                         |
| ----------------------------- | ----------------------------------- |
| `keyrex add <key> <value>`    | Add a new entry                     |
| `keyrex get <key>`            | Retrieve a stored value             |
| `keyrex update <key> <value>` | Update an existing entry            |
| `keyrex remove <key>`         | Remove an entry (with confirmation) |

Additional flags:

* `--yes` / `-y`: Skip confirmation
* `--copy` / `-c`: Copy value to clipboard (secure - value won't be printed to stdout)

---

### Listing and Searching

```bash
keyrex list                # Show all keys
keyrex list --values       # Show keys and values
keyrex list --sort         # Sort alphabetically
keyrex search <pattern>    # Search entries
keyrex search <pattern> --values  # Include values in results
```

---

### Tagging

Each entry can have multiple tags:

```bash
keyrex tag mistral ai                 # Add a tag
keyrex tag mistral europe             # Keep ai and add europe
keyrex tag mistral europe --replace   # Replace all tags with europe
keyrex tag mistral ai --remove        # Detach ai from mistral
keyrex tag mistral --remove           # Detach all tags from mistral

keyrex tag --list                     # List all tags alphabetically
keyrex tag ai                         # List entry names tagged ai
keyrex tag ai --include-keys          # Include stored secret values

keyrex tag rename aii ai              # Rename on every entry
keyrex tag remove ai                  # Detach ai everywhere; keep entries
```

Tags are case-sensitive and duplicates are ignored. Quote tags containing spaces,
for example `keyrex tag mistral "european ai"`. Renaming to an existing tag merges
their memberships. Tags disappear from the list when no entries use them; updating
a secret preserves its tags. Existing plaintext and encrypted vaults work without
a migration command.

`rename` and `remove` are tag subcommands. To use either as an entry or tag name,
put options first and use `--`, for example `keyrex tag -- rename ai` or
`keyrex tag --include-keys -- remove`.

---

### Two-Factor Codes

KeyRex can generate the six-digit codes that sites ask for as a second step (TOTP), like an
authenticator app. When a site shows a QR code, scan it, or copy the setup key or `otpauth://`
link it offers next to it:

```bash
keyrex otp add github          # Asks how to read the setup key, then shows a code to confirm it with
keyrex otp github              # Print the current code
keyrex otp github --copy       # Copy it instead
keyrex otp --list              # List entries that have codes
keyrex otp add github --replace  # Set up new codes for the entry
keyrex otp remove github       # Remove the codes, keeping the entry's value
```

`otp add` creates the entry if there is none, so an entry can hold codes and nothing else. To
skip its question, say where the setup key comes from:

```bash
keyrex otp add github --camera           # Hold the QR code in front of the camera
keyrex otp add github --image qr.png     # Read a picture or screenshot (- for standard input)
keyrex otp add github --clipboard        # Read a copied screenshot
keyrex otp add github --stdin < key.txt  # Read the setup key or link as text
```

The camera's picture appears in the terminal: as real pixels in kitty, Ghostty, WezTerm, and
others with the kitty graphics protocol, otherwise as colored half blocks, which need no special
font, or as ASCII. `--preview kitty|blocks|ascii` overrides the choice. With several cameras,
name one: `--camera=/dev/video2` on Linux, `--camera=1` elsewhere.

The corner marks show how close to hold the code. It does not have to line up with them, and they
turn green once it is found.

QR codes are read on your computer and nothing is written to disk. The camera is on only until it
has found the code. A picture keeps holding the setup key, so delete it afterwards.

`add` and `remove` are subcommands. For an entry with such a name use `--`, for example
`keyrex otp -- add`.

Setup keys are never printed by any command, and `list`, `search` and `get` ignore them. Only
`keyrex vault export --plaintext` writes them out readably. Keep the recovery codes the site
gives you as well: without them, losing the vault can mean losing the account.

**Password and codes in one vault** protect you when a site leaks your password or you are
tricked into typing it somewhere, but whoever opens the vault has both. To keep them apart, put
the codes in a vault with another password:

```bash
keyrex --config ~/.config/keyrex/codes.toml otp github
```

**Unencrypted vaults:** anyone who can read the file could generate your codes, so KeyRex asks
before storing a setup key in one. Change that in `config.toml`, or in the desktop app's
preferences, which edit the same setting:

```toml
[otp]
unencrypted = "confirm"  # or "allow", or "refuse"
```

With `refuse`, `keyrex decrypt` and imports that would leave setup keys unencrypted fail too,
even with `--yes`.

**Older versions:** KeyRex 0.4.0 and earlier cannot open a vault that holds codes, because they
would erase them. Update the CLI and the desktop app together. Vaults without codes are not
affected.

---

### Vault Management

```bash
keyrex info       # Display vault metadata
keyrex clear      # Remove all entries (confirmation required)
```

### Portable Backups

```bash
keyrex vault export                          # Encrypted backup in the current directory
keyrex vault export ./backup.json            # Choose an output file
keyrex vault export ./backup.json --plaintext # Readable JSON for interoperability
keyrex vault import ./backup.json            # Restore into a missing vault
keyrex vault import ./backup.json --replace  # Replace an existing or damaged vault
keyrex vault import ./backup.json --merge    # Combine entries; duplicate keys fail
keyrex vault import ./backup.json --merge --on-conflict skip
keyrex vault import ./backup.json --merge --on-conflict overwrite
```

Export prompts for a separate backup password and defaults to
`keyrex-vault-<UTC timestamp>.json`. Exporting an encrypted vault first requires
its current password. Existing backup files are never overwritten. `--plaintext`
exports readable secret values; `--plain` is an alias.

Import uses the vault location selected by `--config` or the default configuration.
A full restore preserves the backup's entries, tags, and vault timestamps. An
encrypted backup becomes an encrypted vault using the backup password; a
plaintext backup becomes a plaintext vault. Restoring with `--replace` works even
when the existing vault is damaged, without requiring its old password.

Merging into an existing vault keeps its password, encryption setting, creation
time, and access time. A changed merge updates the modification time. Duplicate
keys fail before any changes unless `--on-conflict skip` keeps the local entry or
`--on-conflict overwrite` replaces its value and complete tag set. A merge into a
missing vault behaves like a full restore. Merges that change nothing leave the
vault file untouched.

Import asks for confirmation before it would store secrets unencrypted that are
encrypted today: restoring a plaintext backup over an encrypted vault, or merging
an encrypted backup into a plaintext vault. `--yes` skips the question. Declining,
or running without a terminal to answer, exits with an error and leaves the vault
unchanged.

Before modifying an existing vault, import saves its exact contents beside it as
`<vault filename>.pre-import-<UTC timestamp>.bak` and prints that path. These are
native vault recovery copies, so restore one by copying it back to the configured
vault location while KeyRex is closed. A recovery copy keeps the old vault's
protection, so delete it once you no longer need it; `keyrex encrypt` lists any
unencrypted copies still beside the vault. `--on-conflict overwrite` keeps an entry's local
two-factor codes when the backup has none for it. Import rejects symlinked backup files,
invalid entries, duplicate keys or unknown fields inside a backup, and unsupported
formats. Backup and recovery files use owner-only permissions on Unix.

If the configured vault path is a symlink, KeyRex reads and updates the file it
points to and leaves the link in place.

Backups use the versioned [logical backup schema](./ENCRYPTION.md#portable-backup-format).
Machine-specific configuration and vault paths are not included.

---

### Encryption

Enable or disable encryption:

```bash
keyrex encrypt    # Prompts for password setup
keyrex decrypt    # Disables encryption
```

* Encrypted vaults automatically prompt for a password when accessed.
* The password is cached for the session to avoid repeated prompts.
* Encryption uses **AES-256-GCM** with **PBKDF2-HMAC-SHA256** key derivation (600,000 iterations).
* Incorrect passwords trigger a clear and non-ambiguous error message.

---

## Desktop App

`keyrex-gui` opens the same vault as the CLI, using the same configuration file
(`--config <FILE>` works too). Both can be used at once: neither overwrites a change the
other made. Where saving or deleting something would undo such a change, the app asks first.

* Add, edit, rename, delete, tag, and search entries. Search covers keys and tags, not values.
* Copy a value without showing it. It clears from the clipboard after 30 seconds, when the
  vault locks, and when the app quits, and is kept out of clipboard history.
* Reveal one value at a time. It hides again after 30 seconds.
* See and copy [two-factor codes](#two-factor-codes), and set them up in an entry's form:
  with the camera, from a picture you choose, drop, or paste, or by typing the setup key.
* Generate random passwords.
* Change the master password, encrypt a vault, or remove its encryption.
* Lock with the lock button or `Ctrl+L`, and automatically after 5 minutes without input or
  when the computer sleeps or its screen locks.

Other shortcuts: `Ctrl+F` search, `Ctrl+N` add, `Ctrl+E` edit, `Ctrl+C` copy the selected
value, `Ctrl+T` copy its two-factor code, `Ctrl+,` preferences, arrow keys to move through the list. On macOS, use `⌘`.

Vaults may be left unencrypted. The app then shows a small "Not encrypted" label at the bottom
left that explains the risk and can be dismissed, once or for good.

### What it does not protect against

* Malicious software running under your account can read the app's memory, your keystrokes, and
  the clipboard. No desktop app can prevent that.
* The window asks to be left out of screenshots and screen sharing. Windows honors this, recent
  macOS versions may not, and Linux has no such feature.
* A copied value stays on the clipboard if the app is killed or crashes.

### How it is built

The app draws with [Rune](https://github.com/anomalyco/rune), pinned in `gui/Cargo.toml` to one
exact commit because it is new and changes often. Rune's inspector, which lets other programs
drive the window, is left out. All vault code is in the `keyrex` library, shared with the CLI.

---

## Example Workflow

```bash
# Add a secret
$ keyrex add github_token ghp_xxxxxxxxxxxx
✓ Added entry 'github_token'

# List keys alphabetically
$ keyrex list --sort
Vault entries (3):
  api_key
  database_password
  github_token

# Search for a specific key
$ keyrex search github --values
Found 1 matching entries:
  github_token: ghp_xxxxxxxxxxxx

# Retrieve a value securely (copy to clipboard without printing)
$ keyrex get github_token --copy
✓ Value copied to clipboard

# View vault information
$ keyrex info
Vault Information
  Location: /home/alex/.keyrex/vault.dat
  Entries: 3
  Created: 2025-10-30 22:02:34 UTC
  Last Updated: 2025-10-30 22:11:40 UTC
  Last Accessed: 2025-10-30 22:11:40 UTC
```

---

## Safety Features

* **Duplicate Protection** — Prevents accidental overwrites.
* **Destructive Action Confirmation** — Prompts before executing `remove` or `clear`.
* **Comprehensive Error Handling** — Human-readable error output for all failure states.
* **Exit Codes** — Standardized return codes for scripting (0 = success, 1 = error).

---

## Command Reference

| Command                | Description               | Options                                                             |
| ---------------------- | ------------------------- | ------------------------------------------------------------------- |
| `add <key> <value>`    | Add a new entry           | —                                                                   |
| `get <key>`            | Retrieve an entry         | `--copy, -c`: Copy to clipboard                                     |
| `update <key> <value>` | Update an entry           | —                                                                   |
| `remove <key>`         | Delete an entry           | `--yes, -y`: Skip confirmation                                      |
| `list`                 | List entries              | `--values, -v`: Include values<br>`--sort, -s`: Sort alphabetically |
| `search <pattern>`     | Search keys or values     | `--values, -v`: Include values                                      |
| `tag [<name>] [<tag>]` | Tag entries or query tags | `--replace`, `--remove`, `--list`, `--include-keys` |
| `tag rename <old> <new>` | Rename a tag on every entry | — |
| `tag remove <tag>` | Remove a tag, keeping entries | — |
| `otp <key>`            | Show a two-factor code    | `--copy, -c`: Copy to clipboard<br>`--list`: List entries with codes |
| `otp add <key>`        | Set up two-factor codes   | `--camera[=<camera>]`, `--image <file>`, `--clipboard`, `--stdin`<br>`--preview <style>`, `--replace`, `--yes, -y` |
| `otp remove <key>`     | Remove two-factor codes   | `--yes, -y`: Skip confirmation                                      |
| `info`                 | Show vault metadata       | —                                                                   |
| `clear`                | Clear all entries         | `--yes, -y`: Skip confirmation                                      |
| `vault export [path]`   | Export an encrypted logical backup | `--plaintext`: Export readable JSON |
| `vault import <path>`   | Restore or merge a backup | `--replace`, `--merge`, `--on-conflict error\|skip\|overwrite`, `--yes` |
| `encrypt`              | Enable AES-256 encryption | —                                                                   |
| `decrypt`              | Disable encryption        | —                                                                   |

---

## Project Structure

```
src/
├── main.rs             # Application entry point with structured logging
├── cli.rs              # CLI argument definitions
├── vault.rs            # Data model and persistence layer
├── backup.rs           # Logical backup format, restore, and merge
├── storage.rs          # Secure file staging and replacement
├── crypto.rs           # AES-256-GCM encryption implementation
├── unlocked.rs         # An open vault for long-running programs
├── generator.rs        # Random password generation
├── otp.rs              # Two-factor setup keys and codes
├── qr.rs               # Reading setup keys from QR codes in pictures
├── camera.rs           # Watching a camera for a QR code
├── viewfinder.rs       # Showing the camera's picture in the terminal
├── config.rs           # Multi-platform configuration management
├── security.rs         # Security validation utilities
├── session.rs          # Session password management
├── output.rs           # Terminal output utilities
├── logging.rs          # Structured logging with tracing
├── completions.rs      # Shell completion generation
└── commands/           # Command handlers
    ├── mod.rs          # Command router
    ├── crud.rs         # Add, Get, Update, Remove handlers
    ├── query.rs        # List, Search, Info, Keys handlers
    ├── otp.rs          # Two-factor code handlers
    ├── security.rs     # Encrypt, Decrypt handlers
    ├── vault.rs        # Vault export/import handlers
    └── meta.rs         # Clear handler
gui/                    # Desktop app, a separate Cargo workspace
└── src/
    ├── main.rs         # Window setup and arguments
    ├── app.rs          # State, locking, and every action
    ├── settings.rs     # Preferences (gui.toml, beside config.toml)
    ├── view/           # What each screen shows
    ├── scenes.rs       # Sample screens for headless rendering
    └── tests.rs        # Tests that click and type in a window that is never shown
```

For more details, see **CLAUDE.md**.

---

## Technical Overview

* **Storage Format:** JSON (or base64-encoded encrypted data) via `serde`.
* **Default Location:** `~/.keyrex/vault.dat` (configurable via config file)
* **Configuration:** Multi-platform config file support with environment variable expansion
* **Encryption:** AES-256-GCM with PBKDF2-HMAC-SHA256 key derivation (600k iterations).
* **Clipboard:** Cross-platform clipboard support via [arboard](https://crates.io/crates/arboard) (Linux X11/Wayland, macOS, Windows).
* **Timestamps:** Tracks creation, modification, and last access (UTC). `get` records
  access times in `<vault stem>.access` beside the vault, so reads never rewrite it.
* **CLI Framework:** [Clap](https://crates.io/crates/clap) for argument parsing.
* **Color Output:** [Colored](https://crates.io/crates/colored) for consistent terminal styling.
* **Logging:** Structured logging with [tracing](https://crates.io/crates/tracing) (configurable via `RUST_LOG`).
* **Security:** File permission validation, atomic file writes, secure memory handling.
* **Architecture:** Modular, maintainable, and fully separated by concern.
* **Testing:** Comprehensive test isolation - all tests use temporary directories.

---

## Roadmap

* Random password generation in the CLI (the desktop app has it)
* Backup import and export in the desktop app
* Multi-vault management
* Automatic backups and sync capabilities
*  Biometric authentication
* GPG integration for hybrid encryption
* Cloud sync support (e.g., Dropbox, Google Drive)
* Sync Manager integration (e.g., Bitwarden, 1Password)

---

## Future Improvements

* **Cross-Platform Testing** — Full CI test coverage for macOS and Windows (currently limited to Ubuntu to minimize CI usage)
* **Windows Support** — Complete Windows platform support with comprehensive testing
* **macOS Testing** — Expanded macOS test coverage in CI pipeline

---

## 🤝 Contributing

Contributions, ideas, and feedback are always welcome!
If you’d like to improve KeyRex, fix a bug, or suggest a new feature, please see the full guidelines here:

👉 [**Read the Contribution Guide**](./CONTRIBUTING.md)

---

## 🧩 Acknowledgements

The following crates power KeyRex's core functionality:

**Security & Encryption:**
* [`aes-gcm`](https://crates.io/crates/aes-gcm) — AES-256-GCM authenticated encryption.
* [`pbkdf2`](https://crates.io/crates/pbkdf2) — Password-based key derivation using HMAC-SHA256.
* [`sha2`](https://crates.io/crates/sha2) — Secure hash functions used in PBKDF2.
* [`sha1`](https://crates.io/crates/sha1) — Used only for two-factor codes, whose standard requires it.
* [`zeroize`](https://crates.io/crates/zeroize) — Secure memory zeroization to protect key material.
* [`rand`](https://crates.io/crates/rand) — Cryptographically secure random number generation.
* [`rpassword`](https://crates.io/crates/rpassword) — Safe password input for the CLI.

**CLI & Output:**
* [`clap`](https://crates.io/crates/clap) — Command-line argument parsing and help generation.
* [`clap_complete`](https://crates.io/crates/clap_complete) — Dynamic shell completions for `bash`, `fish`, `zsh`, etc.
* [`colored`](https://crates.io/crates/colored) — Rich, colorized terminal output.
* [`arboard`](https://crates.io/crates/arboard) — Cross-platform clipboard support.
* [`crossterm`](https://crates.io/crates/crossterm) — Keys and screen control while the camera is shown.

**QR Codes & Camera:**
* [`rqrr`](https://crates.io/crates/rqrr) — Finding and decoding QR codes.
* [`image`](https://crates.io/crates/image) — Decoding pictures and compressed camera frames.
* [`linuxvideo`](https://crates.io/crates/linuxvideo) — Cameras on Linux.
* [`nokhwa`](https://crates.io/crates/nokhwa) — Cameras on macOS and Windows.

**Logging & Observability:**
* [`tracing`](https://crates.io/crates/tracing) — Structured logging framework.
* [`tracing-subscriber`](https://crates.io/crates/tracing-subscriber) — Tracing output formatting and filtering.

**Configuration & Data:**
* [`serde`](https://crates.io/crates/serde) & [`serde_json`](https://crates.io/crates/serde_json) — Data serialization and vault persistence.
* [`toml`](https://crates.io/crates/toml) & [`toml_edit`](https://crates.io/crates/toml_edit) — TOML configuration file parsing and editing.
* [`percent-encoding`](https://crates.io/crates/percent-encoding) — Decoding of `otpauth://` links.
* [`shellexpand`](https://crates.io/crates/shellexpand) — Environment variable expansion in config paths.
* [`chrono`](https://crates.io/crates/chrono) — Timestamp management with `serde` integration.
* [`dirs`](https://crates.io/crates/dirs) — Cross-platform handling of user directories.
* [`base64`](https://crates.io/crates/base64) — Encoding for encrypted vault entries.
* [`fslock`](https://crates.io/crates/fslock) — File locking for concurrent access safety.
* [`thiserror`](https://crates.io/crates/thiserror) — Custom error type definitions.
