![KeyRex banner: Secure Rust vault CLI](./assets/banner.webp)

# KeyRex

A small vault for your passwords, tokens and two-factor codes. Everything stays on your computer.
Use it from the terminal or as a desktop app.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE.md)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg)](https://www.rust-lang.org)
[![CI](https://github.com/spinualexandru/keyrex/actions/workflows/ci.yml/badge.svg)](https://github.com/spinualexandru/keyrex/actions/workflows/ci.yml)

## Install

You need [Rust](https://www.rust-lang.org/tools/install).

```bash
git clone https://github.com/spinualexandru/keyrex.git
cd keyrex
cargo install --path . --bin keyrex --locked   # Terminal
cargo install --path gui --locked              # Desktop app (optional)
```

[Update notifications](docs/REFERENCE.md#update-notifications) are off by default.

## Quick start

```bash
keyrex add github-token ghp_xxxx   # Save something
keyrex encrypt                     # Protect the vault with a password
keyrex get github-token --copy     # Copy it without showing it
```

A new vault is not encrypted until you run `keyrex encrypt`. The password needs at least 12
characters, and nobody can recover it for you.

## Everyday commands

```bash
keyrex list                        # Show all entries, without their values
keyrex search github               # Find entries
keyrex update github-token ghp_yy  # Change a value
keyrex remove github-token         # Delete an entry
keyrex tag github-token work       # Tag an entry
keyrex tag work                    # Show everything tagged "work"
```

`keyrex --help` lists the rest. For tab completion, run `keyrex completions install`.

## Two-factor codes

KeyRex can replace your authenticator app. When a site shows a QR code, run:

```bash
keyrex otp add github
```

Then choose how to add it: scan it with your camera, use a picture or screenshot, or type the
setup key. The camera is optional.

```bash
keyrex otp github          # Show the current code
keyrex otp github --copy   # Copy it
```

Keep the recovery codes the site gives you, and delete any picture of the QR code afterwards.

## Desktop app

Run `keyrex-gui`. It opens the same vault, and adds a password generator, auto-lock, and a
clipboard that clears itself after 30 seconds.

| Shortcut | Action            | Shortcut | Action                 |
| -------- | ----------------- | -------- | ---------------------- |
| `Ctrl+F` | Search            | `Ctrl+C` | Copy the value         |
| `Ctrl+N` | Add an entry      | `Ctrl+T` | Copy the two-factor code |
| `Ctrl+E` | Edit the entry    | `Ctrl+L` | Lock                   |

On macOS, use `⌘` instead of `Ctrl`.

## Backups

```bash
keyrex vault export backup.json           # Save an encrypted backup
keyrex vault import backup.json           # Restore it on a new computer
keyrex vault import backup.json --merge   # Add its entries to your vault
```

## More

* [Reference](./docs/REFERENCE.md): every command, settings, and the finer points
* [Encryption](./ENCRYPTION.md): how your vault is protected
* [Contributing](./CONTRIBUTING.md): ideas, fixes and feedback are welcome

**Planned:** password generation in the terminal, backups in the desktop app, automatic backups and
sync, and fingerprint unlock.
