# KeyRex Reference

The details behind the [README](../README.md).

* [Commands](#commands)
* [Settings](#settings)
* [Tags](#tags)
* [Two-factor codes](#two-factor-codes)
* [Backups](#backups)
* [Encryption](#encryption)
* [Desktop app](#desktop-app)

## Commands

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

`keyrex <command> --help` explains each one. Commands exit with 0 on success and 1 on error.

## Settings

KeyRex works without a settings file. To change where the vault is, or how two-factor codes are
stored, start from [`example.config.toml`](../example.config.toml), which also says where the file
goes. To use more than one vault, give each its own file:

```bash
keyrex --config ~/.config/keyrex/work.toml list
```

Set `RUST_LOG=debug` to see what KeyRex is doing.

### Update notifications

Update checks are off by default. To enable them, add this to `config.toml`:

```toml
[updates]
check = true
```

The desktop app and CLI share one check per 24 hours, including failed attempts.
At startup KeyRex requests the public `keyrex` package index from `index.crates.io`
over HTTPS. No vault data or command arguments are sent. The desktop app checks
in the background. The CLI checks only when stderr is a terminal, skips shell
completions and uses a two-second request timeout.

KeyRex tells you when a newer stable version is available. It never installs
updates automatically. Set `check = false` to turn checks off again.

## Tags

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

## Two-factor codes

**Setup keys** are never printed by any command, and `list`, `search` and `get` ignore them. Only
`keyrex vault export --plaintext` writes them out readably.

**Camera:** the picture appears in the terminal as real pixels where the terminal supports kitty
images, otherwise as colored blocks or ASCII. `--preview kitty|blocks|ascii` overrides the choice.
With several cameras, name one: `--camera=/dev/video2` on Linux, `--camera=1` elsewhere. Pictures
from the camera are never written to disk.

**Camera permission:** macOS asks once, on behalf of your terminal. Change it in System Settings →
Privacy & Security → Camera.

**Unencrypted vaults:** anyone who can read the file could generate your codes, so KeyRex asks
before storing a setup key in one. Change that in the settings file or the desktop app:

```toml
[otp]
unencrypted = "confirm"  # or "allow", or "refuse"
```

With `refuse`, `keyrex decrypt` and imports that would leave setup keys unencrypted fail too,
even with `--yes`.

**Passwords and codes in one vault:** whoever opens the vault has both. To keep them apart, put the
codes in a [second vault](#settings) with another password.

**Older versions:** KeyRex 0.4.0 and earlier cannot open a vault that holds codes, because they
would erase them. Update the CLI and the desktop app together.

`add` and `remove` are subcommands. For an entry with such a name use `--`, for example
`keyrex otp -- add`.

## Backups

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

Backups use the versioned [logical backup schema](../ENCRYPTION.md#portable-backup-format).
Machine-specific configuration and vault paths are not included.

## Encryption

Vaults are encrypted with AES-256-GCM. The key comes from your password through PBKDF2-HMAC-SHA256
with 600,000 iterations. See [ENCRYPTION.md](../ENCRYPTION.md) for the design.

The vault is JSON, or base64 text once encrypted. The time of the last access is kept beside it in
`<vault name>.access`, so reading never rewrites the vault.

## Desktop app

The app and the CLI can be used at once: neither overwrites a change the other made. Where saving
or deleting something would undo such a change, the app asks first. Both read the same settings
file, and `--config <FILE>` works too.

Copied values are kept out of clipboard history. They clear after 30 seconds, when the vault locks,
and when the app quits. Search covers keys and tags, not values.

The app locks after 5 minutes without input, and when the computer sleeps or its screen locks.

### What it does not protect against

* Malicious software running under your account can read the app's memory, your keystrokes, and
  the clipboard. No desktop app can prevent that.
* The window asks to be left out of screenshots and screen sharing. Windows honors this, recent
  macOS versions may not, and Linux has no such feature.
* A copied value stays on the clipboard if the app is killed or crashes.
