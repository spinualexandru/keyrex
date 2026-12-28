# keyrex development commands. `just` on its own lists them.

# PowerShell exists on every Windows machine; sh does not.
set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

[private]
default:
    @just --list --unsorted

# Open the desktop app, e.g. `just gui --config test.toml`
[group('run')]
gui *args:
    cargo run --release --locked --manifest-path gui/Cargo.toml -- {{ args }}

# Run the CLI, e.g. `just cli list`
[group('run')]
cli *args:
    cargo run --quiet --locked -- {{ args }}

# Render a desktop app screen to a PNG without opening a window (screens: gui/src/scenes.rs)
[group('run')]
snap scene='vault' theme='dark':
    cargo run --locked --manifest-path gui/Cargo.toml --features devtools -- -- --snap gui/target/{{ scene }}-{{ theme }}.png --settle --scene {{ scene }} --theme {{ theme }}
    @echo "Saved gui/target/{{ scene }}-{{ theme }}.png"

# Everything to run before committing
[group('check')]
check: fmt-check lint test

# Run all tests
[group('check')]
test: test-cli test-gui

# Test the library and CLI, e.g. `just test-cli vault`
[group('check')]
test-cli *args:
    cargo test --locked {{ args }}

# Test the desktop app
[group('check')]
test-gui *args:
    cargo test --locked --manifest-path gui/Cargo.toml {{ args }}

# Run clippy on everything, with warnings as errors, as CI does
[group('check')]
lint:
    cargo clippy --locked --all-targets --all-features -- -D warnings
    cargo clippy --locked --manifest-path gui/Cargo.toml --all-targets -- -D warnings

# Format all code
[group('check')]
fmt:
    cargo fmt
    cargo fmt --manifest-path gui/Cargo.toml

# Check formatting without changing anything
[group('check')]
fmt-check:
    cargo fmt -- --check
    cargo fmt --manifest-path gui/Cargo.toml -- --check

# Look for known vulnerabilities in dependencies (needs `cargo install cargo-audit`)
[group('check')]
audit:
    cargo audit
    cargo audit --file gui/Cargo.lock

# Build release versions of the CLI and desktop app
[group('build')]
build:
    cargo build --release --locked
    cargo build --release --locked --manifest-path gui/Cargo.toml

# Install both `keyrex` and `keyrex-gui`
[group('build')]
install: install-cli install-gui

# Install `keyrex`
[group('build')]
install-cli:
    cargo install --path . --bin keyrex --locked

# Install `keyrex-gui`
[group('build')]
install-gui:
    cargo install --path gui --locked

# Update dependencies within the versions Cargo.toml allows. Rune stays pinned.
[group('build')]
update:
    cargo update
    cargo update --manifest-path gui/Cargo.toml
    cargo update --manifest-path fuzz/Cargo.toml
