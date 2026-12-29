//! Clipboard integration.
//!
//! Wayland requires a clipboard owner to remain available after the CLI exits.
//! `wl-copy` handles that by forking into the background, so prefer it when
//! running in a Wayland session and fall back to arboard elsewhere. Pictures are read with
//! `wl-paste` for the same reason: arboard only sees what X11 programs are shown.

use arboard::{Clipboard, Set};
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use thiserror::Error;
use tracing::warn;
use zeroize::Zeroizing;

/// More than an uncompressed screenshot of several large screens.
const MAX_IMAGE: u64 = 256 * 1024 * 1024;

#[derive(Error, Debug)]
pub enum ClipboardError {
    #[error("wl-copy failed: {0}")]
    WlCopyIo(#[source] io::Error),

    #[error("wl-copy exited with status {0}")]
    WlCopyStatus(String),

    #[error("wl-paste failed: {0}")]
    WlPaste(#[source] io::Error),

    #[error("there is no picture on the clipboard")]
    NoImage,

    #[error("clipboard not available: {0}")]
    Arboard(#[from] arboard::Error),
}

/// A picture from the clipboard.
pub enum ClipboardImage {
    /// As a file would hold it, for example a PNG.
    Encoded(Zeroizing<Vec<u8>>),
    /// Four bytes per pixel: red, green, blue, opacity.
    Rgba {
        width: usize,
        height: usize,
        pixels: Vec<u8>,
    },
}

pub fn paste_image() -> Result<ClipboardImage, ClipboardError> {
    if is_wayland_session() {
        match paste_with_wl_paste(|| Command::new("wl-paste")) {
            Err(ClipboardError::WlPaste(error)) if error.kind() == io::ErrorKind::NotFound => {}
            result => return result.map(ClipboardImage::Encoded),
        }
    }
    match Clipboard::new()?.get_image() {
        Ok(image) => Ok(ClipboardImage::Rgba {
            width: image.width,
            height: image.height,
            pixels: image.bytes.into_owned(),
        }),
        Err(arboard::Error::ContentNotAvailable) => Err(ClipboardError::NoImage),
        Err(error) => Err(error.into()),
    }
}

fn paste_with_wl_paste(
    wl_paste: impl Fn() -> Command,
) -> Result<Zeroizing<Vec<u8>>, ClipboardError> {
    let offered = wl_paste()
        .arg("--list-types")
        .stdin(Stdio::null())
        // It complains when the clipboard is empty, which is said better below.
        .stderr(Stdio::null())
        .output()
        .map_err(ClipboardError::WlPaste)?;
    let offered = String::from_utf8_lossy(&offered.stdout);
    let wanted = ["png", "webp", "bmp", "jpeg", "gif"].map(|format| format!("image/{format}"));
    let Some(wanted) = wanted
        .iter()
        .find(|wanted| offered.lines().any(|line| line.trim() == *wanted))
    else {
        return Err(ClipboardError::NoImage);
    };

    let mut child = wl_paste()
        .args(["--no-newline", "--type", wanted])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(ClipboardError::WlPaste)?;
    let mut image = Zeroizing::new(Vec::new());
    let read = match child.stdout.take() {
        // Closes the pipe afterwards, which ends a wl-paste that has more to say.
        Some(stdout) => stdout.take(MAX_IMAGE).read_to_end(&mut image).map(drop),
        None => Ok(()),
    };
    let status = child.wait().map_err(ClipboardError::WlPaste)?;
    read.map_err(ClipboardError::WlPaste)?;
    if image.is_empty() {
        let error = io::Error::other(status.to_string());
        return Err(if status.success() {
            ClipboardError::NoImage
        } else {
            ClipboardError::WlPaste(error)
        });
    }
    Ok(image)
}

pub fn copy_text(text: &str) -> Result<(), ClipboardError> {
    if is_wayland_session() {
        match copy_with_wl_copy(|| Command::new("wl-copy"), text) {
            Ok(()) => return Ok(()),
            Err(ClipboardError::WlCopyIo(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }

    let mut clipboard = Clipboard::new()?;
    without_history(clipboard.set()).text(text)?;
    Ok(())
}

/// Ask clipboard managers not to keep the secret, or sync it to other devices.
fn without_history(set: Set<'_>) -> Set<'_> {
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        set.exclude_from_history()
            .exclude_from_cloud()
            .exclude_from_monitoring()
    }
    #[cfg(target_os = "macos")]
    {
        use arboard::SetExtApple;
        set.exclude_from_history()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use arboard::SetExtLinux;
        set.exclude_from_history()
    }
}

fn is_wayland_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some()
}

/// Copy through `wl-copy`, marking the text as sensitive when it knows how to.
///
/// An older `wl-copy` still copies, unmarked. arboard would be no better there: it serves the
/// copy from this process, so the text would be lost when the CLI exits.
fn copy_with_wl_copy(wl_copy: impl Fn() -> Command, text: &str) -> Result<(), ClipboardError> {
    let sensitive = supports_sensitive(wl_copy());
    let mut command = wl_copy();
    command.args(["--type", "text/plain"]);
    if sensitive {
        command.arg("--sensitive");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .spawn()
        .map_err(ClipboardError::WlCopyIo)?;

    // A wl-copy that fails early closes the pipe, so its exit status explains more than the
    // broken pipe does. Taking stdin closes it, so that wl-copy sees the end of the text.
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(text.as_bytes()),
        None => Ok(()),
    };

    let status = child.wait().map_err(ClipboardError::WlCopyIo)?;
    if !status.success() {
        return Err(ClipboardError::WlCopyStatus(status.to_string()));
    }
    written.map_err(ClipboardError::WlCopyIo)?;

    if !sensitive {
        warn!("Clipboard history may keep this value: wl-clipboard 2.3 or newer can prevent that");
    }
    Ok(())
}

/// Whether this `wl-copy` has `--sensitive`, which wl-clipboard added in 2.3.0.
///
/// Older versions exit with status 1 on an unknown option, as they do on any failure, so ask
/// first instead of guessing why a copy failed. `--help` exits without forking or connecting to
/// Wayland, so reading its output cannot hang.
fn supports_sensitive(mut wl_copy: Command) -> bool {
    wl_copy
        .arg("--help")
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|output| help_lists_sensitive(&output.stdout))
}

fn help_lists_sensitive(help: &[u8]) -> bool {
    String::from_utf8_lossy(help)
        .split_whitespace()
        .any(|word| word == "--sensitive")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_is_used_only_when_the_help_lists_it() {
        let new = b"\t-t, --type mime/type\tOverride the inferred MIME type for the content.\n\
            \t    --sensitive\t\tHint that the content is sensitive.\n";
        let old = b"\t-o, --paste-once\tOnly serve one paste request and then exit.\n\
            \t-s, --seat seat-name\tPick the seat to work with.\n";
        assert!(help_lists_sensitive(new));
        assert!(!help_lists_sensitive(old));
        assert!(!help_lists_sensitive(b""));
    }

    #[test]
    fn a_missing_wl_copy_is_reported_as_not_found() {
        let result = copy_with_wl_copy(|| Command::new("keyrex-no-such-wl-copy"), "secret");
        assert!(matches!(
            result,
            Err(ClipboardError::WlCopyIo(error)) if error.kind() == io::ErrorKind::NotFound
        ));
    }

    /// Stand-ins for `wl-paste`, run by `sh`.
    #[cfg(unix)]
    #[test]
    fn a_picture_is_pasted_in_a_format_that_can_be_read() {
        let paste = |script: &'static str| {
            paste_with_wl_paste(|| {
                let mut command = Command::new("sh");
                command.args(["-c", script, "wl-paste"]);
                command
            })
        };
        const BROWSER: &str = r#"
            [ "$1" = --list-types ] && { printf 'text/html\nimage/tiff\nimage/png\n'; exit 0; }
            printf '%s' "$*"
        "#;
        assert_eq!(
            *paste(BROWSER).unwrap(),
            b"--no-newline --type image/png".to_vec()
        );
        const TEXT: &str = r#"
            [ "$1" = --list-types ] && { echo text/plain; exit 0; }
            echo unexpected
        "#;
        assert!(matches!(paste(TEXT), Err(ClipboardError::NoImage)));
        const EMPTY: &str = "echo 'Nothing is copied' >&2; exit 1";
        assert!(matches!(paste(EMPTY), Err(ClipboardError::NoImage)));
        const GONE: &str = r#"[ "$1" = --list-types ] && { echo image/png; exit 0; }; exit 1"#;
        assert!(matches!(paste(GONE), Err(ClipboardError::WlPaste(_))));
    }

    /// Stand-ins for `wl-copy`, run by `sh`. They exit like the real one: a bad option or a
    /// failed connection ends it with status 1 before it reads stdin.
    #[cfg(unix)]
    mod fake_wl_copy {
        use super::*;
        use std::fs;
        use std::path::Path;

        const NEW: &str = r#"
            [ "$1" = --help ] && { echo "    --sensitive  Hint"; exit 0; }
            echo "$*" > "$DIR/args"
            cat > "$DIR/text"
        "#;
        const OLD: &str = r#"
            [ "$1" = --help ] && { echo "    --type mime/type"; exit 0; }
            case "$*" in *--sensitive*) exit 1;; esac
            echo "$*" > "$DIR/args"
            cat > "$DIR/text"
        "#;
        const NEW_WITHOUT_COMPOSITOR: &str = r#"
            [ "$1" = --help ] && { echo "    --sensitive  Hint"; exit 0; }
            echo "$*" >> "$DIR/args"
            exit 1
        "#;
        // The background process keeps stderr open for as long as it serves the clipboard.
        const FORKING: &str = r#"
            [ "$1" = --help ] && { echo "    --sensitive  Hint"; exit 0; }
            cat > "$DIR/text"
            sleep 5 < /dev/null > /dev/null &
        "#;

        fn copy(script: &str, dir: &Path, text: &str) -> Result<(), ClipboardError> {
            let wl_copy = || {
                let mut command = Command::new("sh");
                command.args(["-c", script, "wl-copy"]).env("DIR", dir);
                command
            };
            copy_with_wl_copy(wl_copy, text)
        }

        fn read(dir: &Path, name: &str) -> String {
            fs::read_to_string(dir.join(name)).unwrap()
        }

        #[test]
        fn a_new_wl_copy_is_told_the_text_is_sensitive() {
            let dir = tempfile::tempdir().unwrap();
            copy(NEW, dir.path(), "hunter2\n").unwrap();
            assert_eq!(read(dir.path(), "args"), "--type text/plain --sensitive\n");
            assert_eq!(read(dir.path(), "text"), "hunter2\n");
        }

        #[test]
        fn an_old_wl_copy_still_copies() {
            let dir = tempfile::tempdir().unwrap();
            copy(OLD, dir.path(), "hunter2").unwrap();
            assert_eq!(read(dir.path(), "args"), "--type text/plain\n");
            assert_eq!(read(dir.path(), "text"), "hunter2");
        }

        #[test]
        fn a_real_failure_is_reported_once_and_by_its_status() {
            let dir = tempfile::tempdir().unwrap();
            // More than a pipe holds, so writing it to a process that exited must fail.
            let text = "x".repeat(1 << 20);
            let error = copy(NEW_WITHOUT_COMPOSITOR, dir.path(), &text).unwrap_err();
            assert!(matches!(error, ClipboardError::WlCopyStatus(_)), "{error}");
            // Not tried again without the flag, which could drop the protection silently.
            assert_eq!(read(dir.path(), "args"), "--type text/plain --sensitive\n");
        }

        #[test]
        fn copying_does_not_wait_for_the_background_process() {
            let dir = tempfile::tempdir().unwrap();
            let start = std::time::Instant::now();
            copy(FORKING, dir.path(), "hunter2").unwrap();
            assert!(start.elapsed() < std::time::Duration::from_secs(4));
            assert_eq!(read(dir.path(), "text"), "hunter2");
        }
    }
}
