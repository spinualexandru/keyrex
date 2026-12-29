//! Showing what the camera sees in the terminal, while it looks for a QR code.
//!
//! There are three ways to draw it: real pixels where the terminal supports the kitty graphics
//! protocol, colored half blocks, which every common font has, and plain ASCII. All of it goes
//! to the alternate screen, so nothing of it is left in the scrollback.

use crate::camera::{Frame, Mark, Marks, ScanEvent, FOUND_COLOR};
use crate::otp::Otp;
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::ValueEnum;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    self, BeginSynchronizedUpdate, Clear, ClearType, EndSynchronizedUpdate, EnterAlternateScreen,
    LeaveAlternateScreen,
};
use crossterm::{cursor, queue};
use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Fast enough to aim by, without flooding a slow connection.
const FRAME_TIME: Duration = Duration::from_millis(66);
const KEY_DELAY: Duration = Duration::from_millis(30);
/// Long enough to notice, too short to wait for.
const FOUND_TIME: Duration = Duration::from_millis(600);
/// Pixels sent per frame at most, along each side. The terminal scales them up.
const KITTY_SIZE: (usize, usize) = (480, 360);
/// A larger picture of blocks or letters only takes longer to draw.
const MAX_COLUMNS: usize = 120;
const AIM: &str = "Hold the QR code near the marks.";
/// From dark to bright, for light text on a dark background.
const RAMP: &[u8] = b" .:-=+*#%@";

/// How to draw the camera's picture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Preview {
    /// The best one the terminal supports
    #[default]
    Auto,
    /// Real pixels, in kitty, Ghostty, WezTerm, and other terminals with its image protocol
    Kitty,
    /// Colored half blocks
    Blocks,
    /// Plain characters
    Ascii,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Style {
    Kitty,
    Blocks { true_color: bool },
    Ascii,
}

/// Whether there is a terminal to show the camera in and read keys from.
pub fn is_available() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

/// Puts the terminal back, however the viewfinder ends.
struct Screen;

impl Screen {
    fn open() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let screen = Self;
        let mut out = io::stdout();
        queue!(out, EnterAlternateScreen, cursor::Hide)?;
        out.flush()?;
        Ok(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let mut out = io::stdout();
        // Images may outlive the screen they were shown on.
        let _ = write!(out, "{}{}", forget_image(0), forget_image(1));
        let _ = queue!(out, cursor::Show, LeaveAlternateScreen);
        let _ = out.flush();
        let _ = terminal::disable_raw_mode();
    }
}

/// Show the camera until it finds a setup QR code. `None` if the user gives up first.
pub fn show(events: &Receiver<ScanEvent>, preview: Preview) -> Result<Option<Otp>, Box<dyn Error>> {
    if !is_available() {
        return Err("The camera needs a terminal to show its picture in".into());
    }
    let _screen = Screen::open()?;
    let style = match preview {
        Preview::Auto => detect(),
        Preview::Kitty => Style::Kitty,
        Preview::Blocks => blocks(),
        Preview::Ascii => Style::Ascii,
    };
    let mut status = "Starting the camera…".to_owned();
    let mut shown = Vec::new();
    let mut hint = false;
    let mut images = 0;
    let mut latest: Option<Frame> = None;
    let mut is_new = false;
    let mut drawn: Option<Instant> = None;
    let mut resized = false;
    loop {
        while event::poll(Duration::ZERO)? {
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    let control = key.modifiers.contains(KeyModifiers::CONTROL);
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('q') => return Ok(None),
                        KeyCode::Char('c' | 'd') if control => return Ok(None),
                        _ => {}
                    }
                }
                Event::Resize(..) => resized = true,
                _ => {}
            }
        }
        let mut found = None;
        match events.recv_timeout(KEY_DELAY) {
            Ok(ScanEvent::Found(otp)) => {
                status = "Found the QR code.".into();
                found = Some(otp);
            }
            Ok(ScanEvent::Failed(error)) => return Err(error.into()),
            Ok(ScanEvent::Rejected(error)) => {
                status = format!("{error}.");
                hint = true;
            }
            Ok(ScanEvent::Frame(frame)) => {
                if !hint {
                    let window = Window::now()?;
                    status = if window.has_marks(&frame, style) {
                        AIM.into()
                    } else {
                        "Hold up the QR code.".into()
                    };
                }
                latest = Some(frame);
                is_new = true;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err("The camera stopped".into()),
        }

        let window = Window::now()?;
        let mut text = window.text(&status);
        if let (Some(_), Some(cancel)) = (&found, text.last_mut()) {
            // It is too late for that, but the line stays so that nothing moves.
            cancel.clear();
        }
        // More text leaves less room for the picture, so everything moves.
        let moved = resized || text.len() != shown.len();
        let is_due = is_new && drawn.is_none_or(|at| at.elapsed() >= FRAME_TIME);
        let frame = latest
            .as_ref()
            .filter(|_| moved || is_due || found.is_some());
        if frame.is_none() && !moved && text == shown {
            continue;
        }

        let mut out = Zeroizing::new(Vec::new());
        queue!(*out, BeginSynchronizedUpdate)?;
        if moved {
            queue!(*out, Clear(ClearType::All))?;
        }
        if let Some(frame) = frame {
            let look = Look {
                style,
                found: found.is_some(),
            };
            window.draw(frame, look, text.len(), images, &mut out)?;
            images += 1;
            is_new = false;
            drawn = Some(Instant::now());
        }
        if moved || text != shown {
            window.write_text(&text, &mut out)?;
            shown = text;
        }
        resized = false;
        queue!(*out, EndSynchronizedUpdate)?;
        let mut stdout = io::stdout();
        stdout.write_all(&out)?;
        stdout.flush()?;
        if found.is_some() {
            // The camera is off already. This is only to show that it worked.
            std::thread::sleep(FOUND_TIME);
            return Ok(found);
        }
    }
}

/// What to draw a frame like.
#[derive(Clone, Copy, Debug)]
struct Look {
    style: Style,
    /// Whether the code was found, which turns the marks green.
    found: bool,
}

/// The size of the terminal in characters, and how many times taller than wide those are.
#[derive(Clone, Copy, Debug)]
struct Window {
    columns: usize,
    rows: usize,
    cell_ratio: f64,
}

impl Window {
    fn now() -> io::Result<Self> {
        let (columns, rows) = terminal::size()?;
        // Zero where the terminal does not say, and an error on Windows.
        let cell_ratio = terminal::window_size()
            .ok()
            .filter(|size| size.width > 0 && size.height > 0 && columns > 0 && rows > 0)
            .map(|size| {
                let width = f64::from(size.width) / f64::from(columns);
                f64::from(size.height) / f64::from(rows) / width
            })
            .filter(|ratio| (1.0..=4.0).contains(ratio))
            .unwrap_or(2.0);
        Ok(Self {
            columns: columns.into(),
            rows: rows.into(),
            cell_ratio,
        })
    }

    /// Columns and rows for a picture with this frame's proportions, above `text_rows` of text.
    fn picture(&self, frame: &Frame, max_columns: usize, text_rows: usize) -> (usize, usize) {
        let rows = self.rows.saturating_sub(text_rows).max(1);
        let columns = self.columns.min(max_columns).max(1);
        let ratio = frame.width as f64 / frame.height as f64 * self.cell_ratio;
        let fitting = ((rows as f64 * ratio) as usize).clamp(1, columns);
        (fitting, ((fitting as f64 / ratio) as usize).clamp(1, rows))
    }

    /// Whether the picture is large enough for corner marks while the user takes aim.
    fn has_marks(&self, frame: &Frame, style: Style) -> bool {
        let (columns, rows) = self.picture(frame, MAX_COLUMNS, self.text(AIM).len());
        let dots = match style {
            // The marks are part of the image, however small that is shown.
            Style::Kitty => return true,
            Style::Blocks { .. } => (columns, rows * 2),
            Style::Ascii => (columns, rows),
        };
        Marks::new((frame.width, frame.height), dots).is_some()
    }

    fn draw(
        &self,
        frame: &Frame,
        look: Look,
        text_rows: usize,
        count: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let max_columns = match look.style {
            Style::Kitty => self.columns,
            _ => MAX_COLUMNS,
        };
        let (columns, rows) = self.picture(frame, max_columns, text_rows);
        let left = (self.columns.saturating_sub(columns) / 2) as u16;
        let line = |row: usize| cursor::MoveTo(left, row as u16);
        // Not whether they fit right now: a shorter message would make them come and go.
        let has_marks = self.has_marks(frame, look.style);
        match look.style {
            Style::Kitty => {
                let (width, height) = frame.fit(KITTY_SIZE.0, KITTY_SIZE.1);
                let mut small = frame.preview(width, height);
                small.mark(look.found);
                queue!(out, line(0))?;
                // Showing the new picture before taking the old one away avoids flicker.
                kitty_image(&small, (columns, rows), count % 2, out)?;
                write!(out, "{}", forget_image((count + 1) % 2))?;
            }
            Style::Blocks { true_color } => {
                let mut small = frame.preview(columns, rows * 2);
                if has_marks {
                    small.mark(look.found);
                }
                for (row, pair) in small.rgb.chunks(columns * 6).enumerate() {
                    queue!(out, line(row))?;
                    let (upper, lower) = pair.split_at(columns * 3);
                    let pixels = upper
                        .as_chunks::<3>()
                        .0
                        .iter()
                        .zip(lower.as_chunks::<3>().0);
                    out.extend(half_blocks(pixels, true_color).as_bytes());
                }
            }
            Style::Ascii => {
                let small = frame.preview(columns, rows);
                let marks =
                    Marks::new((frame.width, frame.height), (columns, rows)).filter(|_| has_marks);
                // Swapped foreground and background stand out from all the other characters.
                // Terminals without colors ignore the green.
                let swapped = if look.found { "\x1b[7;32m" } else { "\x1b[7m" };
                for (row, pixels) in small.rgb.chunks(columns * 3).enumerate() {
                    queue!(out, line(row))?;
                    for (column, pixel) in pixels.as_chunks::<3>().0.iter().enumerate() {
                        let mark = match marks.as_ref().and_then(|marks| marks.at(column, row)) {
                            None => {
                                out.push(RAMP[brightness(*pixel) * (RAMP.len() - 1) / 255]);
                                continue;
                            }
                            Some(Mark::Outline) => {
                                out.push(b' ');
                                continue;
                            }
                            Some(Mark::Corner) => '+',
                            Some(Mark::Horizontal) => '-',
                            Some(Mark::Vertical) => '|',
                        };
                        write!(out, "{swapped}{mark}\x1b[0m")?;
                    }
                }
            }
        }
        Ok(())
    }

    /// The lines below the picture, which keeps at least one line for itself.
    fn text(&self, status: &str) -> Vec<String> {
        let mut lines = wrap(status, self.columns);
        lines.truncate(self.rows.saturating_sub(2).max(1));
        lines.extend(wrap("Press q to cancel.", self.columns).into_iter().take(1));
        lines
    }

    fn write_text(&self, lines: &[String], out: &mut Vec<u8>) -> io::Result<()> {
        for (index, text) in lines.iter().enumerate() {
            let row = (self.rows + index).saturating_sub(lines.len()) as u16;
            let left = self.columns.saturating_sub(text.chars().count()) / 2;
            queue!(
                out,
                cursor::MoveTo(0, row),
                Clear(ClearType::CurrentLine),
                cursor::MoveTo(left as u16, row)
            )?;
            write!(out, "{text}")?;
        }
        Ok(())
    }
}

/// Break `text` into lines of at most `width` characters, between words where possible. A line
/// that does not fit would scroll the picture away.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = vec![String::new()];
    let mut length = 0;
    for word in text.split_whitespace() {
        let word: Vec<char> = word.chars().collect();
        for (index, part) in word.chunks(width).enumerate() {
            let gap = usize::from(index == 0 && length > 0);
            if length > 0 && (index > 0 || length + gap + part.len() > width) {
                lines.push(String::new());
                length = 0;
            }
            let line = lines.last_mut().expect("there is always a line");
            if length > 0 {
                line.push(' ');
                length += 1;
            }
            line.extend(part);
            length += part.len();
        }
    }
    lines
}

fn brightness([r, g, b]: [u8; 3]) -> usize {
    (usize::from(r) * 299 + usize::from(g) * 587 + usize::from(b) * 114) / 1000
}

/// One line of characters whose upper and lower halves are pixels.
fn half_blocks<'a>(
    pixels: impl Iterator<Item = (&'a [u8; 3], &'a [u8; 3])>,
    true_color: bool,
) -> Zeroizing<String> {
    let mut line = Zeroizing::new(String::new());
    let mut last = None;
    for colors in pixels {
        // Neighbors often look the same, and repeating the color would double the output.
        if last != Some(colors) {
            for (layer, color) in [(38, colors.0), (48, colors.1)] {
                let _ = if true_color {
                    let [r, g, b] = color;
                    write!(line, "\x1b[{layer};2;{r};{g};{b}m")
                } else {
                    // 24 shades of gray that every terminal with 256 colors has, and one green.
                    let number = if *color == FOUND_COLOR {
                        41
                    } else {
                        232 + brightness(*color) * 23 / 255
                    };
                    write!(line, "\x1b[{layer};5;{number}m")
                };
            }
            last = Some(colors);
        }
        line.push('▀');
    }
    line.push_str("\x1b[0m");
    line
}

/// Numbers no other program in the same terminal is likely to use for its images.
fn image_id(slot: usize) -> usize {
    0x6b65_7972 + slot
}

/// Send and show an image at the cursor, `columns` wide and `rows` tall.
/// See <https://sw.kovidgoyal.net/kitty/graphics-protocol/>.
fn kitty_image(
    frame: &Frame,
    (columns, rows): (usize, usize),
    slot: usize,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let data = Zeroizing::new(STANDARD.encode(&*frame.rgb));
    let mut chunks = data.as_bytes().chunks(4096).peekable();
    let mut settings = format!(
        "a=T,f=24,s={},v={},c={columns},r={rows},i={},C=1,q=2,",
        frame.width,
        frame.height,
        image_id(slot)
    );
    while let Some(chunk) = chunks.next() {
        let more = u8::from(chunks.peek().is_some());
        write!(out, "\x1b_G{settings}m={more};")?;
        out.extend(chunk);
        out.extend(b"\x1b\\");
        settings.clear();
    }
    Ok(())
}

/// Remove an image from the screen and from the terminal's memory.
fn forget_image(slot: usize) -> String {
    format!("\x1b_Ga=d,d=I,i={},q=2\x1b\\", image_id(slot))
}

fn detect() -> Style {
    let variable = |name: &str| std::env::var(name).unwrap_or_default();
    if supports_kitty_images() {
        return Style::Kitty;
    }
    let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .map(variable)
        .find(|value| !value.is_empty())
        .unwrap_or_default();
    without_images(&variable("TERM"), &locale)
}

/// Blocks need a font and an encoding that have them, which only very plain terminals lack.
fn without_images(term: &str, locale: &str) -> Style {
    let locale = locale.to_ascii_lowercase();
    let unicode = cfg!(any(windows, target_os = "macos"))
        || locale.contains("utf-8")
        || locale.contains("utf8");
    if !unicode || matches!(term, "dumb" | "linux" | "vt100" | "vt220") {
        Style::Ascii
    } else {
        blocks()
    }
}

fn blocks() -> Style {
    let color = std::env::var("COLORTERM").unwrap_or_default();
    Style::Blocks {
        true_color: cfg!(windows) || matches!(color.as_str(), "truecolor" | "24bit"),
    }
}

/// Ask the terminal. The second question is one that all of them answer, so that those without
/// images need no waiting for.
#[cfg(unix)]
fn supports_kitty_images() -> bool {
    const LONGEST_WAIT: Duration = Duration::from_millis(1000);
    let mut out = io::stdout();
    let question = "\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\\x1b[c";
    if out
        .write_all(question.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        return false;
    }
    let asked = Instant::now();
    let mut answer = Vec::new();
    while !is_complete(&answer) {
        let left = LONGEST_WAIT.saturating_sub(asked.elapsed());
        let mut ready = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `ready` is one valid pollfd for the whole call.
        if left.is_zero() || unsafe { libc::poll(&mut ready, 1, left.as_millis() as i32) } <= 0 {
            break;
        }
        let mut byte = 0_u8;
        // One at a time, so that keys pressed after the answer are left for later. Rust's own
        // standard input would read ahead and keep them.
        // SAFETY: the pointer is valid for the one byte asked for.
        if unsafe { libc::read(libc::STDIN_FILENO, (&raw mut byte).cast(), 1) } != 1 {
            break;
        }
        answer.push(byte);
    }
    says_yes(&answer)
}

/// The terminals on Windows either have no images or cannot be asked this way.
#[cfg(not(unix))]
fn supports_kitty_images() -> bool {
    false
}

/// Whether the answer to the second question has arrived: `ESC [ ? 6 2 ; 4 c`, for example.
#[cfg(any(unix, test))]
fn is_complete(answer: &[u8]) -> bool {
    answer
        .windows(3)
        .rposition(|start| start == b"\x1b[?")
        .is_some_and(|start| answer[start..].contains(&b'c'))
}

#[cfg(any(unix, test))]
fn says_yes(answer: &[u8]) -> bool {
    answer.windows(10).any(|part| part == b"\x1b_Gi=31;OK")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(width: usize, height: usize, color: [u8; 3]) -> Frame {
        Frame {
            width,
            height,
            rgb: Zeroizing::new(color.repeat(width * height)),
        }
    }

    fn window(columns: usize, rows: usize) -> Window {
        Window {
            columns,
            rows,
            cell_ratio: 2.0,
        }
    }

    fn drawn(window: Window, frame: &Frame, style: Style) -> String {
        drawn_when(false, window, frame, style)
    }

    fn drawn_when(found: bool, window: Window, frame: &Frame, style: Style) -> String {
        let mut out = Vec::new();
        let look = Look { style, found };
        window.draw(frame, look, 2, 0, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_picture_keeps_its_proportions_and_leaves_room_for_the_status() {
        let wide = frame(1280, 720, [0; 3]);
        assert_eq!(window(80, 24).picture(&wide, 200, 2), (78, 21));
        assert_eq!(window(80, 24).picture(&wide, 200, 5), (67, 18));
        assert_eq!(window(40, 60).picture(&wide, 200, 2), (40, 11));
        assert_eq!(window(300, 90).picture(&wide, 120, 2), (120, 33));
        // Terminals can be made very small.
        for (columns, rows) in [(0, 0), (1, 1), (3, 2)] {
            let (width, height) = window(columns, rows).picture(&wide, 200, 2);
            assert!(width >= 1 && height >= 1);
            for style in [
                Style::Kitty,
                Style::Ascii,
                Style::Blocks { true_color: true },
            ] {
                drawn(window(columns, rows), &wide, style);
            }
        }
    }

    #[test]
    fn ascii_uses_nothing_but_ascii() {
        let white = drawn(window(80, 24), &frame(640, 480, [255; 3]), Style::Ascii);
        assert!(white.is_ascii() && white.contains("@@@@") && !white.contains('.'));
        let black = drawn(window(80, 24), &frame(640, 480, [0; 3]), Style::Ascii);
        assert!(black.contains("    ") && !black.contains('@'));
    }

    #[test]
    fn blocks_set_a_color_only_when_it_changes() {
        let (red, blue) = ([255, 0, 0], [0, 0, 255]);
        let line = half_blocks([(&red, &blue); 3].into_iter(), true);
        assert_eq!(*line, "\x1b[38;2;255;0;0m\x1b[48;2;0;0;255m▀▀▀\x1b[0m");
        let gray = half_blocks([(&[255; 3], &[0; 3])].into_iter(), false);
        assert_eq!(*gray, "\x1b[38;5;255m\x1b[48;5;232m▀\x1b[0m");
    }

    #[test]
    fn kitty_images_arrive_whole() {
        let mut picture = frame(100, 60, [1, 2, 3]);
        picture.rgb[0] = 200;
        let mut out = Vec::new();
        kitty_image(&picture, (20, 6), 1, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        let mut data = String::new();
        let commands: Vec<_> = out.split_terminator("\x1b\\").collect();
        for (index, command) in commands.iter().enumerate() {
            let (settings, chunk) = command
                .strip_prefix("\x1b_G")
                .and_then(|command| command.split_once(';'))
                .unwrap();
            assert!(chunk.len() <= 4096);
            let last = index + 1 == commands.len();
            assert!(settings.ends_with(if last { "m=0" } else { "m=1" }));
            assert_eq!(settings.contains("s=100,v=60,c=20,r=6"), index == 0);
            data += chunk;
        }
        assert!(commands.len() > 1);
        assert_eq!(STANDARD.decode(data).unwrap(), *picture.rgb);
    }

    #[test]
    fn terminals_are_recognized_by_their_answer() {
        let kitty = b"\x1b_Gi=31;OK\x1b\\\x1b[?62;c";
        assert!(is_complete(kitty) && says_yes(kitty));
        assert!(!is_complete(&kitty[..kitty.len() - 1]));
        let xterm = b"\x1b[?64;1;2;6;9;15;18;21;22c";
        assert!(is_complete(xterm) && !says_yes(xterm));
        let refused = b"\x1b_Gi=31;EINVAL:nope\x1b\\\x1b[?62c";
        assert!(is_complete(refused) && !says_yes(refused));
        assert!(!is_complete(b"") && !says_yes(b""));
    }

    #[test]
    fn plain_terminals_get_ascii() {
        assert_eq!(without_images("dumb", "en_US.UTF-8"), Style::Ascii);
        assert_eq!(without_images("linux", "en_US.UTF-8"), Style::Ascii);
        assert!(matches!(
            without_images("xterm-256color", "en_US.UTF-8"),
            Style::Blocks { .. }
        ));
        #[cfg(target_os = "linux")]
        assert_eq!(without_images("xterm", "C"), Style::Ascii);
    }

    #[test]
    fn marks_turn_green_when_the_code_is_found() {
        let picture = frame(1280, 720, [90; 3]);
        for (style, aiming, found) in [
            (Style::Ascii, "\x1b[7m+", "\x1b[7;32m+"),
            (
                Style::Blocks { true_color: true },
                "2;255;255;255m",
                "2;60;210;110m",
            ),
            (Style::Blocks { true_color: false }, "5;255m", "5;41m"),
        ] {
            let before = drawn(window(80, 24), &picture, style);
            assert!(before.contains(aiming) && !before.contains(found));
            let after = drawn_when(true, window(80, 24), &picture, style);
            assert!(after.contains(found) && !after.contains(aiming));
        }
    }

    #[test]
    fn small_windows_have_no_marks_to_hide_the_picture() {
        let picture = frame(1280, 720, [90; 3]);
        let blocks = Style::Blocks { true_color: true };
        for (size, style, expected) in [
            ((50, 15), Style::Ascii, true),
            ((50, 15), blocks, true),
            ((28, 9), Style::Ascii, false),
            ((28, 9), blocks, false),
            ((28, 9), Style::Kitty, true),
        ] {
            let window = window(size.0, size.1);
            assert_eq!(window.has_marks(&picture, style), expected);
            if style != Style::Kitty {
                let picture = drawn(window, &picture, style);
                let mark = if style == blocks {
                    "2;255;255;255m"
                } else {
                    "\x1b[7m"
                };
                assert_eq!(picture.contains(mark), expected);
            }
        }
    }

    #[test]
    fn long_text_is_wrapped_and_never_cut_off() {
        let advice = format!("{}.", crate::qr::QrError::AccountTransfer);
        for columns in [28, 50, 80] {
            let lines = window(columns, 24).text(&advice);
            assert!(lines.iter().all(|line| line.chars().count() <= columns));
            assert_eq!(lines.join(" "), format!("{advice} Press q to cancel."));
        }
        assert_eq!(wrap("a longest b", 4), ["a", "long", "est", "b"]);
        assert_eq!(wrap("", 4), [""]);

        let mut out = Vec::new();
        let small = window(20, 6);
        small
            .write_text(&small.text("Hold it near the marks."), &mut out)
            .unwrap();
        let out = String::from_utf8(out).unwrap();
        // The last three of six lines, each in the middle.
        assert!(out.contains("\x1b[4;1H") && out.contains("\x1b[6;2HPress q to cancel."));
    }

    #[test]
    fn text_leaves_a_line_for_the_picture() {
        for rows in 3..8 {
            assert!(window(10, rows).text(&"word ".repeat(50)).len() < rows);
        }
        for (columns, rows) in [(0, 0), (1, 1), (3, 2)] {
            let window = window(columns, rows);
            window
                .write_text(&window.text("Some text"), &mut Vec::new())
                .unwrap();
        }
    }
}
