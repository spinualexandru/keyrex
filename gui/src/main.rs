//! The keyrex desktop app.
//!
//! Every vault operation goes through the `keyrex` library, the same code the CLI uses. This
//! crate only decides what to show and when to lock. Rune draws it.

#![forbid(unsafe_code)]
// A release build is a desktop app, not a console program with a window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
#[cfg(feature = "devtools")]
mod scenes;
mod settings;
#[cfg(test)]
mod tests;
mod view;

use app::{FindVault, State};
use keyrex::config::Config;
use rune::{App, AppSpec, CloseResponse, PowerEvent, QuitResponse};
use std::cell::OnceCell;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "Usage: keyrex-gui [--config <FILE>]

Options:
  -c, --config <FILE>  Use this keyrex configuration file
  -h, --help           Print help
  -V, --version        Print version";

struct Arguments {
    config: Option<PathBuf>,
    /// Everything after `--`, handed to Rune by development builds.
    rune: Vec<String>,
}

fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Option<Arguments>, String> {
    let mut parsed = Arguments {
        config: None,
        rune: Vec::new(),
    };
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("keyrex-gui {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "-c" | "--config" => {
                let path = arguments.next().ok_or("--config needs a file")?;
                parsed.config = Some(path.into());
            }
            "--" if cfg!(feature = "devtools") => parsed.rune.extend(arguments.by_ref()),
            other => return Err(format!("Unexpected argument: {other}\n\n{USAGE}")),
        }
    }
    Ok(Some(parsed))
}

fn spec() -> AppSpec<State> {
    AppSpec {
        min_size: Some((760.0, 480.0)),
        poll: Some(|state, _clock, tx| state.tick(tx)),
        on_key: Some(State::shortcut),
        #[cfg(feature = "devtools")]
        scenes: scenes::SCENES,
        ..AppSpec::without_init("keyrex", (980.0, 640.0), view::view)
    }
}

/// What the system tells the app, apart from input.
fn hooks(app: App<State>) -> App<State> {
    app.on_focus(|state, focused, tx| {
        if focused {
            state.check_for_outside_changes(tx);
        }
    })
    .on_power(|state, event, tx| match event {
        PowerEvent::WillSleep | PowerEvent::ScreenLocked | PowerEvent::SessionInactive => {
            state.lock(tx);
        }
        // Checks the time that passed, for systems that did not announce the sleep.
        _ => {
            state.tick(tx);
        }
    })
    .on_close_request(|state, _tx| {
        if state.may_close() {
            CloseResponse::Close
        } else {
            CloseResponse::Defer
        }
    })
    // Quitting from the macOS menu or Dock, or logging out there, asks no window to close.
    .on_quit_request(|state, _tx| {
        if state.may_close() {
            QuitResponse::Quit
        } else {
            QuitResponse::Defer
        }
    })
    // Windows ends a session without asking, but waits for this.
    .on_quit(|state, _tx| state.finish_saving())
    .on_close(|state, tx| state.lock(tx))
}

/// The icon on the window, taskbar, and Dock.
fn set_icon() {
    // The one `build.rs` put in the program.
    #[cfg(windows)]
    rune::set_app_icon_resource(1);
    // An app without its icon still works.
    #[cfg(not(windows))]
    let _ = rune::set_app_icon(include_bytes!("../../assets/icon.png").as_slice());
}

/// Where this run finds its vault and keeps its preferences. A development build can be read and
/// driven by other programs, so it never touches the user's preferences, and opens a vault of the
/// user's only if `--config` says so.
fn files(config: Option<PathBuf>, development: bool) -> (FindVault, Option<PathBuf>) {
    if !development {
        return (
            Box::new(move || Config::load(config.clone())),
            settings::Settings::default_path(),
        );
    }
    let find_vault: FindVault = match config {
        Some(config) => Box::new(move || Config::load(Some(config.clone()))),
        None => {
            // Trying again after a failure must come back to the same vault.
            let chosen = OnceCell::new();
            Box::new(move || {
                if let Some(path) = chosen.get() {
                    return Ok(PathBuf::clone(path));
                }
                let path = tempfile::tempdir()?.keep().join("vault.dat");
                Ok(chosen.get_or_init(|| path).clone())
            })
        }
    };
    (find_vault, None)
}

/// keyrex's configuration, for the settings the app shares with the CLI. Development builds use
/// the user's only if `--config` says so, as with the vault.
fn config_file(config: Option<PathBuf>, development: bool) -> Option<PathBuf> {
    if development && config.is_none() {
        return None;
    }
    Config::file(config).ok()
}

fn main() -> ExitCode {
    let arguments = match parse(std::env::args().skip(1)) {
        Ok(Some(arguments)) => arguments,
        Ok(None) => return ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };

    set_icon();
    let development = cfg!(feature = "devtools");
    let config_file = config_file(arguments.config.clone(), development);
    let (find_vault, settings_path) = files(arguments.config, development);
    let activity = app::Activity::default();
    let (keys, pointer) = (activity.clone(), activity.clone());

    let app = hooks(App::new_with(spec(), || unreachable!("replaced below")));
    let handle = app.handle();
    app.init(move || {
        State::start(find_vault, settings_path, activity, Some(handle))
            .with_config_file(config_file)
            .with_cameras(app::Cameras::real())
    })
    // Rune would otherwise read its own flags from the command line.
    .args(arguments.rune)
    .app_id("keyrex")
    .titlebar(view::TITLEBAR)
    .exclude_from_capture(true)
    .on_window_key(move |_| keys.touch())
    .on_window_pointer(move |_| pointer.touch())
    .run();
    ExitCode::SUCCESS
}
