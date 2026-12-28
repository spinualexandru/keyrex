//! Gives the Windows program its icon and version details. Other systems take the icon from
//! `main.rs`.

#![forbid(unsafe_code)]

use rune_update::win_install::resources::{Resources, embed};
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // The target, not the host: this may be a cross-compile.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Both icon files are rendered from ../assets/icon.svg.
    let resources = Resources::new(
        Path::new("../assets/icon.ico"),
        Path::new("app.manifest"),
        "keyrex-gui.exe",
        env!("CARGO_PKG_VERSION"),
    )
    .names("keyrex", "keyrex", "keyrex");
    embed(&resources).expect("embedding the Windows resources");
}
