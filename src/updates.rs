//! Opt-in release notifications shared by the terminal and desktop app.

use semver::Version;
use serde::Deserialize;
use std::{fs, path::Path, time::Duration};

const INDEX: &str = "https://index.crates.io/ke/yr/keyrex";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Call only after opt-in. Failure to check must never prevent access to a vault.
pub fn check() -> Option<String> {
    let cache = dirs::cache_dir()?.join("keyrex");
    fs::create_dir_all(&cache).ok()?;
    if !claim_check(&cache.join("update-check"))? {
        return None;
    }

    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(2)))
        .max_redirects(0)
        .build()
        .new_agent();
    let index = agent
        .get(INDEX)
        .call()
        .ok()?
        .body_mut()
        .with_config()
        .limit(2 * 1024 * 1024)
        .read_to_string()
        .ok()?;
    let current = Version::parse(env!("CARGO_PKG_VERSION")).ok()?;
    let latest = newer_release(&index, &current)?;
    Some(format!(
        "KeyRex {latest} is available (installed: {current})."
    ))
}

// Mark attempts before the request so offline launches don't repeatedly wait for a timeout.
fn claim_check(stamp: &Path) -> Option<bool> {
    if fs::File::create_new(stamp).is_ok() {
        return Some(true);
    }
    // Two processes can start together when the previous check expires.
    let file = fs::File::options().write(true).open(stamp).ok()?;
    file.try_lock().ok()?;
    let age = file
        .metadata()
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .unwrap_or(DAY);
    if age < DAY {
        return Some(false);
    }
    file.set_modified(std::time::SystemTime::now()).ok()?;
    Some(true)
}

fn newer_release(index: &str, current: &Version) -> Option<Version> {
    // The crates.io sparse index has one JSON object per published version.
    #[derive(Deserialize)]
    struct Release<'a> {
        vers: &'a str,
        yanked: bool,
    }
    index
        .lines()
        .filter_map(|line| serde_json::from_str::<Release>(line).ok())
        .filter(|release| !release.yanked)
        .filter_map(|release| Version::parse(release.vers).ok())
        .filter(|version| version.pre.is_empty() && version.cmp_precedence(current).is_gt())
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_only_newer_stable_releases() {
        let index = r#"{"vers":"0.10.0","yanked":false}
{"vers":"0.9.9","yanked":false}
{"vers":"1.0.0-beta.1","yanked":false}
{"vers":"0.11.0","yanked":true}
{"vers":"invalid","yanked":false}"#;
        assert_eq!(
            newer_release(index, &Version::new(0, 9, 9)),
            Some(Version::new(0, 10, 0))
        );
        assert_eq!(newer_release(index, &Version::new(0, 10, 0)), None);
        assert_eq!(newer_release(index, &Version::new(1, 0, 0)), None);
        assert_eq!(newer_release("not JSON", &Version::new(0, 1, 0)), None);
    }

    #[test]
    fn attempts_are_throttled_for_a_day() {
        let dir = tempfile::tempdir().unwrap();
        let stamp = dir.path().join("update-check");
        assert_eq!(claim_check(&stamp), Some(true));
        assert_eq!(claim_check(&stamp), Some(false));
        fs::File::options()
            .write(true)
            .open(&stamp)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - DAY)
            .unwrap();
        assert_eq!(claim_check(&stamp), Some(true));
    }
}
