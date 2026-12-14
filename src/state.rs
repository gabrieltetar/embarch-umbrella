//! What `setup` remembers between runs.
//!
//! Deliberately tiny, and deliberately *not* an address. The topology class
//! is stable; the address behind it isn't (decision 6), so
//! persisting a URL would recreate the staleness this suite just finished
//! removing. What's worth writing down is only what re-detection can't cheaply
//! rediscover: which class we concluded, the remote host if the operator named
//! one, and where a Windows-side `embarch-core.exe` was found from WSL2.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Bumped if the shape below ever changes incompatibly. Present from the
/// start so a future version can tell "old file" from "corrupt file."
pub const STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct State {
    #[serde(default)]
    pub schema_version: u32,
    /// `local` / `wsl-host` / `remote`, as concluded by `setup`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<String>,
    /// The most recent explicit `--host` given to `setup`, if any — sticky
    /// only across a `remote` conclusion: `apply_plan` carries it forward
    /// when the run still concludes `remote`, but a `local`/`wsl-host`
    /// conclusion clears it, since only `remote` ever has one. A stored
    /// value attests only to "the run that wrote this file most recently
    /// concluded `remote` with this host", not to anything earlier
    /// (decisions 48 and 51, `embarch-umbrella/decisions/sticky-host.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Where a Windows-side `embarch-core.exe` was found, when running under
    /// WSL2 — the one location worth caching, since finding it means walking
    /// `/mnt/c` (locate.rs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_exe: Option<PathBuf>,
    /// Local `embarch-dev-bench` checkout, for `doctor` check 13's
    /// `git describe`-vs-`HelloAck.firmware_version` staleness check
    /// (decision 19, `embarch-dev-bench` decision 25). Set by `setup
    /// --dev-bench-repo <path>`; unlike `core_exe`, not
    /// something re-detection can rediscover on its own — a git checkout can
    /// live anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_bench_repo_path: Option<PathBuf>,
    /// The three paths `deploy-core` cannot rediscover (decision 32),
    /// remembered **only after a deploy that actually
    /// landed** — so a wrong `--windows-root` isn't persisted for the next
    /// run to inherit.
    ///
    /// Same rule as `dev_bench_repo_path` above and the same reason: a
    /// checkout, a source copy, and a `cargo.exe` outside the WSL `PATH` can
    /// each live anywhere, and probing for them would find a stale tree as
    /// often as the right one. Note what is deliberately *not* here: the
    /// install target. The service's own `BINARY_PATH_NAME` is authoritative
    /// and free to read, so caching it could only go stale against the thing
    /// it describes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_source_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_windows_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_cargo_exe: Option<PathBuf>,
    /// The PID of the development Core `deploy-core` started, so the next
    /// deploy or `--restore-service` stops that process and never one found
    /// by name (decision 68). Cleared when it is stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_dev_core_pid: Option<u32>,
    /// Every firmware repo `embarch init` ran in, so the elevated install can
    /// later write `embarch/core-fingerprint` into each (decision 65). The
    /// field defaults: a file written before it existed loads with none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registered_repos: Vec<RegisteredRepo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_logins: Vec<crate::agent_layer::AgentLogin>,
}

/// One repo `embarch init` registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredRepo {
    pub path: PathBuf,
    /// Set when `init --container` ran here; a repo without one is registered
    /// too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<RegisteredContainer>,
}

/// The agent's container for one repo: its name and the two folders `init`
/// created for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredContainer {
    pub name: String,
    pub definition_dir: PathBuf,
    pub exchange_dir: PathBuf,
}

/// Resolve the config directory from environment values.
///
/// Pure so the platform branches are testable without setting real env vars
/// or having the directories exist. Follows XDG on Unix and `%APPDATA%` on
/// Windows rather than pulling in a crate for fifteen lines.
pub fn config_dir_from(
    windows: bool,
    appdata: Option<&str>,
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    let base = if windows {
        PathBuf::from(appdata.filter(|s| !s.is_empty())?)
    } else if let Some(xdg) = xdg_config_home.filter(|s| !s.is_empty()) {
        PathBuf::from(xdg)
    } else {
        PathBuf::from(home.filter(|s| !s.is_empty())?).join(".config")
    };
    Some(base.join("embarch"))
}

fn config_dir() -> Result<PathBuf> {
    config_dir_from(
        cfg!(windows),
        std::env::var("APPDATA").ok().as_deref(),
        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
    .context("could not determine a config directory (no APPDATA, XDG_CONFIG_HOME, or HOME set)")
}

pub fn state_path_in_home(home: &str) -> Option<PathBuf> {
    config_dir_from(false, None, None, Some(home)).map(|d| d.join("umbrella.toml"))
}

pub fn state_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("umbrella.toml"))
}

/// Read the saved state. A missing file is not an error — it just means
/// `setup` hasn't run, which every command has to cope with anyway.
pub fn load() -> State {
    let Ok(path) = state_path() else {
        return State::default();
    };
    load_from(&path).unwrap_or_default()
}

pub(crate) fn load_from(path: &Path) -> Option<State> {
    let text = std::fs::read_to_string(path).ok()?;
    match toml::from_str::<State>(&text) {
        Ok(state) => Some(state),
        Err(e) => {
            // Warn rather than fail: a corrupt state file should not stop
            // someone diagnosing a machine, and re-running `setup` fixes it.
            tracing::warn!("ignoring unreadable state file {}: {e}", path.display());
            None
        }
    }
}

pub fn save(state: &State) -> Result<()> {
    save_to(&state_path()?, state)
}

/// The path passed in rather than resolved here, so `setup` can name every
/// location it writes to in one place — which is what lets `--dry-run`
/// (decision 21) report the state file it would write without writing one.
pub fn save_to(path: &Path, state: &State) -> Result<()> {
    let dir = path
        .parent()
        .context("state path has no parent directory")?;
    std::fs::create_dir_all(dir)
        .with_context(|| format!("could not create {}", dir.display()))?;
    let mut state = state.clone();
    state.schema_version = STATE_SCHEMA_VERSION;
    let text = toml::to_string_pretty(&state).context("could not serialize state")?;
    std::fs::write(path, text).with_context(|| format!("could not write {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_uses_appdata() {
        let d = config_dir_from(true, Some("C:\\Users\\me\\AppData\\Roaming"), None, None);
        assert_eq!(
            d,
            Some(PathBuf::from("C:\\Users\\me\\AppData\\Roaming").join("embarch"))
        );
    }

    #[test]
    fn unix_prefers_xdg_over_home() {
        let d = config_dir_from(false, None, Some("/home/me/.cfg"), Some("/home/me"));
        assert_eq!(d, Some(PathBuf::from("/home/me/.cfg/embarch")));
    }

    #[test]
    fn unix_falls_back_to_home_dot_config() {
        let d = config_dir_from(false, None, None, Some("/home/me"));
        assert_eq!(d, Some(PathBuf::from("/home/me/.config/embarch")));
    }

    #[test]
    fn empty_env_values_are_treated_as_unset() {
        assert_eq!(config_dir_from(false, None, Some(""), Some("/home/me")), Some(PathBuf::from("/home/me/.config/embarch")));
        assert_eq!(config_dir_from(false, None, None, Some("")), None);
        assert_eq!(config_dir_from(true, Some(""), None, Some("/home/me")), None);
    }

    #[test]
    fn state_round_trips_and_omits_empty_fields() {
        let state = State {
            schema_version: STATE_SCHEMA_VERSION,
            topology: Some("wsl-host".into()),
            host: None,
            core_exe: Some(PathBuf::from("/mnt/c/embarch/embarch-core.exe")),
            dev_bench_repo_path: None,
            // One of `deploy-core`'s three paths set and two not, so this
            // test also covers the skip_serializing_if on the new fields.
            deploy_source_root: Some(PathBuf::from("/home/me/Github/embarch")),
            deploy_windows_root: None,
            deploy_cargo_exe: None,
            deploy_dev_core_pid: Some(4242),
            registered_repos: vec![],
            agent_logins: vec![],
        };
        let text = toml::to_string_pretty(&state).unwrap();
        // Match the key, not the substring — `topology = "wsl-host"` contains
        // "host" and made an earlier version of this assertion fail against
        // perfectly correct output.
        assert!(
            !text.lines().any(|l| l.trim_start().starts_with("host")),
            "None fields must not be written: {text}"
        );
        assert_eq!(toml::from_str::<State>(&text).unwrap(), state);
    }

    #[test]
    fn an_empty_file_loads_as_default() {
        assert_eq!(toml::from_str::<State>("").unwrap(), State::default());
    }
}
