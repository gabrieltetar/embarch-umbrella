use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

pub use embarch_core_client::CoreConfig;
pub use embarch_firmware_build::config::ProjectConfig;

pub fn artifact_path_under_build_dir(project: &ProjectConfig) -> Option<PathBuf> {
    project.artifact_path.as_ref().map(|p| project.build_dir().join(p))
}

pub fn resolved_build_dir_root(project: &ProjectConfig) -> Option<PathBuf> {
    let root = project.build_dir_root.as_ref()?;
    Some(if root.is_absolute() {
        root.clone()
    } else {
        project.source_path.join(root)
    })
}

#[derive(Debug, Deserialize)]
pub struct Config {
    pub core: CoreConfig,
    #[serde(default, rename = "projects")]
    pub projects: Vec<ProjectConfig>,
}

impl Config {
    pub fn load_from_path(path: &Path) -> Result<Config> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file at {}", path.display()))?;
        let config: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse config file at {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for project in &self.projects {
            if !seen.insert(project.name.as_str()) {
                anyhow::bail!("duplicate project name '{}' in config", project.name);
            }
            if !project.retired_targets.is_empty() {
                anyhow::bail!(
                    "project '{}' declares [[projects.targets]], which is retired \
                     (`embarch-api` decision 53) — nothing ever selected a row. Declare one \
                     [[projects]] entry per target instead",
                    project.name
                );
            }
            if project.retired_soc_chip_overrides.is_some() {
                anyhow::bail!(
                    "project '{}' declares soc_chip_overrides, which is retired and was never \
                     built (`embarch-api` decision 13) — remove the key",
                    project.name
                );
            }
        }
        Ok(())
    }
}

/// Which `embarch.toml` `doctor` and `status` read: `--config`, then
/// `EMBARCH_API_CONFIG`, then the walk up from the current directory, through
/// `embarch_core_client::config_discovery` so it is the file `embarch-api`
/// loads (`embarch-api` decision 152; umbrella decision 73).
///
/// `Ok(None)` is only "nothing named and the walk found none". A path that
/// was named (flag or variable) and is not a file is an `Err` naming it, never
/// a fall-through to another file. `init` does not call this: it scaffolds a
/// config at the repo root and takes no `--config`.
pub fn discover_config_path(explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    discover_with(explicit, std::env::var_os(embarch_core_client::config_discovery::CONFIG_ENV_VAR).as_deref(), &cwd)
}

fn discover_with(explicit: Option<&Path>, env_value: Option<&std::ffi::OsStr>, start: &Path) -> Result<Option<PathBuf>> {
    let named = explicit.is_some() || env_value.is_some_and(|v| !v.is_empty());
    match embarch_core_client::config_discovery::find_config_path_with(explicit, env_value, start) {
        Ok(p) => Ok(Some(p)),
        Err(e) if named => Err(e),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "[core]\nbase_url = \"auto\"\n\n[[projects]]\nname = \"fw\"\nsource_path = \"/repo\"\nbuild_command = [\"west\", \"build\"]\nartifact_path = \"build/zephyr/zephyr.hex\"\nchip = \"CHANGE-ME\"\nflash_format = \"hex\"\n";

    #[test]
    fn parses_a_scaffolded_config() {
        let dir = std::env::temp_dir().join(format!(
            "embarch-umbrella-config-test-{:?}",
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("embarch.toml");
        std::fs::write(&path, SAMPLE).unwrap();

        let config = Config::load_from_path(&path).unwrap();
        assert!(config.core.is_auto());
        assert_eq!(config.projects.len(), 1);
        assert_eq!(config.projects[0].chip.as_deref(), Some("CHANGE-ME"));
        assert_eq!(
            artifact_path_under_build_dir(&config.projects[0]),
            Some(PathBuf::from("/repo/build/zephyr/zephyr.hex"))
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn build_cwd_is_joined_under_source_path() {
        let mut raw = SAMPLE.replace(
            "source_path = \"/repo\"",
            "source_path = \"/repo\"\nbuild_cwd = \"app/fw\"",
        );
        raw.push('\n');
        let dir = std::env::temp_dir().join(format!(
            "embarch-umbrella-config-test-cwd-{:?}",
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("embarch.toml");
        std::fs::write(&path, &raw).unwrap();

        let config = Config::load_from_path(&path).unwrap();
        assert_eq!(config.projects[0].build_dir(), PathBuf::from("/repo/app/fw"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn zephyr_west_project_parses_without_static_fields() {
        let raw = "[core]\nbase_url = \"auto\"\n\n[[projects]]\nname = \"fw\"\nsource_path = \"/repo\"\ndiscovery = \"zephyr-west\"\nwest_binary = \"west\"\nflash_format = \"hex\"\n";
        let dir = std::env::temp_dir().join(format!(
            "embarch-umbrella-config-test-zw-{:?}",
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("embarch.toml");
        std::fs::write(&path, raw).unwrap();

        let config = Config::load_from_path(&path).unwrap();
        assert!(config.projects[0].is_zephyr_west());
        assert_eq!(config.projects[0].chip, None);
        assert_eq!(artifact_path_under_build_dir(&config.projects[0]), None);

        std::fs::remove_dir_all(&dir).ok();
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("embarch-umbrella-discover-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn discover_flag_beats_variable_and_walk() {
        let d = scratch("flag");
        std::fs::create_dir_all(d.join("embarch")).unwrap();
        std::fs::write(d.join("embarch/embarch.toml"), "").unwrap();
        let flag = d.join("flag.toml");
        let var = d.join("var.toml");
        std::fs::write(&flag, "").unwrap();
        std::fs::write(&var, "").unwrap();
        let got = discover_with(Some(&flag), Some(var.as_os_str()), &d).unwrap();
        assert_eq!(got, Some(flag));
    }

    #[test]
    fn discover_variable_beats_walk() {
        let d = scratch("var");
        std::fs::create_dir_all(d.join("embarch")).unwrap();
        std::fs::write(d.join("embarch/embarch.toml"), "").unwrap();
        let var = d.join("var.toml");
        std::fs::write(&var, "").unwrap();
        assert_eq!(discover_with(None, Some(var.as_os_str()), &d).unwrap(), Some(var));
    }

    #[test]
    fn discover_walks_up_from_a_subdirectory() {
        let d = scratch("walk");
        std::fs::create_dir_all(d.join("embarch")).unwrap();
        std::fs::write(d.join("embarch/embarch.toml"), "").unwrap();
        let sub = d.join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        assert_eq!(discover_with(None, None, &sub).unwrap(), Some(d.join("embarch/embarch.toml")));
    }

    #[test]
    fn discover_finds_nothing_is_none_but_a_named_missing_file_is_an_error() {
        let d = scratch("none");
        assert_eq!(discover_with(None, None, &d).unwrap(), None);
        let missing = d.join("nope.toml");
        assert!(discover_with(Some(&missing), None, &d).is_err());
        assert!(discover_with(None, Some(missing.as_os_str()), &d).is_err());
    }
}
