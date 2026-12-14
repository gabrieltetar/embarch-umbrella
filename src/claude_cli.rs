use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

pub const MCP_SERVER_NAME: &str = "embarch-api";
pub const LEGACY_MCP_SERVER_NAME: &str = "embarch";
pub const CONFIG_DIR_ENV: &str = "CLAUDE_CONFIG_DIR";
const CONFIG_JSON: &str = ".claude.json";

pub fn config_json_candidates(config_dir: Option<&OsStr>, home: Option<&OsStr>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = config_dir.filter(|d| !d.is_empty()) {
        out.push(PathBuf::from(dir).join(CONFIG_JSON));
    }
    if let Some(home) = home.filter(|h| !h.is_empty()) {
        let path = PathBuf::from(home).join(CONFIG_JSON);
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

pub fn config_json_paths() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    config_json_candidates(std::env::var_os(CONFIG_DIR_ENV).as_deref(), home.as_deref())
}

pub fn read_first(paths: &[PathBuf]) -> Result<(PathBuf, Value), String> {
    if paths.is_empty() {
        return Err("neither CLAUDE_CONFIG_DIR, HOME nor USERPROFILE is set, so there is nowhere to look".to_string());
    }
    let mut tried = Vec::new();
    for path in paths {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                return serde_json::from_str::<Value>(&text)
                    .map(|v| (path.clone(), v))
                    .map_err(|e| format!("{} did not parse as JSON ({e})", path.display()));
            }
            Err(e) => tried.push(format!("{} ({e})", path.display())),
        }
    }
    Err(format!("no readable {}", tried.join(", nor ")))
}

pub fn user_servers(config: &Value) -> Option<&serde_json::Map<String, Value>> {
    config.get("mcpServers").and_then(Value::as_object)
}

pub fn entry_args(entry: &Value) -> Vec<String> {
    entry
        .get("args")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

pub fn pinned_config(entry: &Value) -> Option<String> {
    let args = entry_args(entry);
    args.iter().position(|a| a == "--config").and_then(|i| args.get(i + 1).cloned())
}

fn is_under(dir: &str, repo: &str) -> bool {
    let repo = repo.trim_end_matches(['/', '\\']);
    dir == repo || dir.strip_prefix(repo).is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpStep {
    RemoveLegacyLocal { dir: PathBuf },
    AddUser,
    UserPresent { pinned: Option<String> },
    LocalOverride { dir: PathBuf, pinned: Option<String> },
}

pub fn plan_registration(config: Option<&Value>, repo: &Path) -> Vec<McpStep> {
    let mut steps = Vec::new();
    let repo_key = repo.to_string_lossy().into_owned();
    if let Some(projects) = config.and_then(|c| c.get("projects")).and_then(Value::as_object) {
        for (dir, project) in projects {
            if !is_under(dir, &repo_key) {
                continue;
            }
            let Some(servers) = project.get("mcpServers").and_then(Value::as_object) else { continue };
            if servers.contains_key(LEGACY_MCP_SERVER_NAME) {
                steps.push(McpStep::RemoveLegacyLocal { dir: PathBuf::from(dir) });
            }
            if let Some(entry) = servers.get(MCP_SERVER_NAME) {
                steps.push(McpStep::LocalOverride { dir: PathBuf::from(dir), pinned: pinned_config(entry) });
            }
        }
    }
    steps.push(user_registration(config));
    steps
}

pub fn user_registration(config: Option<&Value>) -> McpStep {
    match config.and_then(user_servers).and_then(|s| s.get(MCP_SERVER_NAME)) {
        Some(entry) => McpStep::UserPresent { pinned: pinned_config(entry) },
        None => McpStep::AddUser,
    }
}

pub fn remove_user_args() -> Vec<String> {
    vec!["mcp".into(), "remove".into(), "--scope".into(), "user".into(), MCP_SERVER_NAME.into()]
}

pub fn add_user_args(api: &Path) -> Vec<String> {
    vec![
        "mcp".into(),
        "add".into(),
        "--scope".into(),
        "user".into(),
        MCP_SERVER_NAME.into(),
        "--".into(),
        api.to_string_lossy().into_owned(),
    ]
}

pub fn remove_legacy_local_args() -> Vec<String> {
    vec!["mcp".into(), "remove".into(), "--scope".into(), "local".into(), LEGACY_MCP_SERVER_NAME.into()]
}

pub fn add_user_command(api: &str) -> String {
    format!("claude mcp add --scope user {MCP_SERVER_NAME} -- {api}")
}

pub struct Out {
    pub ok: bool,
    pub text: String,
    pub stdout: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Login {
    Inherit,
    Default,
    Dir(PathBuf),
}

impl Login {
    pub fn label(&self) -> String {
        match self {
            Login::Inherit => "this shell's login".to_string(),
            Login::Default => "the default login (no CLAUDE_CONFIG_DIR)".to_string(),
            Login::Dir(d) => d.display().to_string(),
        }
    }
}

pub trait Cli {
    fn claude(&self, login: &Login, cwd: Option<&Path>, args: &[String]) -> std::io::Result<Out>;
}

pub struct Real {
    pub program: PathBuf,
}

impl Cli for Real {
    fn claude(&self, login: &Login, cwd: Option<&Path>, args: &[String]) -> std::io::Result<Out> {
        let mut c = Command::new(&self.program);
        c.args(args);
        match login {
            Login::Inherit => {}
            Login::Default => {
                c.env_remove(CONFIG_DIR_ENV);
            }
            Login::Dir(dir) => {
                c.env(CONFIG_DIR_ENV, dir);
            }
        }
        if let Some(cwd) = cwd {
            c.current_dir(cwd);
        }
        let o = c.output()?;
        let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
        let text = format!("{stdout}{}", String::from_utf8_lossy(&o.stderr));
        Ok(Out { ok: o.status.success(), text, stdout })
    }
}

pub fn last_line(text: &str) -> String {
    let t = text.trim();
    if t.is_empty() { "no output".into() } else { t.lines().last().unwrap_or("").to_string() }
}

pub fn run_line(cli: &dyn Cli, login: &Login, cwd: Option<&Path>, args: &[String]) -> Result<(), String> {
    match cli.claude(login, cwd, args) {
        Ok(o) if o.ok => Ok(()),
        Ok(o) => Err(format!("`claude {}` exited non-zero ({})", args.join(" "), last_line(&o.text))),
        Err(e) => Err(format!("could not run `claude {}`: {e}", args.join(" "))),
    }
}

pub fn apply_registration(
    cli: &dyn Cli,
    login: &Login,
    steps: &[McpStep],
    api: Option<&Path>,
    dry_run: bool,
) -> Vec<Result<String, String>> {
    let mut out = Vec::new();
    for step in steps {
        out.push(match step {
            McpStep::RemoveLegacyLocal { dir } => {
                let what = format!("removed the old local-scope `{LEGACY_MCP_SERVER_NAME}` registration for {}", dir.display());
                if dry_run {
                    Ok(format!("would have {what}"))
                } else {
                    run_line(cli, login, Some(dir), &remove_legacy_local_args()).map(|_| what)
                }
            }
            McpStep::AddUser => match api {
                None => Err(format!(
                    "embarch-api not found: register it once you have it: {}",
                    add_user_command("<path to embarch-api>")
                )),
                Some(api) if dry_run => Ok(format!("would register `{MCP_SERVER_NAME}` at user scope: {}", add_user_command(&api.display().to_string()))),
                Some(api) => run_line(cli, login, None, &add_user_args(api))
                    .map(|_| format!("registered `{MCP_SERVER_NAME}` at user scope, with no --config: it finds each repo's embarch/embarch.toml from the session's folder")),
            },
            McpStep::UserPresent { pinned: None } => Ok(format!("`{MCP_SERVER_NAME}` is already registered at user scope")),
            McpStep::UserPresent { pinned: Some(config) } => Ok(format!(
                "`{MCP_SERVER_NAME}` is registered at user scope with --config {config}, so every folder uses that one repo's config; to follow each repo's own, run `claude mcp remove --scope user {MCP_SERVER_NAME}` and `{}`",
                add_user_command(&api.map(|a| a.display().to_string()).unwrap_or_else(|| "<path to embarch-api>".into()))
            )),
            McpStep::LocalOverride { dir, pinned } => Ok(format!(
                "a local-scope `{MCP_SERVER_NAME}` registration for {} wins over the user-scope one there{}; left as it is",
                dir.display(),
                pinned.as_deref().map(|c| format!(" (it pins --config {c})")).unwrap_or_default()
            )),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;

    #[test]
    fn the_config_dir_is_read_before_home() {
        let paths = config_json_candidates(Some(OsStr::new("/c/login-a")), Some(OsStr::new("/h")));
        assert_eq!(paths, vec![PathBuf::from("/c/login-a/.claude.json"), PathBuf::from("/h/.claude.json")]);
        assert_eq!(config_json_candidates(Some(OsStr::new("")), Some(OsStr::new("/h"))), vec![PathBuf::from("/h/.claude.json")]);
        assert_eq!(config_json_candidates(None, None), Vec::<PathBuf>::new());
    }

    #[test]
    fn read_first_takes_the_first_readable_file() {
        let dir = std::env::temp_dir().join(format!("umbrella-claude-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let second = dir.join("second.json");
        std::fs::write(&second, r#"{"mcpServers": {}}"#).unwrap();
        let (path, _) = read_first(&[dir.join("missing.json"), second.clone()]).unwrap();
        assert_eq!(path, second);
        let err = read_first(&[dir.join("a.json"), dir.join("b.json")]).unwrap_err();
        assert!(err.starts_with("no readable ") && err.contains("a.json") && err.contains("b.json"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fresh_login_gets_a_user_scope_registration() {
        assert_eq!(plan_registration(None, Path::new("/r")), vec![McpStep::AddUser]);
        assert_eq!(plan_registration(Some(&json!({})), Path::new("/r")), vec![McpStep::AddUser]);
    }

    #[test]
    fn an_old_init_entry_in_the_repo_or_below_it_is_removed_and_others_are_left() {
        let config = json!({
            "projects": {
                "/r": { "mcpServers": { "embarch": { "command": "/b/embarch-api", "args": ["--config", "/r/embarch/embarch.toml"] } } },
                "/r/app": { "mcpServers": { "embarch": { "command": "/b/embarch-api" } } },
                "/r2": { "mcpServers": { "embarch": { "command": "/b/embarch-api" } } },
                "/other": { "mcpServers": { "embarch": { "command": "/b/embarch-api" } } }
            },
            "mcpServers": { "embarch-api": { "command": "/b/embarch-api" } }
        });
        assert_eq!(
            plan_registration(Some(&config), Path::new("/r")),
            vec![
                McpStep::RemoveLegacyLocal { dir: PathBuf::from("/r") },
                McpStep::RemoveLegacyLocal { dir: PathBuf::from("/r/app") },
                McpStep::UserPresent { pinned: None },
            ]
        );
    }

    #[test]
    fn a_pinned_user_registration_and_a_local_override_are_reported_not_changed() {
        let config = json!({
            "projects": { "/r": { "mcpServers": { "embarch-api": { "command": "/b/embarch-api", "args": ["--config", "/x.toml"] } } } },
            "mcpServers": { "embarch-api": { "command": "/b/embarch-api", "args": ["--config", "/y.toml"] } }
        });
        assert_eq!(
            plan_registration(Some(&config), Path::new("/r")),
            vec![
                McpStep::LocalOverride { dir: PathBuf::from("/r"), pinned: Some("/x.toml".into()) },
                McpStep::UserPresent { pinned: Some("/y.toml".into()) },
            ]
        );
    }

    type Call = (Login, Option<PathBuf>, String);

    struct Record {
        calls: RefCell<Vec<Call>>,
        ok: bool,
    }

    impl Cli for Record {
        fn claude(&self, login: &Login, cwd: Option<&Path>, args: &[String]) -> std::io::Result<Out> {
            self.calls.borrow_mut().push((login.clone(), cwd.map(Path::to_path_buf), args.join(" ")));
            Ok(Out { ok: self.ok, text: "said no".into(), stdout: String::new() })
        }
    }

    #[test]
    fn applying_removes_in_the_entrys_folder_and_adds_at_user_scope_in_the_given_login() {
        let rec = Record { calls: RefCell::new(vec![]), ok: true };
        let steps = vec![McpStep::RemoveLegacyLocal { dir: PathBuf::from("/r/app") }, McpStep::AddUser];
        let login = Login::Dir(PathBuf::from("/c/a"));
        let lines = apply_registration(&rec, &login, &steps, Some(Path::new("/b/embarch-api")), false);
        assert!(lines.iter().all(Result::is_ok), "{lines:?}");
        assert_eq!(
            *rec.calls.borrow(),
            vec![
                (login.clone(), Some(PathBuf::from("/r/app")), "mcp remove --scope local embarch".to_string()),
                (login.clone(), None, "mcp add --scope user embarch-api -- /b/embarch-api".to_string()),
            ]
        );
    }

    #[test]
    fn a_dry_run_or_a_missing_binary_runs_nothing() {
        let rec = Record { calls: RefCell::new(vec![]), ok: true };
        let lines = apply_registration(&rec, &Login::Inherit, &[McpStep::AddUser], Some(Path::new("/b/embarch-api")), true);
        assert!(lines[0].as_ref().unwrap().starts_with("would register"));
        let lines = apply_registration(&rec, &Login::Inherit, &[McpStep::AddUser], None, false);
        assert!(lines[0].as_ref().unwrap_err().contains("claude mcp add --scope user embarch-api -- <path to embarch-api>"));
        assert!(rec.calls.borrow().is_empty());
    }

    #[test]
    fn a_failed_command_is_an_error_naming_it() {
        let rec = Record { calls: RefCell::new(vec![]), ok: false };
        let lines = apply_registration(&rec, &Login::Inherit, &[McpStep::AddUser], Some(Path::new("/b/embarch-api")), false);
        assert_eq!(lines[0].as_ref().unwrap_err(), "`claude mcp add --scope user embarch-api -- /b/embarch-api` exited non-zero (said no)");
    }
}
