use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::agent_layer::{self, AgentLogin, BENCH};
use crate::claude_cli::{Login, McpStep};
use crate::json_ordered;

pub const NAME: &str = "Claude Code agent layer";
pub const SELF_TEST_DENIED: &str = "west flash -d build";
pub const SELF_TEST_ALLOWED: &str = "west twister -p native_sim -T tests";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub level: Level,
    pub code: &'static str,
    pub detail: String,
    pub fix: Option<String>,
    pub login: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginFact {
    pub id: String,
    pub installed: Option<String>,
    pub enabled: bool,
    pub release: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Engine {
    Works,
    Broken(String),
    NotRun(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginFacts {
    pub label: String,
    pub fix: String,
    pub marketplace_known: bool,
    pub plugins: Vec<PluginFact>,
    pub mcp_registered: bool,
    pub permissions_recorded: usize,
    pub permissions_missing: usize,
    pub engine: Engine,
}

pub fn setup_fix(login: &Login) -> String {
    match login {
        Login::Dir(d) => format!("embarch setup --agent-layer-only --claude-config {}", d.display()),
        _ => "embarch setup --agent-layer-only".to_string(),
    }
}

pub fn judge(f: &LoginFacts) -> Verdict {
    let mut fails: Vec<(&'static str, String)> = Vec::new();
    let mut warns: Vec<(&'static str, String)> = Vec::new();
    if !f.marketplace_known {
        fails.push(("marketplace-unknown", "the `embarch` marketplace is not known".to_string()));
    }
    for p in &f.plugins {
        match &p.installed {
            None => fails.push(("plugin-missing", format!("{} is not installed", p.id))),
            Some(_) if !p.enabled => fails.push(("plugin-disabled", format!("{} is installed but off", p.id))),
            Some(v) => {
                if let Some(r) = p.release.as_ref().filter(|r| *r != v) {
                    warns.push(("plugin-stale", format!("{} is {v}; the installed release carries {r}", p.id)));
                }
            }
        }
    }
    if !f.mcp_registered {
        fails.push(("mcp-missing", "`embarch-api` is not registered at user scope".to_string()));
    }
    match &f.engine {
        Engine::Works => {}
        Engine::Broken(why) => fails.push(("engine-broken", format!("the bench rules' self-test failed: {why}"))),
        Engine::NotRun(why) => warns.push(("engine-not-run", format!("the bench rules' self-test did not run: {why}"))),
    }
    if f.permissions_missing > 0 {
        warns.push((
            "permissions-missing",
            format!("{} of the {} permission rules setup added are gone", f.permissions_missing, f.permissions_recorded),
        ));
    }
    let (level, code, detail) = if let Some((code, _)) = fails.first() {
        (Level::Fail, *code, fails.iter().chain(&warns).map(|(_, d)| d.as_str()).collect::<Vec<_>>().join("; "))
    } else if let Some((code, _)) = warns.first() {
        (Level::Warn, *code, warns.iter().map(|(_, d)| d.as_str()).collect::<Vec<_>>().join("; "))
    } else {
        let ids: Vec<String> = f.plugins.iter().map(|p| format!("{} {}", p.id, p.installed.as_deref().unwrap_or("?"))).collect();
        (
            Level::Pass,
            "agent-layer-ok",
            format!(
                "{}; `embarch-api` registered; the bench rules deny a hand flash and pass a twister run; {} permission rule(s) in place",
                ids.join(", "),
                f.permissions_recorded
            ),
        )
    };
    Verdict {
        level,
        code,
        detail: format!("{}: {detail}", f.label),
        fix: (level != Level::Pass).then(|| f.fix.clone()),
        login: Some(f.label.clone()),
    }
}

pub fn no_login_recorded() -> Verdict {
    Verdict {
        level: Level::Warn,
        code: "no-login-recorded",
        detail: "`embarch setup` has set up no Claude Code login: no suite plugins, MCP registration or permission split were checked".to_string(),
        fix: Some("embarch setup --agent-layer-only --claude-config <your login folder>, once per login".to_string()),
        login: None,
    }
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

pub fn release_version(plugins_dir: Option<&Path>, id: &str) -> Option<String> {
    let dir = plugins_dir?;
    let name = id.split('@').next()?;
    let market = read_json(&dir.join(".claude-plugin").join("marketplace.json"))?;
    let source = market.get("plugins")?.as_array()?.iter().find(|p| p.get("name").and_then(Value::as_str) == Some(name))?.get("source")?.as_str()?.to_string();
    read_json(&dir.join(source).join(".claude-plugin").join("plugin.json"))?.get("version")?.as_str().map(str::to_string)
}

pub fn install_path(files: &agent_layer::LoginFiles, id: &str) -> Option<PathBuf> {
    let installed = read_json(&files.plugins.join("installed_plugins.json"))?;
    installed.get("plugins")?.get(id)?.as_array()?.iter().find(|r| r.get("scope").and_then(Value::as_str) == Some("user"))?.get("installPath")?.as_str().map(PathBuf::from)
}

fn hook_decision(api: &Path, rules: &Path, command: &str) -> Result<String, String> {
    let mut child = Command::new(api)
        .args(["hook", "--rules-dir"])
        .arg(rules)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not run {} hook: {e}", api.display()))?;
    let payload = serde_json::json!({ "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": { "command": command }, "cwd": "/work/firmware-repo" });
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.to_string().as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|_| format!("`embarch-api hook` printed no JSON for `{command}`"))?;
    if let Some(msg) = v.get("systemMessage").and_then(Value::as_str).filter(|m| m.starts_with("embarch-api hook:")) {
        return Err(msg.to_string());
    }
    Ok(v.get("hookSpecificOutput").and_then(|o| o.get("permissionDecision")).and_then(Value::as_str).unwrap_or("allow").to_string())
}

pub fn self_test(api: Option<&Path>, bench: Option<&Path>) -> Engine {
    let Some(api) = api else { return Engine::NotRun("embarch-api not found".to_string()) };
    let Some(bench) = bench else { return Engine::NotRun(format!("{BENCH} is not installed")) };
    let rules = bench.join("rules");
    match (hook_decision(api, &rules, SELF_TEST_DENIED), hook_decision(api, &rules, SELF_TEST_ALLOWED)) {
        (Ok(d), Ok(a)) if d == "deny" && a == "allow" => Engine::Works,
        (Ok(d), Ok(a)) => Engine::Broken(format!("`{SELF_TEST_DENIED}` came back {d}, `{SELF_TEST_ALLOWED}` {a}")),
        (Err(e), _) | (_, Err(e)) => Engine::Broken(e),
    }
}

fn permissions_missing(settings: &Path, added: &[String]) -> usize {
    let present = std::fs::read_to_string(settings).ok().and_then(|t| json_ordered::parse(&t).ok());
    added
        .iter()
        .filter(|entry| {
            let Some((class, rule)) = entry.split_once(':') else { return false };
            !present
                .as_ref()
                .and_then(|s| s.get("permissions"))
                .and_then(|p| p.get(class))
                .is_some_and(|list| list.strings().contains(&rule))
        })
        .count()
}

pub fn gather(record: &AgentLogin, home: &Path, api: Option<&Path>, plugins_dir: Option<&Path>) -> LoginFacts {
    let login = record.login();
    let files = agent_layer::files_for(&login, home);
    let seen = agent_layer::read_seen(&files);
    let mut ids: Vec<String> = vec![BENCH.to_string()];
    for id in &record.plugins_installed {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    let plugins = ids
        .iter()
        .map(|id| PluginFact {
            id: id.clone(),
            installed: seen.installed.iter().find(|(i, _)| i == id).map(|(_, v)| v.clone()),
            enabled: seen.enabled.iter().any(|(i, on)| i == id && *on),
            release: release_version(plugins_dir, id),
        })
        .collect();
    LoginFacts {
        label: login.label(),
        fix: setup_fix(&login),
        marketplace_known: seen.marketplace.is_some(),
        plugins,
        mcp_registered: matches!(seen.mcp, McpStep::UserPresent { .. }),
        permissions_recorded: record.permissions_added.len(),
        permissions_missing: permissions_missing(&files.settings, &record.permissions_added),
        engine: self_test(api, install_path(&files, BENCH).as_deref()),
    }
}

pub fn verdicts(records: &[AgentLogin], home: Option<&Path>, api: Option<&Path>, plugins_dir: Option<&Path>) -> Vec<Verdict> {
    let Some(home) = home else {
        return vec![Verdict {
            level: Level::Warn,
            code: "no-home",
            detail: "neither HOME nor USERPROFILE is set, so no login's files can be read".to_string(),
            fix: None,
            login: None,
        }];
    };
    if records.is_empty() {
        return vec![no_login_recorded()];
    }
    records.iter().map(|r| judge(&gather(r, home, api, plugins_dir))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> LoginFacts {
        LoginFacts {
            label: "/h/.claude-a".into(),
            fix: "embarch setup --agent-layer-only --claude-config /h/.claude-a".into(),
            marketplace_known: true,
            plugins: vec![PluginFact { id: BENCH.into(), installed: Some("0.1.0".into()), enabled: true, release: Some("0.1.0".into()) }],
            mcp_registered: true,
            permissions_recorded: 65,
            permissions_missing: 0,
            engine: Engine::Works,
        }
    }

    #[test]
    fn a_healthy_login_passes_and_names_what_it_checked() {
        let v = judge(&healthy());
        assert_eq!((v.level, v.code), (Level::Pass, "agent-layer-ok"));
        assert!(v.detail.starts_with("/h/.claude-a: embarch-api@embarch 0.1.0; "), "{}", v.detail);
        assert_eq!(v.fix, None);
        assert_eq!(v.login.as_deref(), Some("/h/.claude-a"));
    }

    type Breakage = Box<dyn Fn(&mut LoginFacts)>;

    #[test]
    fn each_verdict_has_its_code() {
        let cases: Vec<(Breakage, Level, &str)> = vec![
            (Box::new(|f| f.marketplace_known = false), Level::Fail, "marketplace-unknown"),
            (Box::new(|f| f.plugins[0].installed = None), Level::Fail, "plugin-missing"),
            (Box::new(|f| f.plugins[0].enabled = false), Level::Fail, "plugin-disabled"),
            (Box::new(|f| f.mcp_registered = false), Level::Fail, "mcp-missing"),
            (Box::new(|f| f.engine = Engine::Broken("x".into())), Level::Fail, "engine-broken"),
            (Box::new(|f| f.plugins[0].release = Some("0.2.0".into())), Level::Warn, "plugin-stale"),
            (Box::new(|f| f.permissions_missing = 3), Level::Warn, "permissions-missing"),
            (Box::new(|f| f.engine = Engine::NotRun("x".into())), Level::Warn, "engine-not-run"),
        ];
        for (break_it, level, code) in cases {
            let mut f = healthy();
            break_it(&mut f);
            let v = judge(&f);
            assert_eq!((v.level, v.code), (level, code), "{}", v.detail);
            assert_eq!(v.fix.as_deref(), Some("embarch setup --agent-layer-only --claude-config /h/.claude-a"));
        }
    }

    #[test]
    fn a_fail_lists_the_warnings_too() {
        let mut f = healthy();
        f.mcp_registered = false;
        f.permissions_missing = 2;
        let v = judge(&f);
        assert_eq!(v.code, "mcp-missing");
        assert!(v.detail.contains("2 of the 65 permission rules"), "{}", v.detail);
    }

    #[test]
    fn no_recorded_login_is_a_warn_naming_the_command() {
        let v = verdicts(&[], Some(Path::new("/h")), None, None);
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].level, v[0].code), (Level::Warn, "no-login-recorded"));
    }

    #[test]
    fn the_release_version_is_read_through_the_marketplace() {
        let dir = std::env::temp_dir().join(format!("umbrella-agent-check-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(dir.join("embarch-api").join(".claude-plugin")).unwrap();
        std::fs::write(dir.join(".claude-plugin").join("marketplace.json"), r#"{"name":"embarch","plugins":[{"name":"embarch-api","source":"./embarch-api"}]}"#).unwrap();
        std::fs::write(dir.join("embarch-api").join(".claude-plugin").join("plugin.json"), r#"{"name":"embarch-api","version":"0.3.1"}"#).unwrap();
        assert_eq!(release_version(Some(&dir), BENCH).as_deref(), Some("0.3.1"));
        assert_eq!(release_version(Some(&dir), "embarch-desk@embarch"), None);
        assert_eq!(release_version(None, BENCH), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_self_test_passes_against_a_hook_capable_embarch_api_and_the_shipped_rules() {
        let Some(api) = std::env::var_os("EMBARCH_API_BIN").map(PathBuf::from) else {
            eprintln!("skipped: set EMBARCH_API_BIN to an embarch-api with `hook`");
            return;
        };
        let bench = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("embarch-api").join("plugin");
        assert_eq!(self_test(Some(&api), Some(&bench)), Engine::Works);
        let empty = std::env::temp_dir().join(format!("umbrella-empty-rules-{}", std::process::id()));
        std::fs::create_dir_all(empty.join("rules")).unwrap();
        assert!(matches!(self_test(Some(&api), Some(&empty)), Engine::Broken(w) if w.contains("came back allow")));
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn the_self_test_needs_the_binary_and_the_plugin() {
        assert!(matches!(self_test(None, Some(Path::new("/p"))), Engine::NotRun(w) if w.contains("embarch-api not found")));
        assert!(matches!(self_test(Some(Path::new("/b/embarch-api")), None), Engine::NotRun(w) if w.contains("not installed")));
        assert!(matches!(self_test(Some(Path::new("/no/such/embarch-api")), Some(Path::new("/p"))), Engine::Broken(w) if w.contains("could not run")));
    }
}
