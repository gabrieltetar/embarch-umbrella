use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::claude_cli::{self, Cli, Login, McpStep};

pub const MARKETPLACE: &str = "embarch";
pub const GITHUB_MARKETPLACE: &str = "gabrieltetar/embarch-umbrella";
pub const BENCH: &str = "embarch-api@embarch";
pub const DESK: &str = "embarch-desk@embarch";
pub const ATLAS: &str = "embarch-atlas@embarch";
pub const PROMPTU: &str = "embarch-promptu@embarch";
const DIRECTORY_SOURCE: &str = "directory";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLogin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_config: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins_installed: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub marketplace_added: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mcp_registered: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions_added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions_created: Vec<String>,
}

impl AgentLogin {
    pub fn login(&self) -> Login {
        match &self.claude_config {
            Some(d) => Login::Dir(d.clone()),
            None => Login::Default,
        }
    }

    fn for_login(login: &Login) -> AgentLogin {
        AgentLogin { claude_config: login_dir(login).map(Path::to_path_buf), ..AgentLogin::default() }
    }
}

fn login_dir(login: &Login) -> Option<&Path> {
    match login {
        Login::Dir(d) => Some(d),
        _ => None,
    }
}

pub fn resolve_logins(given: &[PathBuf], recorded: &[AgentLogin], env_config_dir: Option<&Path>) -> Vec<Login> {
    let mut out: Vec<Login> = recorded.iter().map(AgentLogin::login).collect();
    for dir in given {
        let login = Login::Dir(std::path::absolute(dir).unwrap_or_else(|_| dir.clone()));
        if !out.contains(&login) {
            out.push(login);
        }
    }
    if out.is_empty() {
        out.push(match env_config_dir.filter(|d| !d.as_os_str().is_empty()) {
            Some(d) => Login::Dir(d.to_path_buf()),
            None => Login::Default,
        });
    }
    out
}

pub fn record_for<'a>(records: &'a mut Vec<AgentLogin>, login: &Login) -> &'a mut AgentLogin {
    let dir = login_dir(login).map(Path::to_path_buf);
    match records.iter().position(|r| r.claude_config == dir) {
        Some(i) => &mut records[i],
        None => {
            records.push(AgentLogin::for_login(login));
            records.last_mut().expect("just pushed")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarketplaceSource {
    Directory(PathBuf),
    Github(String),
}

impl MarketplaceSource {
    pub fn arg(&self) -> String {
        match self {
            MarketplaceSource::Directory(p) => p.display().to_string(),
            MarketplaceSource::Github(r) => r.clone(),
        }
    }
}

pub fn release_marketplace(plugins_dir: Option<&Path>) -> MarketplaceSource {
    match plugins_dir.filter(|d| d.join(".claude-plugin").join("marketplace.json").is_file()) {
        Some(d) => MarketplaceSource::Directory(d.to_path_buf()),
        None => MarketplaceSource::Github(GITHUB_MARKETPLACE.to_string()),
    }
}

pub struct LoginFiles {
    pub plugins: PathBuf,
    pub settings: PathBuf,
    pub claude_json: PathBuf,
}

pub fn files_for(login: &Login, home: &Path) -> LoginFiles {
    match login {
        Login::Dir(d) => LoginFiles { plugins: d.join("plugins"), settings: d.join("settings.json"), claude_json: d.join(".claude.json") },
        _ => {
            let dot = home.join(".claude");
            LoginFiles { plugins: dot.join("plugins"), settings: dot.join("settings.json"), claude_json: home.join(".claude.json") }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownMarketplace {
    pub source: String,
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub marketplace: Option<KnownMarketplace>,
    pub installed: Vec<(String, String)>,
    pub enabled: Vec<(String, bool)>,
    pub mcp: McpStep,
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

pub fn read_seen(files: &LoginFiles) -> Seen {
    let marketplace = read_json(&files.plugins.join("known_marketplaces.json")).and_then(|v| {
        let source = v.get(MARKETPLACE)?.get("source")?;
        Some(KnownMarketplace {
            source: source.get("source").and_then(Value::as_str).unwrap_or_default().to_string(),
            location: ["path", "repo", "url"]
                .iter()
                .find_map(|k| source.get(*k).and_then(Value::as_str))
                .unwrap_or_default()
                .to_string(),
        })
    });
    let installed = read_json(&files.plugins.join("installed_plugins.json"))
        .and_then(|v| v.get("plugins").and_then(Value::as_object).cloned())
        .map(|plugins| {
            plugins
                .iter()
                .filter_map(|(id, records)| {
                    records.as_array()?.iter().find(|r| r.get("scope").and_then(Value::as_str) == Some("user")).map(|r| {
                        (id.clone(), r.get("version").and_then(Value::as_str).unwrap_or_default().to_string())
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let enabled = read_json(&files.settings)
        .and_then(|v| v.get("enabledPlugins").and_then(Value::as_object).cloned())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_bool().unwrap_or(false))).collect())
        .unwrap_or_default();
    let mcp = claude_cli::user_registration(read_json(&files.claude_json).as_ref());
    Seen { marketplace, installed, enabled, mcp }
}

impl Seen {
    fn version_of(&self, id: &str) -> Option<&str> {
        self.installed.iter().find(|(i, _)| i == id).map(|(_, v)| v.as_str())
    }

    fn is_enabled(&self, id: &str) -> bool {
        self.enabled.iter().any(|(i, on)| i == id && *on)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    AddMarketplace { source: MarketplaceSource, repoint: bool },
    KeepMarketplace(String),
    Install(String),
    Enable(String),
    Update { id: String, from: String },
    RegisterMcp,
    McpPresent(Option<String>),
    Skip { what: String, why: String },
}

pub struct Wanted<'a> {
    pub id: &'a str,
    pub missing: Option<String>,
}

pub fn plan(seen: &Seen, source: &MarketplaceSource, managed_root: Option<&Path>, wanted: &[Wanted], api: Option<&Path>) -> Vec<Action> {
    let mut actions = Vec::new();
    actions.push(match (&seen.marketplace, source) {
        (None, _) => Action::AddMarketplace { source: source.clone(), repoint: false },
        (Some(k), MarketplaceSource::Directory(want)) if k.source == DIRECTORY_SOURCE && Path::new(&k.location) == want => {
            Action::KeepMarketplace(format!("already points at {}", want.display()))
        }
        (Some(k), MarketplaceSource::Directory(_))
            if k.source == DIRECTORY_SOURCE && managed_root.is_some_and(|root| Path::new(&k.location).starts_with(root)) =>
        {
            Action::AddMarketplace { source: source.clone(), repoint: true }
        }
        (Some(k), _) => Action::KeepMarketplace(format!(
            "kept: it is the {} source {}, not one this setup manages",
            if k.source.is_empty() { "unknown" } else { &k.source },
            k.location
        )),
    });
    for w in wanted {
        if let Some(why) = &w.missing {
            actions.push(Action::Skip { what: w.id.to_string(), why: why.clone() });
            continue;
        }
        match seen.version_of(w.id) {
            None => actions.push(Action::Install(w.id.to_string())),
            Some(from) => {
                if !seen.is_enabled(w.id) {
                    actions.push(Action::Enable(w.id.to_string()));
                }
                actions.push(Action::Update { id: w.id.to_string(), from: from.to_string() });
            }
        }
    }
    actions.push(match (api, &seen.mcp) {
        (None, _) => Action::Skip { what: claude_cli::MCP_SERVER_NAME.to_string(), why: "embarch-api not found".to_string() },
        (Some(_), McpStep::UserPresent { pinned }) => Action::McpPresent(pinned.clone()),
        (Some(_), _) => Action::RegisterMcp,
    });
    actions
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub failed: bool,
    pub text: String,
}

fn ok(text: String) -> Line {
    Line { failed: false, text }
}

fn run(cli: &dyn Cli, login: &Login, args: &[&str]) -> Result<claude_cli::Out, String> {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match cli.claude(login, None, &args) {
        Ok(o) if o.ok => Ok(o),
        Ok(o) => Err(format!("`claude {}` exited non-zero ({})", args.join(" "), claude_cli::last_line(&o.text))),
        Err(e) => Err(format!("could not run `claude {}`: {e}", args.join(" "))),
    }
}

fn line_of(result: Result<String, String>) -> Line {
    match result {
        Ok(text) => ok(text),
        Err(text) => Line { failed: true, text },
    }
}

fn push_once(list: &mut Vec<String>, id: &str) {
    if !list.iter().any(|i| i == id) {
        list.push(id.to_string());
    }
}

fn update_outcome(stdout: &str) -> Option<String> {
    let v: Value = serde_json::from_str(stdout.lines().rev().find(|l| l.trim_start().starts_with('{'))?).ok()?;
    let new = v.get("newVersion").and_then(Value::as_str).unwrap_or("?");
    match v.get("updateOutcome").and_then(Value::as_str)? {
        "updated" => Some(format!("updated from {} to {new}", v.get("oldVersion").and_then(Value::as_str).unwrap_or("?"))),
        "up_to_date" => Some(format!("current at {new}")),
        other => Some(other.to_string()),
    }
}

pub fn apply(cli: &dyn Cli, login: &Login, actions: &[Action], api: Option<&Path>, dry_run: bool, record: &mut AgentLogin) -> Vec<Line> {
    let mut lines = Vec::new();
    for action in actions {
        lines.push(match action {
            Action::AddMarketplace { source, repoint } => {
                let verb = if *repoint { "point the `embarch` marketplace at" } else { "add the `embarch` marketplace from" };
                if dry_run {
                    ok(format!("would {verb} {}", source.arg()))
                } else {
                    line_of(run(cli, login, &["plugin", "marketplace", "add", &source.arg(), "--json"]).map(|_| {
                        if !repoint {
                            record.marketplace_added = true;
                        }
                        format!("{} {}", if *repoint { "pointed the `embarch` marketplace at" } else { "added the `embarch` marketplace from" }, source.arg())
                    }))
                }
            }
            Action::KeepMarketplace(why) => ok(format!("marketplace `embarch`: {why}")),
            Action::Install(id) if dry_run => ok(format!("would install and enable {id}")),
            Action::Install(id) => line_of(run(cli, login, &["plugin", "install", id, "--json"]).map(|_| {
                push_once(&mut record.plugins_installed, id);
                format!("installed and enabled {id}")
            })),
            Action::Enable(id) if dry_run => ok(format!("would enable {id}, installed but off in this login")),
            Action::Enable(id) => line_of(run(cli, login, &["plugin", "enable", id, "--json"]).map(|_| format!("enabled {id}"))),
            Action::Update { id, from } if dry_run => ok(format!("{id} {from} is installed; would update it if the marketplace lists a newer version")),
            Action::Update { id, .. } => line_of(
                run(cli, login, &["plugin", "update", id, "--json"])
                    .map(|o| format!("{id}: {}", update_outcome(&o.stdout).unwrap_or_else(|| "update ran".to_string()))),
            ),
            Action::RegisterMcp => match api {
                None => Line { failed: true, text: "embarch-api not found".to_string() },
                Some(api) if dry_run => ok(format!("would register `{}` at user scope: {}", claude_cli::MCP_SERVER_NAME, claude_cli::add_user_command(&api.display().to_string()))),
                Some(api) => {
                    let args = claude_cli::add_user_args(api);
                    line_of(claude_cli::run_line(cli, login, None, &args).map(|_| {
                        record.mcp_registered = true;
                        format!("registered `{}` at user scope, with no --config", claude_cli::MCP_SERVER_NAME)
                    }))
                }
            },
            Action::McpPresent(None) => ok(format!("`{}` is already registered at user scope", claude_cli::MCP_SERVER_NAME)),
            Action::McpPresent(Some(config)) => ok(format!(
                "`{}` is registered at user scope with --config {config}: every folder uses that one config; left as it is",
                claude_cli::MCP_SERVER_NAME
            )),
            Action::Skip { what, why } => ok(format!("{what}: skipped — {why}")),
        });
    }
    lines
}

pub fn apply_permissions(settings: &Path, split: &crate::permissions::Split, dry_run: bool, record: &mut AgentLogin) -> Vec<Line> {
    let m = match crate::permissions::apply_file(settings, split, dry_run) {
        Ok(m) => m,
        Err(e) => return vec![Line { failed: true, text: format!("permission split: {e}") }],
    };
    let mut lines = Vec::new();
    if let Some(why) = m.blocked {
        lines.push(ok(format!("permission split: not written — {why}")));
        return lines;
    }
    let count = |class: &str| m.added.iter().filter(|a| a.starts_with(&format!("{class}:"))).count();
    lines.push(ok(match (m.added.is_empty(), dry_run) {
        (true, _) => "permission split: already in place".to_string(),
        (false, true) => format!("would add {} allow and {} ask rules to {}", count("allow"), count("ask"), settings.display()),
        (false, false) => format!("added {} allow and {} ask rules to {}", count("allow"), count("ask"), settings.display()),
    }));
    for d in m.differences {
        lines.push(ok(format!("permission split: {d}")));
    }
    if !dry_run {
        for a in m.added {
            push_once(&mut record.permissions_added, &a);
        }
        for c in m.created {
            push_once(&mut record.permissions_created, &c);
        }
    }
    lines
}

pub fn uninstall(cli: &dyn Cli, record: &AgentLogin, home: &Path) -> Vec<Line> {
    let login = record.login();
    let mut lines = Vec::new();
    if !record.permissions_added.is_empty() || !record.permissions_created.is_empty() {
        let settings = files_for(&login, home).settings;
        lines.push(line_of(
            crate::permissions::remove_file(&settings, &record.permissions_added, &record.permissions_created)
                .map(|n| format!("removed {n} permission rule(s) setup added to {}", settings.display())),
        ));
    }
    for id in &record.plugins_installed {
        lines.push(line_of(run(cli, &login, &["plugin", "uninstall", id, "--json"]).map(|_| format!("uninstalled {id}"))));
    }
    if record.mcp_registered {
        lines.push(line_of(
            claude_cli::run_line(cli, &login, None, &claude_cli::remove_user_args())
                .map(|_| format!("removed the user-scope `{}` registration", claude_cli::MCP_SERVER_NAME)),
        ));
    }
    if record.marketplace_added {
        lines.push(line_of(run(cli, &login, &["plugin", "marketplace", "remove", MARKETPLACE, "--json"]).map(|_| "removed the `embarch` marketplace".to_string())));
    }
    if lines.is_empty() {
        lines.push(ok("nothing setup added here".to_string()));
    }
    lines
}

pub fn render(login: &Login, lines: &[Line]) -> bool {
    println!("  {}:", login.label());
    for l in lines {
        if l.failed {
            eprintln!("    FAILED — {}", l.text);
        } else {
            println!("    {}", l.text);
        }
    }
    lines.iter().any(|l| l.failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claude_cli::Out;
    use serde_json::json;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Default)]
    struct LoginState {
        marketplace: Option<String>,
        installed: BTreeSet<String>,
        enabled: BTreeMap<String, bool>,
        mcp: bool,
    }

    #[derive(Default)]
    struct FakeClaude {
        logins: RefCell<BTreeMap<String, LoginState>>,
        calls: RefCell<Vec<String>>,
        fail: Vec<&'static str>,
    }

    impl FakeClaude {
        fn key(login: &Login) -> String {
            login.label()
        }

        fn seen(&self, login: &Login) -> Seen {
            let logins = self.logins.borrow();
            let empty = LoginState::default();
            let s = logins.get(&Self::key(login)).unwrap_or(&empty);
            Seen {
                marketplace: s.marketplace.clone().map(|location| KnownMarketplace { source: "github".into(), location }),
                installed: s.installed.iter().map(|i| (i.clone(), "0.1.0".to_string())).collect(),
                enabled: s.enabled.iter().map(|(k, v)| (k.clone(), *v)).collect(),
                mcp: if s.mcp { McpStep::UserPresent { pinned: None } } else { McpStep::AddUser },
            }
        }
    }

    impl Cli for FakeClaude {
        fn claude(&self, login: &Login, _cwd: Option<&Path>, args: &[String]) -> std::io::Result<Out> {
            let line = args.join(" ");
            self.calls.borrow_mut().push(format!("[{}] {line}", Self::key(login)));
            if self.fail.iter().any(|f| line.contains(f)) {
                return Ok(Out { ok: false, text: "refused".into(), stdout: String::new() });
            }
            let mut logins = self.logins.borrow_mut();
            let s = logins.entry(Self::key(login)).or_default();
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            let mut stdout = String::new();
            match a.as_slice() {
                ["plugin", "marketplace", "add", src, ..] => s.marketplace = Some(src.to_string()),
                ["plugin", "marketplace", "remove", ..] => {
                    s.marketplace = None;
                    s.installed.clear();
                }
                ["plugin", "install", id, ..] => {
                    s.installed.insert(id.to_string());
                    s.enabled.insert(id.to_string(), true);
                }
                ["plugin", "enable", id, ..] => {
                    s.enabled.insert(id.to_string(), true);
                }
                ["plugin", "uninstall", id, ..] => {
                    s.installed.remove(*id);
                    s.enabled.remove(*id);
                }
                ["plugin", "update", ..] => {
                    stdout = r#"{"command":"update","outcome":"ok","updateOutcome":"up_to_date","oldVersion":"0.1.0","newVersion":"0.1.0"}"#.into()
                }
                ["mcp", "add", ..] => s.mcp = true,
                ["mcp", "remove", ..] => s.mcp = false,
                _ => {}
            }
            Ok(Out { ok: true, text: stdout.clone(), stdout })
        }
    }

    const API: &str = "/i/bin/embarch-api";

    fn all_wanted() -> Vec<Wanted<'static>> {
        vec![
            Wanted { id: BENCH, missing: None },
            Wanted { id: DESK, missing: None },
            Wanted { id: ATLAS, missing: Some("embarch-atlas not found".into()) },
        ]
    }

    fn run_setup(fake: &FakeClaude, logins: &[Login], records: &mut Vec<AgentLogin>) -> Vec<Line> {
        let source = MarketplaceSource::Github(GITHUB_MARKETPLACE.into());
        let mut all = Vec::new();
        for login in logins {
            let actions = plan(&fake.seen(login), &source, None, &all_wanted(), Some(Path::new(API)));
            let record = record_for(records, login);
            all.extend(apply(fake, login, &actions, Some(Path::new(API)), false, record));
        }
        all
    }

    #[test]
    fn two_logins_each_get_the_marketplace_the_located_plugins_and_the_server() {
        let fake = FakeClaude::default();
        let a = Login::Dir("/h/.claude-a".into());
        let b = Login::Dir("/h/.claude-b".into());
        let mut records = Vec::new();
        let lines = run_setup(&fake, &[a.clone(), b.clone()], &mut records);
        assert!(lines.iter().all(|l| !l.failed), "{lines:?}");
        assert_eq!(
            *fake.calls.borrow(),
            [
                "[/h/.claude-a] plugin marketplace add gabrieltetar/embarch-umbrella --json",
                "[/h/.claude-a] plugin install embarch-api@embarch --json",
                "[/h/.claude-a] plugin install embarch-desk@embarch --json",
                "[/h/.claude-a] mcp add --scope user embarch-api -- /i/bin/embarch-api",
                "[/h/.claude-b] plugin marketplace add gabrieltetar/embarch-umbrella --json",
                "[/h/.claude-b] plugin install embarch-api@embarch --json",
                "[/h/.claude-b] plugin install embarch-desk@embarch --json",
                "[/h/.claude-b] mcp add --scope user embarch-api -- /i/bin/embarch-api",
            ]
        );
        assert!(lines.iter().any(|l| l.text == "embarch-atlas@embarch: skipped — embarch-atlas not found"));
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].plugins_installed, vec![BENCH.to_string(), DESK.to_string()]);
        assert!(records[0].marketplace_added && records[0].mcp_registered);
    }

    #[test]
    fn a_second_run_installs_nothing_and_only_updates() {
        let fake = FakeClaude::default();
        let a = Login::Dir("/h/.claude-a".into());
        let mut records = Vec::new();
        run_setup(&fake, std::slice::from_ref(&a), &mut records);
        let before = records.clone();
        fake.calls.borrow_mut().clear();
        let lines = run_setup(&fake, std::slice::from_ref(&a), &mut records);
        assert_eq!(
            *fake.calls.borrow(),
            ["[/h/.claude-a] plugin update embarch-api@embarch --json", "[/h/.claude-a] plugin update embarch-desk@embarch --json"]
        );
        assert!(lines.iter().any(|l| l.text == "embarch-api@embarch: current at 0.1.0"), "{lines:?}");
        assert_eq!(records, before);
    }

    #[test]
    fn a_plugin_installed_but_off_in_this_login_is_enabled_not_reinstalled() {
        let seen = Seen {
            marketplace: Some(KnownMarketplace { source: "github".into(), location: GITHUB_MARKETPLACE.into() }),
            installed: vec![(BENCH.into(), "0.1.0".into())],
            enabled: vec![],
            mcp: McpStep::UserPresent { pinned: None },
        };
        let actions = plan(&seen, &MarketplaceSource::Github(GITHUB_MARKETPLACE.into()), None, &[Wanted { id: BENCH, missing: None }], Some(Path::new(API)));
        assert_eq!(
            actions,
            vec![
                Action::KeepMarketplace(format!("kept: it is the github source {GITHUB_MARKETPLACE}, not one this setup manages")),
                Action::Enable(BENCH.into()),
                Action::Update { id: BENCH.into(), from: "0.1.0".into() },
                Action::McpPresent(None),
            ]
        );
    }

    #[test]
    fn a_release_folder_repoints_only_a_marketplace_setup_manages() {
        let root = Path::new("/i/embarch");
        let new = MarketplaceSource::Directory("/i/embarch/plugins".into());
        let seen = |source: &str, location: &str| Seen {
            marketplace: Some(KnownMarketplace { source: source.into(), location: location.into() }),
            installed: vec![],
            enabled: vec![],
            mcp: McpStep::AddUser,
        };
        let first = |s: &Seen| plan(s, &new, Some(root), &[], None).remove(0);
        assert_eq!(first(&seen("directory", "/i/embarch/old/plugins")), Action::AddMarketplace { source: new.clone(), repoint: true });
        assert!(matches!(first(&seen("directory", "/i/embarch/plugins")), Action::KeepMarketplace(w) if w.starts_with("already points")));
        assert!(matches!(first(&seen("directory", "/home/u/src/embarch-umbrella")), Action::KeepMarketplace(w) if w.starts_with("kept")));
        assert!(matches!(first(&seen("github", GITHUB_MARKETPLACE)), Action::KeepMarketplace(w) if w.starts_with("kept")));
    }

    #[test]
    fn uninstall_removes_only_what_setup_recorded_plugins_first() {
        let fake = FakeClaude::default();
        let a = Login::Dir("/h/.claude-a".into());
        fake.logins.borrow_mut().entry(FakeClaude::key(&a)).or_default().installed.insert("other@elsewhere".into());
        let mut records = Vec::new();
        run_setup(&fake, std::slice::from_ref(&a), &mut records);
        fake.calls.borrow_mut().clear();
        let lines = uninstall(&fake, &records[0], Path::new("/h"));
        assert!(lines.iter().all(|l| !l.failed));
        assert_eq!(
            *fake.calls.borrow(),
            [
                "[/h/.claude-a] plugin uninstall embarch-api@embarch --json",
                "[/h/.claude-a] plugin uninstall embarch-desk@embarch --json",
                "[/h/.claude-a] mcp remove --scope user embarch-api",
                "[/h/.claude-a] plugin marketplace remove embarch --json",
            ]
        );
        assert!(uninstall(&fake, &AgentLogin::default(), Path::new("/h"))[0].text.contains("nothing setup added"));
    }

    #[test]
    fn a_pre_existing_plugin_and_registration_are_not_recorded_so_uninstall_leaves_them() {
        let fake = FakeClaude::default();
        let a = Login::Dir("/h/.claude-a".into());
        {
            let mut logins = fake.logins.borrow_mut();
            let s = logins.entry(FakeClaude::key(&a)).or_default();
            s.marketplace = Some(GITHUB_MARKETPLACE.into());
            s.installed.insert(DESK.into());
            s.enabled.insert(DESK.into(), true);
            s.mcp = true;
        }
        let mut records = Vec::new();
        run_setup(&fake, std::slice::from_ref(&a), &mut records);
        assert_eq!(records[0].plugins_installed, vec![BENCH.to_string()]);
        assert!(!records[0].marketplace_added && !records[0].mcp_registered);
    }

    #[test]
    fn a_dry_run_calls_nothing_and_records_nothing() {
        let fake = FakeClaude::default();
        let login = Login::Default;
        let actions = plan(&fake.seen(&login), &MarketplaceSource::Github(GITHUB_MARKETPLACE.into()), None, &all_wanted(), Some(Path::new(API)));
        let mut record = AgentLogin::default();
        let lines = apply(&fake, &login, &actions, Some(Path::new(API)), true, &mut record);
        assert!(fake.calls.borrow().is_empty());
        assert_eq!(record, AgentLogin::default());
        assert!(lines.iter().filter(|l| !l.text.contains("skipped")).all(|l| l.text.starts_with("would ")), "{lines:?}");
    }

    #[test]
    fn a_failed_install_is_a_failed_line_and_is_not_recorded() {
        let fake = FakeClaude { fail: vec!["install embarch-desk"], ..FakeClaude::default() };
        let mut records = Vec::new();
        let lines = run_setup(&fake, &[Login::Default], &mut records);
        assert!(lines.iter().any(|l| l.failed && l.text.contains("plugin install embarch-desk@embarch --json")));
        assert_eq!(records[0].plugins_installed, vec![BENCH.to_string()]);
    }

    #[test]
    fn logins_are_the_recorded_ones_plus_the_given_ones_else_the_shells() {
        let recorded = vec![AgentLogin { claude_config: Some("/h/.claude-a".into()), ..AgentLogin::default() }];
        assert_eq!(
            resolve_logins(&[PathBuf::from("/h/.claude-b"), PathBuf::from("/h/.claude-a")], &recorded, None),
            vec![Login::Dir("/h/.claude-a".into()), Login::Dir("/h/.claude-b".into())]
        );
        assert_eq!(resolve_logins(&[], &[], Some(Path::new("/h/.claude-x"))), vec![Login::Dir("/h/.claude-x".into())]);
        assert_eq!(resolve_logins(&[], &[], None), vec![Login::Default]);
        assert_eq!(resolve_logins(&[], &[AgentLogin::default()], Some(Path::new("/h/x"))), vec![Login::Default]);
    }

    #[test]
    fn what_claude_code_wrote_is_read_from_the_login_folder() {
        let dir = std::env::temp_dir().join(format!("umbrella-agent-layer-{}", std::process::id()));
        let login = Login::Dir(dir.clone());
        let files = files_for(&login, Path::new("/unused"));
        std::fs::create_dir_all(&files.plugins).unwrap();
        std::fs::write(
            files.plugins.join("known_marketplaces.json"),
            json!({ "embarch": { "source": { "source": "directory", "path": "/i/embarch/plugins" }, "installLocation": "/i/embarch/plugins" } }).to_string(),
        )
        .unwrap();
        std::fs::write(
            files.plugins.join("installed_plugins.json"),
            json!({ "version": 2, "plugins": {
                "embarch-api@embarch": [{ "scope": "user", "installPath": "/c/x", "version": "0.2.0" }],
                "embarch-desk@embarch": [{ "scope": "project", "projectPath": "/h", "version": "0.1.0" }]
            } })
            .to_string(),
        )
        .unwrap();
        std::fs::write(&files.settings, json!({ "enabledPlugins": { "embarch-api@embarch": false } }).to_string()).unwrap();
        std::fs::write(&files.claude_json, json!({ "mcpServers": { "embarch-api": { "command": "/b/embarch-api" } } }).to_string()).unwrap();
        let seen = read_seen(&files);
        assert_eq!(seen.marketplace, Some(KnownMarketplace { source: "directory".into(), location: "/i/embarch/plugins".into() }));
        assert_eq!(seen.installed, vec![(BENCH.to_string(), "0.2.0".to_string())]);
        assert!(!seen.is_enabled(BENCH));
        assert_eq!(seen.mcp, McpStep::UserPresent { pinned: None });
        let default = files_for(&Login::Default, Path::new("/h"));
        assert_eq!((default.plugins, default.claude_json), (PathBuf::from("/h/.claude/plugins"), PathBuf::from("/h/.claude.json")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
