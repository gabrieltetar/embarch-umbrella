use std::path::Path;
use std::process::Command;

use crate::json_ordered::{self, Json};

const PERMISSIONS: &str = "permissions";
const LISTS: [&str; 3] = ["allow", "ask", "deny"];
const SERVER_WIDE: [&str; 2] = ["mcp__embarch-api", "mcp__embarch-api__*"];
pub const CREATED_FILE: &str = "file";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Split {
    pub allow: Vec<String>,
    pub ask: Vec<String>,
}

pub fn split_from_tools_json(stdout: &str) -> Result<Split, String> {
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).map_err(|e| format!("`embarch-api tools --json` printed no JSON object ({e})"))?;
    let tools = v.get("tools").and_then(serde_json::Value::as_array).ok_or("`embarch-api tools --json` has no `tools` list")?;
    let mut split = Split::default();
    for t in tools {
        let rule = t.get("rule").and_then(serde_json::Value::as_str).ok_or("a tool entry has no `rule`")?.to_string();
        match t.get("approval").and_then(serde_json::Value::as_str) {
            Some("allow") => split.allow.push(rule),
            Some("ask") => split.ask.push(rule),
            other => return Err(format!("{rule} has approval {other:?}, not allow or ask")),
        }
    }
    if split.allow.is_empty() && split.ask.is_empty() {
        return Err("`embarch-api tools --json` listed no tools".to_string());
    }
    Ok(split)
}

pub fn read_split(api: &Path) -> Result<Split, String> {
    let out = Command::new(api)
        .args(["--json", "tools"])
        .output()
        .map_err(|e| format!("could not run {} --json tools: {e}", api.display()))?;
    if !out.status.success() {
        return Err(format!("{} --json tools exited non-zero; an embarch-api older than its `tools` subcommand has no split to give", api.display()));
    }
    split_from_tools_json(&String::from_utf8_lossy(&out.stdout))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Merge {
    pub added: Vec<String>,
    pub created: Vec<String>,
    pub differences: Vec<String>,
    pub blocked: Option<String>,
}

fn list_holding<'a>(perms: &'a Json, rule: &str) -> Option<&'a str> {
    LISTS.iter().copied().find(|l| perms.get(l).is_some_and(|a| a.strings().contains(&rule)))
}

pub fn merge(settings: &mut Json, split: &Split) -> Merge {
    let mut m = Merge::default();
    if !matches!(settings, Json::Object(_)) {
        m.blocked = Some("settings.json is not a JSON object".to_string());
        return m;
    }
    if settings.get(PERMISSIONS).is_none() {
        settings.insert(PERMISSIONS, Json::Object(Vec::new()));
        m.created.push(PERMISSIONS.to_string());
    }
    let perms = settings.get_mut(PERMISSIONS).expect("present");
    if !matches!(perms, Json::Object(_)) {
        m.blocked = Some("`permissions` is not an object".to_string());
        return m;
    }
    for wide in SERVER_WIDE {
        if let Some(list) = list_holding(perms, wide) {
            m.blocked = Some(format!("the server-wide rule `{wide}` is in permissions.{list}, so the per-tool split was not written"));
            return m;
        }
    }
    for (class, rules) in [("allow", &split.allow), ("ask", &split.ask)] {
        for rule in rules {
            if let Some(list) = list_holding(perms, rule) {
                if list != class {
                    m.differences.push(format!("{rule} is in {list}; the split says {class}; left as it is"));
                }
                continue;
            }
            if perms.get(class).is_none() {
                perms.insert(class, Json::Array(Vec::new()));
                m.created.push(format!("{PERMISSIONS}.{class}"));
            }
            match perms.get_mut(class) {
                Some(Json::Array(items)) => {
                    items.push(Json::String(rule.clone()));
                    m.added.push(format!("{class}:{rule}"));
                }
                _ => {
                    m.blocked = Some(format!("permissions.{class} is not a list"));
                    return m;
                }
            }
        }
    }
    m
}

pub fn unmerge(settings: &mut Json, added: &[String], created: &[String]) -> usize {
    let mut removed = 0;
    if let Some(perms) = settings.get_mut(PERMISSIONS) {
        for entry in added {
            let Some((class, rule)) = entry.split_once(':') else { continue };
            if let Some(Json::Array(items)) = perms.get_mut(class) {
                if let Some(i) = items.iter().position(|j| j.as_str() == Some(rule)) {
                    items.remove(i);
                    removed += 1;
                }
            }
        }
        for c in created {
            if let Some(key) = c.strip_prefix("permissions.") {
                if perms.get(key).is_some_and(Json::is_empty_container) {
                    perms.remove(key);
                }
            }
        }
    }
    if created.iter().any(|c| c == PERMISSIONS) && settings.get(PERMISSIONS).is_some_and(Json::is_empty_container) {
        settings.remove(PERMISSIONS);
    }
    removed
}

fn write_atomically(path: &Path, text: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("json.embarch-tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("could not replace {}: {e}", path.display()))
}

pub fn apply_file(path: &Path, split: &Split, dry_run: bool) -> Result<Merge, String> {
    let (mut settings, new_file) = match std::fs::read_to_string(path) {
        Ok(text) => (json_ordered::parse(&text).map_err(|e| format!("{} is not JSON ({e})", path.display()))?, false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Json::Object(Vec::new()), true),
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    let mut m = merge(&mut settings, split);
    if new_file {
        m.created.insert(0, CREATED_FILE.to_string());
    }
    if !dry_run && m.blocked.is_none() && !m.added.is_empty() {
        write_atomically(path, &json_ordered::render(&settings))?;
    }
    Ok(m)
}

pub fn remove_file(path: &Path, added: &[String], created: &[String]) -> Result<usize, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    let mut settings = json_ordered::parse(&text).map_err(|e| format!("{} is not JSON ({e})", path.display()))?;
    let removed = unmerge(&mut settings, added, created);
    if created.iter().any(|c| c == CREATED_FILE) && settings.is_empty_container() {
        std::fs::remove_file(path).map_err(|e| format!("could not remove {}: {e}", path.display()))?;
    } else if removed > 0 {
        write_atomically(path, &json_ordered::render(&settings))?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split() -> Split {
        Split {
            allow: vec!["mcp__embarch-api__build".into(), "mcp__embarch-api__status".into()],
            ask: vec!["mcp__embarch-api__flash".into()],
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("umbrella-perms-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("settings.json")
    }

    const PERSONS: &str = "{\n  \"permissions\": {\n    \"allow\": [\n      \"Bash(git status)\",\n      \"Read(/work/**)\"\n    ],\n    \"ask\": [\n      \"Bash(git push:*)\"\n    ],\n    \"deny\": [\n      \"mcp__embarch-api__status\"\n    ],\n    \"defaultMode\": \"auto\"\n  },\n  \"enabledPlugins\": {\n    \"thing@elsewhere\": true\n  },\n  \"model\": \"x\"\n}\n";

    #[test]
    fn merge_rerun_and_uninstall_leave_the_persons_file_byte_identical() {
        let path = scratch("roundtrip");
        std::fs::write(&path, PERSONS).unwrap();
        let first = apply_file(&path, &split(), false).unwrap();
        assert_eq!(first.added, vec!["allow:mcp__embarch-api__build", "ask:mcp__embarch-api__flash"]);
        assert!(first.created.is_empty());
        assert_eq!(first.differences, vec!["mcp__embarch-api__status is in deny; the split says allow; left as it is"]);
        let merged = std::fs::read_to_string(&path).unwrap();
        assert!(merged.contains("      \"Read(/work/**)\",\n      \"mcp__embarch-api__build\"\n"), "{merged}");
        let again = apply_file(&path, &split(), false).unwrap();
        assert!(again.added.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), merged);
        assert_eq!(remove_file(&path, &first.added, &first.created).unwrap(), 2);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), PERSONS);
    }

    #[test]
    fn lists_and_a_file_setup_created_are_removed_with_its_entries() {
        let path = scratch("created");
        let m = apply_file(&path, &split(), false).unwrap();
        assert_eq!(m.created, vec!["file", "permissions", "permissions.allow", "permissions.ask"]);
        assert!(path.exists());
        remove_file(&path, &m.added, &m.created).unwrap();
        assert!(!path.exists());

        let path = scratch("lists");
        std::fs::write(&path, "{\n  \"model\": \"x\"\n}\n").unwrap();
        let m = apply_file(&path, &split(), false).unwrap();
        assert_eq!(m.created, vec!["permissions", "permissions.allow", "permissions.ask"]);
        remove_file(&path, &m.added, &m.created).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\n  \"model\": \"x\"\n}\n");
    }

    #[test]
    fn an_entry_the_person_moved_since_is_not_removed_from_its_new_list() {
        let path = scratch("moved");
        std::fs::write(&path, PERSONS).unwrap();
        let m = apply_file(&path, &split(), false).unwrap();
        let mut v = json_ordered::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let perms = v.get_mut("permissions").unwrap();
        if let Some(Json::Array(ask)) = perms.get_mut("ask") {
            ask.retain(|j| j.as_str() != Some("mcp__embarch-api__flash"));
        }
        if let Some(Json::Array(deny)) = perms.get_mut("deny") {
            deny.push(Json::String("mcp__embarch-api__flash".into()));
        }
        std::fs::write(&path, json_ordered::render(&v)).unwrap();
        assert_eq!(remove_file(&path, &m.added, &m.created).unwrap(), 1);
        assert!(std::fs::read_to_string(&path).unwrap().contains("\"mcp__embarch-api__flash\""));
    }

    #[test]
    fn a_server_wide_rule_blocks_the_split_and_a_dry_run_writes_nothing() {
        let path = scratch("wide");
        let text = "{\n  \"permissions\": {\n    \"allow\": [\n      \"mcp__embarch-api\"\n    ]\n  }\n}\n";
        std::fs::write(&path, text).unwrap();
        let m = apply_file(&path, &split(), false).unwrap();
        assert!(m.blocked.unwrap().contains("server-wide rule `mcp__embarch-api`"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        let dry = scratch("dry");
        std::fs::write(&dry, PERSONS).unwrap();
        assert_eq!(apply_file(&dry, &split(), true).unwrap().added.len(), 2);
        assert_eq!(std::fs::read_to_string(&dry).unwrap(), PERSONS);
    }

    #[test]
    fn the_split_is_read_from_tools_json() {
        let s = split_from_tools_json(
            r#"{"schema_version": 2, "success": true, "server": "embarch-api", "tools": [
                {"name": "build", "approval": "allow", "rule": "mcp__embarch-api__build"},
                {"name": "flash", "approval": "ask", "rule": "mcp__embarch-api__flash"}]}"#,
        )
        .unwrap();
        assert_eq!(s.allow, vec!["mcp__embarch-api__build"]);
        assert_eq!(s.ask, vec!["mcp__embarch-api__flash"]);
        assert!(split_from_tools_json(r#"{"tools": [{"rule": "x", "approval": "maybe"}]}"#).is_err());
        assert!(split_from_tools_json("not json").is_err());
    }
}
