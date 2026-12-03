use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const OFFER: &str = "State to Core that every LLM agent reaching this Core runs in an EmbArch container? Say yes only once every agent session on this machine runs in one";
pub const STATEMENT_ARGS: [&str; 4] = ["person", "statement", "--container", "yes"];
pub const READ_ARGS: [&str; 3] = ["--json", "person", "statement"];
pub const WARN_FIX: &str = "from your own terminal run `embarch-api person statement --container yes`, once every agent session on this machine runs in a container; if one does not, run `embarch revoke-grant` elevated to remove the grant (decision 77)";
pub const CHECK_NAME: &str = "container statement and grant";
pub const CODE_GRANT_WITHOUT_STATEMENT: &str = "grant-without-statement";
pub const CODE_STATED_NO_GRANT: &str = "stated-no-grant";
pub const CODE_AGREE: &str = "agree";
pub const CODE_UNREADABLE: &str = "unreadable";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stated {
    Container,
    NoContainer,
    Unreadable(String),
}

impl Stated {
    pub fn is_container(&self) -> bool {
        matches!(self, Stated::Container)
    }
}

pub fn parse_stated(json: &str) -> Stated {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Stated::Unreadable("embarch-api printed no JSON".to_string());
    };
    let response = &v["response"];
    match (response["stated"].as_bool(), response["agent_in_container"].as_bool()) {
        (Some(true), Some(true)) => Stated::Container,
        (Some(_), _) => Stated::NoContainer,
        _ => Stated::Unreadable("Core's answer has no `stated` field".to_string()),
    }
}

pub trait Api {
    fn read(&self) -> Stated;
    fn record(&self) -> Result<(), String>;
}

pub struct RealApi {
    pub bin: PathBuf,
}

impl RealApi {
    pub fn locate() -> Option<RealApi> {
        crate::locate::locate_api(None).map(|l| RealApi { bin: l.path })
    }
}

impl Api for RealApi {
    fn read(&self) -> Stated {
        read_with(&self.bin)
    }

    fn record(&self) -> Result<(), String> {
        let status = Command::new(&self.bin)
            .args(STATEMENT_ARGS)
            .status()
            .map_err(|e| format!("could not run {}: {e}", self.bin.display()))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("`embarch-api person statement --container yes` exited {status}"))
        }
    }
}

pub fn read_with(bin: &Path) -> Stated {
    match Command::new(bin).args(READ_ARGS).stdin(Stdio::null()).output() {
        Ok(out) if out.status.success() => parse_stated(&String::from_utf8_lossy(&out.stdout)),
        Ok(out) => Stated::Unreadable(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        Err(e) => Stated::Unreadable(format!("could not run {}: {e}", bin.display())),
    }
}

pub fn read_here() -> Stated {
    match RealApi::locate() {
        Some(api) => api.read(),
        None => Stated::Unreadable("embarch-api was not found".to_string()),
    }
}

pub fn offer(api: Option<&dyn Api>, confirm: &mut dyn FnMut(&str) -> bool) -> Vec<String> {
    let Some(api) = api else {
        return vec![format!("container statement: embarch-api was not found; later, run `embarch-api {}`", STATEMENT_ARGS.join(" "))];
    };
    if !confirm(OFFER) {
        return Vec::new();
    }
    match api.record() {
        Ok(()) => vec!["container statement: recorded in Core".to_string()],
        Err(e) => vec![format!("container statement: not recorded ({e}); run `embarch-api {}` yourself", STATEMENT_ARGS.join(" "))],
    }
}

pub fn judge(grant: bool, stated: &Stated) -> (crate::doctor::Status, &'static str, String, Option<&'static str>) {
    use crate::doctor::Status;
    match (grant, stated) {
        (_, Stated::Unreadable(why)) => {
            (Status::Pass, CODE_UNREADABLE, format!("Core's container statement could not be read ({why}); the grant was not compared"), None)
        }
        (true, Stated::NoContainer) => (
            Status::Warn,
            CODE_GRANT_WITHOUT_STATEMENT,
            "start and stop need no elevation (the grant is installed) but Core holds no container statement".to_string(),
            Some(WARN_FIX),
        ),
        (false, Stated::Container) => {
            (Status::Pass, CODE_STATED_NO_GRANT, "a container is stated and no grant is installed: start and stop will elevate".to_string(), None)
        }
        (true, Stated::Container) => {
            (Status::Pass, CODE_AGREE, "a container is stated and the grant is installed".to_string(), None)
        }
        (false, Stated::NoContainer) => {
            (Status::Pass, CODE_AGREE, "no container is stated and no grant is installed".to_string(), None)
        }
    }
}

pub fn stop_unelevated(stated: &Stated, already_elevated: bool) -> bool {
    stated.is_container() || already_elevated
}

#[cfg(unix)]
pub fn already_elevated() -> bool {
    Command::new("id").arg("-u").output().ok().is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

#[cfg(not(unix))]
pub fn already_elevated() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::Status;
    use std::cell::RefCell;

    struct StubApi {
        calls: RefCell<Vec<&'static str>>,
        fail: bool,
    }

    impl Api for StubApi {
        fn read(&self) -> Stated {
            self.calls.borrow_mut().push("read");
            Stated::Container
        }
        fn record(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("record");
            if self.fail {
                Err("refused".to_string())
            } else {
                Ok(())
            }
        }
    }

    fn stub(fail: bool) -> StubApi {
        StubApi { calls: RefCell::default(), fail }
    }

    #[test]
    fn yes_runs_the_statement_and_no_runs_nothing() {
        let api = stub(false);
        let mut asked = Vec::new();
        let lines = offer(Some(&api), &mut |q| {
            asked.push(q.to_string());
            true
        });
        assert_eq!(asked, [OFFER]);
        assert_eq!(*api.calls.borrow(), ["record"]);
        assert!(lines[0].contains("recorded"));

        let api = stub(false);
        let lines = offer(Some(&api), &mut |_| false);
        assert!(api.calls.borrow().is_empty());
        assert!(lines.is_empty());
    }

    #[test]
    fn a_refused_statement_names_the_command_to_run_by_hand() {
        let api = stub(true);
        let lines = offer(Some(&api), &mut |_| true);
        assert!(lines[0].contains("not recorded") && lines[0].contains("person statement --container yes"));
    }

    #[test]
    fn no_api_asks_nothing_and_names_the_command() {
        let mut asked = false;
        let lines = offer(None, &mut |_| {
            asked = true;
            true
        });
        assert!(!asked);
        assert!(lines[0].contains("person statement --container yes"));
    }

    #[test]
    fn core_json_parses_to_the_three_states() {
        let yes = r#"{"success":true,"sent":false,"response":{"stated":true,"agent_in_container":true,"date":"d"}}"#;
        let no = r#"{"success":true,"sent":false,"response":{"stated":true,"agent_in_container":false}}"#;
        let none = r#"{"success":true,"sent":false,"response":{"stated":false}}"#;
        assert_eq!(parse_stated(yes), Stated::Container);
        assert_eq!(parse_stated(no), Stated::NoContainer);
        assert_eq!(parse_stated(none), Stated::NoContainer);
        assert!(matches!(parse_stated("{}"), Stated::Unreadable(_)));
        assert!(matches!(parse_stated("nope"), Stated::Unreadable(_)));
    }

    #[test]
    fn a_grant_with_no_statement_warns_with_the_fix_and_the_rest_pass() {
        let (status, code, _, fix) = judge(true, &Stated::NoContainer);
        assert_eq!((status, code, fix), (Status::Warn, CODE_GRANT_WITHOUT_STATEMENT, Some(WARN_FIX)));
        assert!(WARN_FIX.contains(&format!("embarch-api {}", STATEMENT_ARGS.join(" "))));
        assert!(!WARN_FIX.contains("install-core"));
        assert!(WARN_FIX.contains("embarch revoke-grant"));
        assert!(!WARN_FIX.contains("no command removes"));
        assert_eq!(judge(true, &Stated::Container).1, CODE_AGREE);
        let (status, code, detail, fix) = judge(false, &Stated::Container);
        assert_eq!((status, code, fix), (Status::Pass, CODE_STATED_NO_GRANT, None));
        assert!(detail.contains("will elevate"));
        assert_eq!(judge(true, &Stated::Container).0, Status::Pass);
        assert_eq!(judge(false, &Stated::NoContainer).0, Status::Pass);
        assert_eq!(judge(true, &Stated::Unreadable("x".into())).0, Status::Pass);
    }

    #[test]
    fn stop_is_unelevated_only_with_a_container_stated() {
        assert!(stop_unelevated(&Stated::Container, false));
        assert!(!stop_unelevated(&Stated::NoContainer, false));
        assert!(!stop_unelevated(&Stated::Unreadable("x".into()), false));
        assert!(stop_unelevated(&Stated::NoContainer, true));
    }

    #[test]
    fn a_stub_embarch_api_on_disk_is_read_with_the_json_flag() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("embarch-stmt-stub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("embarch-api");
        std::fs::write(
            &bin,
            "#!/bin/sh\n[ \"$1 $2 $3\" = \"--json person statement\" ] || exit 2\necho '{\"response\":{\"stated\":true,\"agent_in_container\":true}}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(read_with(&bin), Stated::Container);
        std::fs::remove_dir_all(&dir).ok();
    }
}
