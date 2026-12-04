use std::io::Write;
use std::process::{Command, Stdio};

use crate::desk::{Outcome, Step};

pub const TASK_NAME: &str = "EmbArch WSL keep-alive";
pub const STEP_NAME: &str = "WSL keep-alive task";
pub const CHECK_NAME: &str = "WSL keep-alive task";
pub const CODE_PRESENT: &str = "present";
pub const CODE_MISSING: &str = "missing";
pub const CODE_UNREADABLE: &str = "unreadable";
pub const MISSING_FIX: &str = "run `embarch setup` from this WSL shell; it registers the Windows scheduled task that keeps WSL running after the last VS Code window closes (decision 78)";

const POWERSHELL: &str = "powershell.exe";
const SCHTASKS: &str = "schtasks.exe";
const HOLDER_PROGRAM: &str = "conhost.exe";
const POWERSHELL_STDIN_ARGS: [&str; 4] = ["-NoProfile", "-NonInteractive", "-Command", "-"];
const REGISTERED_REPLY: &str = "registered";
const ADOPTED_REPLY: &str = "adopted";

pub struct Out {
    pub ok: bool,
    pub text: String,
}

pub trait Host {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<Out>;
}

pub struct Real;

impl Host for Real {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<Out> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes())?;
        }
        let o = child.wait_with_output()?;
        let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        Ok(Out { ok: o.status.success(), text })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Site {
    NotWsl,
    Wsl(Option<String>),
}

impl Site {
    pub fn detect() -> Site {
        if crate::env::under_wsl2() {
            Site::Wsl(std::env::var("WSL_DISTRO_NAME").ok().filter(|d| !d.is_empty()))
        } else {
            Site::NotWsl
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    Present,
    Missing,
    Unreadable(String),
}

fn powershell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

pub fn holder_argument(distro: &str) -> String {
    let named = if distro.contains(char::is_whitespace) { format!("\"{distro}\"") } else { distro.to_string() };
    format!("--headless wsl.exe -d {named} -e sleep infinity")
}

pub fn registration_script(distro: &str) -> String {
    [
        "$ErrorActionPreference = 'Stop'".to_string(),
        format!("$name = {}", powershell_quote(TASK_NAME)),
        format!("if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {{ '{ADOPTED_REPLY}'; exit 0 }}"),
        "$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name".to_string(),
        format!(
            "$action = New-ScheduledTaskAction -Execute {} -Argument {}",
            powershell_quote(HOLDER_PROGRAM),
            powershell_quote(&holder_argument(distro))
        ),
        "$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user".to_string(),
        "$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited".to_string(),
        "$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries".to_string(),
        "Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null".to_string(),
        "Start-ScheduledTask -TaskName $name".to_string(),
        format!("'{REGISTERED_REPLY}'"),
    ]
    .join("; ")
}

pub fn query_args() -> [&'static str; 3] {
    ["/Query", "/TN", TASK_NAME]
}

pub fn end_args() -> [&'static str; 3] {
    ["/End", "/TN", TASK_NAME]
}

pub fn delete_args() -> [&'static str; 4] {
    ["/Delete", "/TN", TASK_NAME, "/F"]
}

pub fn presence(host: &dyn Host) -> Presence {
    match host.run(SCHTASKS, &query_args(), None) {
        Ok(o) if o.ok => Presence::Present,
        Ok(_) => Presence::Missing,
        Err(e) => Presence::Unreadable(format!("could not run {SCHTASKS}: {e}")),
    }
}

fn last_line(text: &str) -> String {
    let t = text.trim();
    if t.is_empty() { "no output".to_string() } else { t.lines().last().unwrap_or("").trim().to_string() }
}

pub fn install(site: &Site, dry_run: bool, host: &dyn Host) -> Vec<Step> {
    let Site::Wsl(distro) = site else { return Vec::new() };
    let outcome = match distro {
        None => Outcome::Failed("WSL_DISTRO_NAME is unset, so the distro the task must start is unknown".to_string()),
        Some(_) if dry_run => Outcome::Done,
        Some(distro) => match host.run(POWERSHELL, &POWERSHELL_STDIN_ARGS, Some(&registration_script(distro))) {
            Ok(o) if o.ok && o.text.contains(ADOPTED_REPLY) => {
                Outcome::Skipped(format!("`{TASK_NAME}` is already registered; left as it is"))
            }
            Ok(o) if o.ok => Outcome::Done,
            Ok(o) => Outcome::Failed(format!("{POWERSHELL} exited non-zero ({})", last_line(&o.text))),
            Err(e) => Outcome::Failed(format!("could not run {POWERSHELL}: {e}")),
        },
    };
    vec![Step { name: STEP_NAME, outcome }]
}

pub fn uninstall(site: &Site, host: &dyn Host) -> Vec<Step> {
    if matches!(site, Site::NotWsl) {
        return Vec::new();
    }
    let outcome = match presence(host) {
        Presence::Missing => Outcome::Skipped("task not registered".to_string()),
        Presence::Unreadable(why) => Outcome::Skipped(why),
        Presence::Present => {
            let _ = host.run(SCHTASKS, &end_args(), None);
            match host.run(SCHTASKS, &delete_args(), None) {
                Ok(o) if o.ok => Outcome::Done,
                Ok(o) => Outcome::Failed(format!("{SCHTASKS} /Delete exited non-zero ({})", last_line(&o.text))),
                Err(e) => Outcome::Failed(format!("could not run {SCHTASKS}: {e}")),
            }
        }
    };
    vec![Step { name: STEP_NAME, outcome }]
}

pub fn judge(presence: Presence) -> (crate::doctor::Status, &'static str, String, Option<String>) {
    use crate::doctor::Status;
    match presence {
        Presence::Present => (
            Status::Pass,
            CODE_PRESENT,
            format!("`{TASK_NAME}` is registered; it holds WSL up while you are logged on"),
            None,
        ),
        Presence::Missing => (
            Status::Warn,
            CODE_MISSING,
            format!("`{TASK_NAME}` is not registered; WSL stops, and takes the user services with it, when the last VS Code window closes"),
            Some(MISSING_FIX.to_string()),
        ),
        Presence::Unreadable(why) => (
            Status::Warn,
            CODE_UNREADABLE,
            format!("could not ask Windows whether `{TASK_NAME}` is registered: {why}"),
            Some(MISSING_FIX.to_string()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    type Call = (String, Vec<String>, Option<String>);

    struct Mock {
        calls: RefCell<Vec<Call>>,
        replies: RefCell<Vec<std::io::Result<Out>>>,
    }

    impl Mock {
        fn with(replies: Vec<std::io::Result<Out>>) -> Self {
            Mock { calls: RefCell::new(Vec::new()), replies: RefCell::new(replies) }
        }
    }

    impl Host for Mock {
        fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<Out> {
            self.calls.borrow_mut().push((
                program.to_string(),
                args.iter().map(|a| a.to_string()).collect(),
                stdin.map(str::to_string),
            ));
            self.replies.borrow_mut().remove(0)
        }
    }

    fn ok(text: &str) -> std::io::Result<Out> {
        Ok(Out { ok: true, text: text.to_string() })
    }

    fn bad(text: &str) -> std::io::Result<Out> {
        Ok(Out { ok: false, text: text.to_string() })
    }

    fn ubuntu() -> Site {
        Site::Wsl(Some("Ubuntu".to_string()))
    }

    #[test]
    fn the_holder_command_line_is_pinned() {
        assert_eq!(holder_argument("Ubuntu"), "--headless wsl.exe -d Ubuntu -e sleep infinity");
        assert_eq!(holder_argument("Ubuntu 24.04"), "--headless wsl.exe -d \"Ubuntu 24.04\" -e sleep infinity");
    }

    #[test]
    fn the_registration_script_is_pinned() {
        let expected = "$ErrorActionPreference = 'Stop'; \
$name = 'EmbArch WSL keep-alive'; \
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { 'adopted'; exit 0 }; \
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name; \
$action = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument '--headless wsl.exe -d Ubuntu -e sleep infinity'; \
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user; \
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited; \
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; \
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null; \
Start-ScheduledTask -TaskName $name; \
'registered'";
        assert_eq!(registration_script("Ubuntu"), expected);
    }

    #[test]
    fn a_distro_name_with_a_quote_cannot_end_the_powershell_string() {
        let script = registration_script("Bob's Distro");
        assert!(script.contains("-Argument '--headless wsl.exe -d \"Bob''s Distro\" -e sleep infinity'"), "{script}");
    }

    #[test]
    fn the_schtasks_argument_vectors_are_pinned() {
        assert_eq!(query_args(), ["/Query", "/TN", "EmbArch WSL keep-alive"]);
        assert_eq!(end_args(), ["/End", "/TN", "EmbArch WSL keep-alive"]);
        assert_eq!(delete_args(), ["/Delete", "/TN", "EmbArch WSL keep-alive", "/F"]);
    }

    #[test]
    fn install_registers_through_powershell_stdin_and_nothing_else() {
        let host = Mock::with(vec![ok("registered\r\n")]);
        let steps = install(&ubuntu(), false, &host);
        assert_eq!(steps, vec![Step { name: STEP_NAME, outcome: Outcome::Done }]);
        let calls = host.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "powershell.exe");
        assert_eq!(calls[0].1, ["-NoProfile", "-NonInteractive", "-Command", "-"]);
        assert_eq!(calls[0].2.as_deref(), Some(registration_script("Ubuntu").as_str()));
    }

    #[test]
    fn install_adopts_a_task_already_present_under_the_name() {
        let host = Mock::with(vec![ok("adopted\r\n")]);
        let steps = install(&ubuntu(), false, &host);
        assert!(matches!(&steps[0].outcome, Outcome::Skipped(why) if why.contains("already registered")), "{steps:?}");
        assert!(!steps[0].failed());
    }

    #[test]
    fn install_reports_a_failed_registration() {
        let host = Mock::with(vec![bad("Register-ScheduledTask : Access is denied.\n")]);
        let steps = install(&ubuntu(), false, &host);
        assert!(matches!(&steps[0].outcome, Outcome::Failed(why) if why.contains("Access is denied")), "{steps:?}");
    }

    #[test]
    fn install_reports_powershell_that_cannot_run() {
        let host = Mock::with(vec![Err(std::io::Error::from(std::io::ErrorKind::NotFound))]);
        assert!(install(&ubuntu(), false, &host)[0].failed());
    }

    #[test]
    fn a_dry_run_calls_nothing() {
        let host = Mock::with(vec![]);
        let steps = install(&ubuntu(), true, &host);
        assert_eq!(steps[0].outcome, Outcome::Done);
        assert!(host.calls.borrow().is_empty());
    }

    #[test]
    fn off_wsl_install_and_uninstall_do_nothing_and_say_nothing() {
        let host = Mock::with(vec![]);
        assert!(install(&Site::NotWsl, false, &host).is_empty());
        assert!(uninstall(&Site::NotWsl, &host).is_empty());
        assert!(host.calls.borrow().is_empty());
    }

    #[test]
    fn an_unknown_distro_fails_before_calling_windows() {
        let host = Mock::with(vec![]);
        assert!(install(&Site::Wsl(None), false, &host)[0].failed());
        assert!(host.calls.borrow().is_empty());
    }

    #[test]
    fn uninstall_ends_then_deletes_a_present_task() {
        let host = Mock::with(vec![ok(""), ok(""), ok("")]);
        let steps = uninstall(&ubuntu(), &host);
        assert_eq!(steps[0].outcome, Outcome::Done);
        let calls = host.calls.borrow();
        let verbs: Vec<&str> = calls.iter().map(|c| c.1[0].as_str()).collect();
        assert_eq!(verbs, ["/Query", "/End", "/Delete"]);
        assert!(calls.iter().all(|c| c.0 == "schtasks.exe"));
    }

    #[test]
    fn uninstall_of_a_missing_task_is_not_a_failure() {
        let host = Mock::with(vec![bad("ERROR: The system cannot find the file specified.")]);
        let steps = uninstall(&ubuntu(), &host);
        assert!(matches!(&steps[0].outcome, Outcome::Skipped(_)));
        assert_eq!(host.calls.borrow().len(), 1);
    }

    #[test]
    fn uninstall_reports_a_delete_that_failed() {
        let host = Mock::with(vec![ok(""), ok(""), bad("ERROR: Access is denied.")]);
        assert!(uninstall(&ubuntu(), &host)[0].failed());
    }

    #[test]
    fn presence_reads_the_query_exit_status() {
        assert_eq!(presence(&Mock::with(vec![ok("")])), Presence::Present);
        assert_eq!(presence(&Mock::with(vec![bad("")])), Presence::Missing);
        let unreadable = presence(&Mock::with(vec![Err(std::io::Error::from(std::io::ErrorKind::NotFound))]));
        assert!(matches!(unreadable, Presence::Unreadable(_)));
    }

    #[test]
    fn judge_warns_missing_with_a_fix_naming_setup() {
        use crate::doctor::Status;
        let (status, code, detail, fix) = judge(Presence::Missing);
        assert_eq!((status, code), (Status::Warn, "missing"));
        assert!(!detail.contains('\n'));
        assert!(fix.unwrap().contains("embarch setup"));
    }

    #[test]
    fn judge_passes_a_present_task_with_no_fix() {
        use crate::doctor::Status;
        let (status, code, _, fix) = judge(Presence::Present);
        assert_eq!((status, code, fix), (Status::Pass, "present", None));
    }

    #[test]
    fn judge_warns_when_windows_could_not_be_asked() {
        use crate::doctor::Status;
        let (status, code, detail, fix) = judge(Presence::Unreadable("no interop".to_string()));
        assert_eq!((status, code), (Status::Warn, "unreadable"));
        assert!(detail.contains("no interop"));
        assert!(fix.is_some());
    }
}
