#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

use crate::install_core_linux as lin;
use crate::install_core_win as win;

pub const REVOKE_STEP: &str = "1 revoke";

pub fn linux_script() -> String {
    let rule = format!("{}/{}", lin::POLKIT_RULES_DIR, lin::POLKIT_RULE_FILE);
    let mut s = String::from(lin::header());
    s += &format!(
        "step='0 preflight'\n\
         [ \"$(id -u)\" -eq 0 ] || fail 'not running as root'\n\
         echo 'STEP 0 OK preflight'\n\
         step='{REVOKE_STEP}'\n\
         rm -f '{rule}'\n\
         [ ! -e '{rule}' ] || fail \"{rule} is still there\"\n\
         echo 'STEP 1 OK revoke {rule}'\n"
    );
    s += lin::FOOTER;
    s
}

pub fn windows_script(engineer_sid: &str, log: &str) -> String {
    let mut s = win::header(log);
    s += &format!(
        "  $step = '{REVOKE_STEP}'\n\
         \x20 $sd = ((& sc.exe sdshow {svc}) | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ }}) -join ''\n\
         \x20 if ($sd -notmatch '^D:') {{ throw ('cannot read the service descriptor: ' + $sd) }}\n\
         \x20 $ace = '{ace}'\n\
         \x20 $new = $sd.Replace($ace, '')\n\
         \x20 if ($new -ne $sd) {{\n\
         \x20   & sc.exe sdset {svc} $new | Out-Null\n\
         \x20   if ($LASTEXITCODE -ne 0) {{ throw ('sc sdset failed (' + $LASTEXITCODE + ')') }}\n\
         \x20 }}\n\
         \x20 $after = ((& sc.exe sdshow {svc}) | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ }}) -join ''\n\
         \x20 Say ('REVOKE-BEFORE ' + $sd)\n\
         \x20 Say ('REVOKE-AFTER ' + $after)\n\
         \x20 Say 'STEP 1 OK revoke {svc}'\n",
        svc = win::SERVICE,
        ace = win::grant_ace(engineer_sid),
    );
    s += win::FOOTER;
    s
}

pub fn parse_transcript(text: &str) -> Result<Option<(String, String)>, Vec<String>> {
    let mut problems = Vec::new();
    let (mut ok, mut done) = (false, false);
    let (mut before, mut after) = (None, None);
    for line in text.replace('\u{0}', "").lines().map(str::trim) {
        if line.starts_with("STEP 1 OK") {
            ok = true;
        } else if let Some(rest) = line.strip_prefix("FAILED: step ") {
            problems.push(format!("step {rest}"));
        } else if let Some(sd) = line.strip_prefix("REVOKE-BEFORE ") {
            before = Some(sd.trim().to_string());
        } else if let Some(sd) = line.strip_prefix("REVOKE-AFTER ") {
            after = Some(sd.trim().to_string());
        } else if line == win::DONE_MARKER {
            done = true;
        }
    }
    if problems.is_empty() && !ok {
        problems.push(format!("step {REVOKE_STEP}: no result in the transcript"));
    }
    if problems.is_empty() && !done {
        problems.push(format!("the transcript ends without '{}'", win::DONE_MARKER));
    }
    if problems.is_empty() {
        Ok(before.zip(after))
    } else {
        Err(problems)
    }
}

pub fn run_linux<H: win::Host>(host: &H) -> Result<(), Vec<String>> {
    let transcript = host.run_script(&linux_script()).map_err(|e| vec![e])?;
    parse_transcript(&transcript).map(|_| ())
}

pub fn run_windows<H: win::Host>(host: &H, engineer_sid: &str, log: &str) -> Result<(), Vec<String>> {
    let sid_ok = engineer_sid.starts_with("S-1-") && engineer_sid.chars().all(|c| c.is_ascii_digit() || c == 'S' || c == '-');
    if !sid_ok || log.contains('\'') || log.contains('\n') {
        return Err(vec![format!("{engineer_sid:?} or the log path {log:?} is not usable in a script")]);
    }
    let transcript = host.run_script(&windows_script(engineer_sid, log)).map_err(|e| vec![e])?;
    let Some((before, after)) = parse_transcript(&transcript)? else {
        return Err(vec!["step 1 revoke: the transcript does not show the descriptor before and after".to_string()]);
    };
    let want = win::remove_start_stop_ace(&before, engineer_sid).map_err(|e| vec![e])?;
    if want != after {
        return Err(vec![format!(
            "step 1 revoke: the service descriptor after the edit is not what was asked for.\n  before: {before}\n  wanted: {want}\n  found:  {after}\n\
             Inspect it with `sc sdshow {}`",
            win::SERVICE
        )]);
    }
    Ok(())
}

pub fn render_plan(data_dir: &Path) -> String {
    let mut s = String::from("embarch revoke-grant: remove the start-and-stop grant `install-core --agent-in-container` wrote\n");
    if cfg!(windows) {
        s += &format!("  Windows: remove the one ACE ({}) from {}'s security descriptor, elevated; nothing else on the service changes\n", win::GRANT_RIGHTS, win::SERVICE);
    } else {
        s += &format!("  Linux: delete {}/{} as root; nothing else changes\n", lin::POLKIT_RULES_DIR, lin::POLKIT_RULE_FILE);
    }
    s += &format!("  then clear agent_in_container and its date in {}\n", data_dir.join(crate::install_core::RECORD_FILE).display());
    s
}

fn clear_record(data_dir: &Path) -> i32 {
    match crate::install_core::clear_statement(data_dir) {
        Ok(true) => {
            println!("  cleared agent_in_container in {}", data_dir.join(crate::install_core::RECORD_FILE).display());
            0
        }
        Ok(false) => {
            println!("  the record held no container statement; nothing to clear");
            0
        }
        Err(e) => {
            eprintln!("revoke-grant: the grant is removed but the record could not be cleared: {e}");
            1
        }
    }
}

#[cfg(target_os = "linux")]
fn revoke_on_this_machine() -> Result<(), Vec<String>> {
    run_linux(&lin::RealHost)
}

#[cfg(windows)]
fn revoke_on_this_machine() -> Result<(), Vec<String>> {
    let sid = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .ok()
        .and_then(|o| win::parse_whoami_sid(&String::from_utf8_lossy(&o.stdout)))
        .ok_or_else(|| vec!["cannot read your SID from `whoami /user`".to_string()])?;
    let tmp = std::env::temp_dir();
    let host = win::RealHost {
        script_path: tmp.join("embarch-revoke-grant-elevated.ps1"),
        log_path: tmp.join("embarch-revoke-grant.log"),
    };
    run_windows(&host, &sid, &tmp.join("embarch-revoke-grant.log").to_string_lossy())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn revoke_on_this_machine() -> Result<(), Vec<String>> {
    Err(vec!["only Windows and Linux have a grant to revoke".to_string()])
}

pub fn run(data_dir: Option<PathBuf>, dry_run: bool) -> i32 {
    let Some(data_dir) = data_dir.or_else(|| crate::setup::data_dir_for(embarch_topology::software::TopologyClass::Local)) else {
        eprintln!("revoke-grant: cannot work out the data folder; pass --data-dir");
        return 1;
    };
    print!("{}", render_plan(&data_dir));
    if dry_run {
        println!("Dry run: nothing was changed.");
        return 0;
    }
    if let Err(problems) = revoke_on_this_machine() {
        for p in problems {
            eprintln!("revoke-grant: {p}");
        }
        return 1;
    }
    println!("REVOKED: start and stop of {} need elevation again", win::SERVICE);
    clear_record(&data_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::process::Command;

    const SID: &str = "S-1-5-21-1-2-3-1001";
    const SD: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";

    struct Fake {
        reply: Result<String, String>,
        seen: RefCell<Vec<String>>,
    }

    impl win::Host for Fake {
        fn run_script(&self, script: &str) -> Result<String, String> {
            self.seen.borrow_mut().push(script.to_string());
            self.reply.clone()
        }
    }

    fn fake(reply: Result<String, String>) -> Fake {
        Fake { reply, seen: RefCell::new(vec![]) }
    }

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("embarch-revoke-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn the_linux_script_removes_exactly_the_rule_file_the_install_wrote() {
        let s = linux_script();
        let rule = format!("{}/{}", lin::POLKIT_RULES_DIR, lin::POLKIT_RULE_FILE);
        assert!(s.contains(&format!("rm -f '{rule}'")), "{s}");
        assert_eq!(s.matches("rm -f").count(), 1);
        assert!(s.contains("[ \"$(id -u)\" -eq 0 ] || fail 'not running as root'"));
        assert!(s.contains(&format!("STEP 1 OK revoke {rule}")));
        for gone in ["systemctl", "userdel", "groupdel", "rm -rf", "install "] {
            assert!(!s.contains(gone), "{gone} must not be in the revoke");
        }
        assert!(s.trim_end().ends_with("echo '=== done ==='"));
    }

    #[test]
    fn the_linux_script_is_valid_shell_and_removes_the_file_when_run_on_a_stand_in() {
        let dir = tmp("sh");
        let rule = dir.join("50-embarch-core.rules");
        std::fs::write(&rule, "x").unwrap();
        let script = linux_script()
            .replace("[ \"$(id -u)\" -eq 0 ] || fail 'not running as root'", "true")
            .replace(&format!("{}/{}", lin::POLKIT_RULES_DIR, lin::POLKIT_RULE_FILE), &rule.to_string_lossy());
        let out = Command::new("/bin/sh").arg("-c").arg(&script).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(!rule.exists());
        assert!(parse_transcript(&text).is_ok(), "{text}");
        let again = Command::new("/bin/sh").arg("-c").arg(&script).output().unwrap();
        assert!(again.status.success(), "a second revoke finds nothing and still succeeds");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_linux_script_passes_sh_n() {
        let out = Command::new("/bin/sh")
            .arg("-n")
            .arg("-c")
            .arg(linux_script())
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn the_windows_script_removes_only_the_engineers_grant_ace() {
        let s = windows_script(SID, r"C:\t\log.txt");
        assert!(s.contains("(A;;RPWPLC;;;S-1-5-21-1-2-3-1001)"), "{s}");
        assert!(s.contains("$sd.Replace($ace, '')"));
        assert!(s.contains("sc.exe sdset com.embarch.core $new"));
        assert!(s.contains("Say 'STEP 1 OK revoke com.embarch.core'"));
        assert_eq!(s.matches("sc.exe sdset").count(), 1);
        assert!(!s.contains("Grant '") && !s.contains("New-Item") && !s.contains("Remove-Item"));
        assert!(s.trim_end().ends_with("Say '=== done ==='"));
    }

    #[test]
    fn removing_the_ace_undoes_the_install_edit_and_is_idempotent() {
        let granted = win::add_start_stop_ace(SD, SID).unwrap();
        assert_ne!(granted, SD);
        assert_eq!(win::remove_start_stop_ace(&granted, SID).unwrap(), SD);
        assert_eq!(win::remove_start_stop_ace(SD, SID).unwrap(), SD);
        assert!(win::remove_start_stop_ace("S:(x)", SID).is_err());
        assert!(win::remove_start_stop_ace(SD, "nope").is_err());
    }

    fn windows_transcript(before: &str, after: &str) -> String {
        format!("=== embarch install-core: Windows half ===\nREVOKE-BEFORE {before}\nREVOKE-AFTER {after}\nSTEP 1 OK revoke com.embarch.core\n{}\n", win::DONE_MARKER)
    }

    #[test]
    fn the_windows_run_checks_the_descriptor_after_against_the_pure_removal() {
        let granted = win::add_start_stop_ace(SD, SID).unwrap();
        let host = fake(Ok(windows_transcript(&granted, SD)));
        assert!(run_windows(&host, SID, r"C:\t\log.txt").is_ok());
        assert_eq!(host.seen.borrow().as_slice(), [windows_script(SID, r"C:\t\log.txt")]);
        let host = fake(Ok(windows_transcript(&granted, &granted)));
        let e = run_windows(&host, SID, r"C:\t\log.txt").unwrap_err();
        assert!(e[0].contains("not what was asked for"), "{e:?}");
        let host = fake(Ok(format!("STEP 1 OK revoke x\n{}\n", win::DONE_MARKER)));
        assert!(run_windows(&host, SID, r"C:\t\log.txt").is_err());
    }

    #[test]
    fn a_bad_sid_never_reaches_the_host() {
        let host = fake(Ok(String::new()));
        assert!(run_windows(&host, "x'; rm", r"C:\t\log.txt").is_err());
        assert!(host.seen.borrow().is_empty());
    }

    #[test]
    fn a_failed_or_silent_revoke_is_a_failure() {
        let host = fake(Ok("FAILED: step 1 revoke: sc sdset failed (5)\n".to_string()));
        let e = run_linux(&host).unwrap_err();
        assert!(e[0].contains("sc sdset failed"), "{e:?}");
        let host = fake(Ok("STEP 0 OK preflight\n".to_string()));
        assert!(run_linux(&host).is_err());
        let host = fake(Ok("STEP 1 OK revoke x\n".to_string()));
        assert!(run_linux(&host).unwrap_err()[0].contains("without"));
        let host = fake(Err("no transcript".to_string()));
        assert!(run_linux(&host).is_err());
        let host = fake(Ok(format!("STEP 1 OK revoke x\n{}\n", win::DONE_MARKER)));
        assert!(run_linux(&host).is_ok());
        assert_eq!(host.seen.borrow().as_slice(), [linux_script()]);
    }

    #[test]
    fn clearing_the_record_makes_check_20_agree_with_any_statement() {
        use crate::container_statement::{judge, Stated, CODE_AGREE};
        let data = tmp("rec");
        let rel = std::env::temp_dir().join(format!("embarch-revoke-rel-{}", std::process::id()));
        std::fs::create_dir_all(&rel).unwrap();
        std::fs::write(rel.join(crate::verify_release::MANIFEST_FILE), "{\"suite_version\":\"1.0.0\"}").unwrap();
        std::fs::write(rel.join(crate::locate::native_name("embarch")), b"u").unwrap();
        std::fs::write(rel.join(crate::locate::native_name("embarch-core")), b"c").unwrap();
        let verify = |_: &Path| -> Result<crate::verify_release::Verified, crate::verify_release::VerifyError> {
            Ok(crate::verify_release::Verified {
                suite_version: "1.0.0".into(),
                components: vec![],
                identity: "i".into(),
                issuer: "i".into(),
                log_time: None,
                files_checked: 2,
                root: "fake".into(),
            })
        };
        crate::install_core::install_core_elevated(&rel, &data, false, true, &verify, std::time::SystemTime::now()).unwrap();
        let grant = |d: &Path| crate::install_core::read_record(d).unwrap().unwrap().agent_in_container;
        assert!(grant(&data));
        assert_eq!(judge(grant(&data), &Stated::NoContainer).1, crate::container_statement::CODE_GRANT_WITHOUT_STATEMENT);
        assert_eq!(clear_record(&data), 0);
        assert!(!grant(&data));
        for stated in [Stated::NoContainer, Stated::Container, Stated::Unreadable("x".into())] {
            let (_, code, _, fix) = judge(grant(&data), &stated);
            if stated == Stated::Container {
                assert_eq!(code, crate::container_statement::CODE_STATED_NO_GRANT);
            } else if stated == Stated::NoContainer {
                assert_eq!(code, CODE_AGREE);
                assert!(fix.is_none());
            }
        }
        std::fs::remove_dir_all(&data).ok();
        std::fs::remove_dir_all(&rel).ok();
    }

    #[test]
    fn the_plan_names_what_is_removed_and_what_is_cleared() {
        let p = render_plan(Path::new("/var/lib/embarch"));
        assert!(p.contains("installed-release.json"), "{p}");
        assert!(p.contains(lin::POLKIT_RULE_FILE) || p.contains(win::GRANT_RIGHTS), "{p}");
    }
}
