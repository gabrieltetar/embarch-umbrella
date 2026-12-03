#![cfg_attr(not(windows), allow(dead_code))]

use crate::fingerprint_copies::{self as fc, Copies};
use crate::install_core_linux as lin;
#[cfg(windows)]
use crate::install_core_win as win;

pub fn refresh_linux<H: lin::Host>(host: &H, elevated: bool, dirs: &[String]) -> Result<Copies, Vec<String>> {
    if !elevated {
        return Err(vec![format!("this step writes root-owned files and needs root; run: {}", fc::REFRESH_LINE_LINUX)]);
    }
    lin::run_refresh(host, dirs)
}

pub fn refresh_windows<H: crate::install_core_win::Host>(
    host: &H,
    program_files: &str,
    data_dir: &str,
    log: &str,
    dirs: &[String],
) -> Result<Copies, Vec<String>> {
    let inputs = crate::install_core_win::WinInputs {
        program_files: program_files.to_string(),
        data_dir: data_dir.to_string(),
        version: "-".to_string(),
        staged_exe: String::new(),
        binary_sha256: "0".repeat(64),
        engineer_sid: "S-1-0-0".to_string(),
        bind: "127.0.0.1".to_string(),
        log: log.to_string(),
        agent_in_container: false,
        statement_api: None,
        copy_dirs: dirs.to_vec(),
    };
    crate::install_core_win::run_refresh(host, &inputs)
}

fn report(result: Result<Copies, Vec<String>>, rejected: &[String]) -> i32 {
    match result {
        Ok(copies) => {
            println!("FINGERPRINT COPIES REFRESHED");
            for l in fc::describe(&copies, rejected) {
                println!("{l}");
            }
            0
        }
        Err(problems) => {
            for p in problems {
                eprintln!("fingerprints: {p}");
            }
            1
        }
    }
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

#[cfg(target_os = "linux")]
fn refresh_here() -> i32 {
    let elevated = is_root();
    let state = match std::env::var("SUDO_USER") {
        Ok(user) if elevated => fc::linux_state_for(&user),
        _ => crate::state::load(),
    };
    let targets = fc::targets(&state, false);
    report(refresh_linux(&lin::RealHost, elevated, &targets.dirs), &targets.rejected)
}

#[cfg(windows)]
fn refresh_here() -> i32 {
    let Some((program_files, data_dir)) = crate::install_core::windows_dirs(
        &crate::setup::data_dir_for(embarch_topology::software::TopologyClass::Local).unwrap_or_default(),
    ) else {
        eprintln!("fingerprints: cannot work out %ProgramData%\\embarch");
        return 1;
    };
    let targets = fc::targets(&crate::state::load(), true);
    let tmp = std::env::temp_dir();
    let host = win::RealHost {
        script_path: tmp.join("embarch-fingerprints-elevated.ps1"),
        log_path: tmp.join("embarch-fingerprints.log"),
    };
    let log = tmp.join("embarch-fingerprints.log").to_string_lossy().into_owned();
    report(refresh_windows(&host, &program_files, &data_dir, &log, &targets.dirs), &targets.rejected)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn refresh_here() -> i32 {
    eprintln!("fingerprints: only Windows and Linux have this step");
    1
}

pub fn run(refresh: bool) -> i32 {
    if !refresh {
        eprintln!("fingerprints: pass --refresh");
        return 1;
    }
    refresh_here()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        reply: Result<String, String>,
        seen: RefCell<Vec<String>>,
    }

    impl lin::Host for Fake {
        fn run_script(&self, script: &str) -> Result<String, String> {
            self.seen.borrow_mut().push(script.to_string());
            self.reply.clone()
        }
    }

    fn dirs() -> Vec<String> {
        vec!["/work/fw/embarch".into(), "/var/lib/embarch-def/fw".into(), "/gone/embarch".into()]
    }

    fn linux_transcript() -> String {
        "COPY OK /work/fw/embarch/core-fingerprint\nCOPY OK /var/lib/embarch-def/fw/core-fingerprint\nCOPY SKIPPED /gone/embarch\n=== done ===\n".into()
    }

    #[test]
    fn linux_unelevated_refuses_and_prints_the_line() {
        let host = Fake { reply: Ok(linux_transcript()), seen: RefCell::new(vec![]) };
        let e = refresh_linux(&host, false, &dirs()).unwrap_err();
        assert_eq!(e.len(), 1);
        assert!(e[0].ends_with("run: sudo embarch fingerprints --refresh"), "{e:?}");
        assert!(host.seen.borrow().is_empty());
    }

    #[test]
    fn linux_elevated_rewrites_each_copy_and_names_the_skipped_folder() {
        let host = Fake { reply: Ok(linux_transcript()), seen: RefCell::new(vec![]) };
        let c = refresh_linux(&host, true, &dirs()).unwrap();
        assert_eq!(c.written.len(), 2);
        assert_eq!(c.skipped, vec!["/gone/embarch".to_string()]);
        let script = host.seen.borrow()[0].clone();
        assert_eq!(script.matches("install -m 0644 -o root -g root /dev/stdin").count(), 3);
        assert!(script.contains("src='/var/lib/embarch/core-fingerprint'"));
        assert!(script.contains("[ -d '/gone/embarch' ]"));
        let described = fc::describe(&c, &[]);
        assert!(described.iter().any(|l| l.contains("skipped /gone/embarch")));
    }

    #[test]
    fn a_copy_the_transcript_never_mentions_fails_the_refresh() {
        let host = Fake { reply: Ok("COPY OK /work/fw/embarch/core-fingerprint\n=== done ===\n".into()), seen: RefCell::new(vec![]) };
        assert!(refresh_linux(&host, true, &dirs()).is_err());
    }

    #[test]
    fn windows_refresh_reads_the_host_copy_and_writes_each_once() {
        let d = vec![
            r"C:\work\fw\embarch".to_string(),
            r"\\wsl.localhost\Ubuntu\home\e\fw\embarch".to_string(),
            r"C:\Users\e\AppData\Roaming\embarch\agent\fw".to_string(),
        ];
        let t = format!(
            "COPY OK {}\\core-fingerprint\nCOPY OK {}\\core-fingerprint\nCOPY SKIPPED {}\n=== done ===\n",
            d[0], d[1], d[2]
        );
        let host = Fake { reply: Ok(t), seen: RefCell::new(vec![]) };
        let c = refresh_windows(&host, r"C:\Program Files", r"C:\ProgramData\embarch", r"C:\t\log", &d).unwrap();
        assert_eq!(c.written.len(), 2);
        assert_eq!(c.skipped.len(), 1);
        let script = host.seen.borrow()[0].clone();
        assert!(script.contains(r"$src = 'C:\ProgramData\embarch\core-fingerprint'"));
        assert_eq!(script.matches("WriteAllText($copy, $fp)").count(), 2);
        assert_eq!(script.matches("wsl.exe -d 'Ubuntu' -u root -- sh -c").count(), 1);
        assert!(script.contains("'/home/e/fw/embarch/core-fingerprint'"));
        assert!(script.contains("install -m 0644 -o root"));
        assert!(!script.contains("STEP 6"));
    }
}
