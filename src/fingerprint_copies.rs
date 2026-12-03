#![cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]

use std::path::Path;

use crate::state::State;

pub const COPY_FILE: &str = "core-fingerprint";
pub const REPO_COPY_DIR: &str = "embarch";
pub const REFRESH_LINE_WINDOWS: &str = "embarch fingerprints --refresh";
pub const REFRESH_LINE_LINUX: &str = "sudo embarch fingerprints --refresh";
pub const DONE_MARKER: &str = "=== done ===";
const COPY_OK: &str = "COPY OK ";
const COPY_SKIPPED: &str = "COPY SKIPPED ";
const WSL_PREFIXES: [&str; 2] = [r"\\wsl.localhost\", r"\\wsl$\"];
const WSL_COPY_SCRIPT: &str = "IFS=; umask 022; printf %s $1 > $2.new && install -m 0644 -o root $2.new $2 && rm -f $2.new";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targets {
    pub dirs: Vec<String>,
    pub rejected: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Copies {
    pub written: Vec<String>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDir {
    pub distro: String,
    pub linux: String,
}

fn trim_separators(s: &str) -> &str {
    s.trim_end_matches(['/', '\\'])
}

pub fn targets(state: &State, windows: bool) -> Targets {
    let mut all: Vec<String> = Vec::new();
    for repo in &state.registered_repos {
        all.push(repo.path.join(REPO_COPY_DIR).to_string_lossy().into_owned());
        if let Some(c) = &repo.container {
            all.push(c.definition_dir.to_string_lossy().into_owned());
        }
    }
    let mut out = Targets::default();
    for d in all {
        let d = trim_separators(&d).to_string();
        if out.dirs.contains(&d) || out.rejected.contains(&d) {
            continue;
        }
        match validate_dir(&d, windows) {
            Ok(()) => out.dirs.push(d),
            Err(_) => out.rejected.push(d),
        }
    }
    out
}

pub fn validate_dir(dir: &str, windows: bool) -> Result<(), String> {
    let bad = |c: char| c == '\'' || c == '"' || c == '\n' || c == '\r' || c == '\0';
    if dir.is_empty() || dir.chars().any(bad) {
        return Err(format!("path {dir:?} holds a quote, a newline or nothing"));
    }
    if windows {
        if let Some(w) = wsl_dir(dir) {
            if w.linux.chars().any(|c| matches!(c, '*' | '?' | '[' | '$' | '`' | '\\')) {
                return Err(format!("WSL path {dir:?} holds a character the Linux-side step cannot take"));
            }
            if w.distro.is_empty() || !w.distro.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                return Err(format!("WSL distro name in {dir:?} is not usable"));
            }
        }
    }
    Ok(())
}

pub fn wsl_dir(dir: &str) -> Option<WslDir> {
    let lower = dir.to_ascii_lowercase();
    for p in WSL_PREFIXES {
        if lower.starts_with(p) {
            let rest = &dir[p.len()..];
            let (distro, tail) = rest.split_once('\\').unwrap_or((rest, ""));
            let linux = format!("/{}", tail.replace('\\', "/").trim_matches('/'));
            return Some(WslDir { distro: distro.to_string(), linux });
        }
    }
    None
}

pub fn copy_file(dir: &str, windows: bool) -> String {
    format!("{dir}{}{COPY_FILE}", if windows { '\\' } else { '/' })
}

pub fn windows_fragment(dirs: &[String]) -> String {
    let mut s = String::new();
    for dir in dirs {
        let file = copy_file(dir, true);
        match wsl_dir(dir) {
            None => {
                s += &format!(
                    "  if (Test-Path -LiteralPath '{dir}' -PathType Container) {{\n\
                     \x20   $copy = '{file}'\n\
                     \x20   [System.IO.File]::WriteAllText($copy, $fp)\n\
                     \x20   Grant $copy @('*S-1-5-32-544:F', '*S-1-5-18:F', '*S-1-5-32-545:R')\n\
                     \x20   Say ('{COPY_OK}' + $copy)\n\
                     \x20 }} else {{ Say '{COPY_SKIPPED}{dir}' }}\n"
                );
            }
            Some(w) => {
                s += &format!(
                    "  if (Test-Path -LiteralPath '{dir}' -PathType Container) {{\n\
                     \x20   & wsl.exe -d '{distro}' -u root -- sh -c '{WSL_COPY_SCRIPT}' sh $fp '{linux}/{COPY_FILE}' | Out-Null\n\
                     \x20   if ($LASTEXITCODE -ne 0) {{ throw ('writing the copy in WSL failed (' + $LASTEXITCODE + ')') }}\n\
                     \x20   Say '{COPY_OK}{file}'\n\
                     \x20 }} else {{ Say '{COPY_SKIPPED}{dir}' }}\n",
                    distro = w.distro,
                    linux = w.linux.trim_end_matches('/'),
                );
            }
        }
    }
    s
}

pub fn linux_fragment(dirs: &[String]) -> String {
    let mut s = String::new();
    for dir in dirs {
        let file = copy_file(dir, false);
        s += &format!(
            "if [ -d '{dir}' ]; then\n\
             \x20 printf '%s' \"$fp\" | install -m 0644 -o root -g root /dev/stdin '{file}'\n\
             \x20 echo '{COPY_OK}{file}'\n\
             else\n\
             \x20 echo '{COPY_SKIPPED}{dir}'\n\
             fi\n"
        );
    }
    s
}

pub fn parse_copies(transcript: &str) -> Copies {
    let mut c = Copies::default();
    for line in transcript.replace('\u{0}', "").lines().map(str::trim) {
        if let Some(p) = line.strip_prefix(COPY_OK) {
            c.written.push(p.to_string());
        } else if let Some(p) = line.strip_prefix(COPY_SKIPPED) {
            c.skipped.push(p.to_string());
        }
    }
    c
}

pub fn coverage_problems(copies: &Copies, dirs: &[String], windows: bool) -> Vec<String> {
    dirs.iter()
        .filter(|d| !copies.written.contains(&copy_file(d, windows)) && !copies.skipped.contains(d))
        .map(|d| format!("the transcript says nothing about the copy in {d}"))
        .collect()
}

pub fn parse_refresh_transcript(text: &str, dirs: &[String], windows: bool) -> Result<Copies, Vec<String>> {
    let mut problems: Vec<String> = Vec::new();
    let mut done = false;
    for line in text.replace('\u{0}', "").lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("FAILED: ") {
            problems.push(rest.to_string());
        } else if line == DONE_MARKER {
            done = true;
        }
    }
    let copies = parse_copies(text);
    problems.extend(coverage_problems(&copies, dirs, windows));
    if !done && problems.is_empty() {
        problems.push(format!("the transcript ends without '{DONE_MARKER}'"));
    }
    if problems.is_empty() {
        Ok(copies)
    } else {
        Err(problems)
    }
}

pub fn describe(copies: &Copies, rejected: &[String]) -> Vec<String> {
    let mut lines: Vec<String> = copies.written.iter().map(|p| format!("  wrote {p}")).collect();
    lines.extend(copies.skipped.iter().map(|p| format!("  skipped {p}: the folder is gone")));
    lines.extend(rejected.iter().map(|p| format!("  skipped {p}: the path cannot be written safely")));
    lines
}

pub fn init_hint(host_fingerprint_present: bool, windows: bool) -> Option<String> {
    host_fingerprint_present.then(|| {
        format!(
            "Core is already installed: this repo's embarch/{COPY_FILE} is written by an elevated step. Run: {}",
            if windows { REFRESH_LINE_WINDOWS } else { REFRESH_LINE_LINUX }
        )
    })
}

pub fn linux_state_for(engineer: &str) -> State {
    let home = std::process::Command::new("getent")
        .args(["passwd", engineer])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|l| l.trim().split(':').nth(5).map(str::to_string));
    home.and_then(|h| crate::state::state_path_in_home(&h))
        .and_then(|p| crate::state::load_from(&p))
        .unwrap_or_default()
}

pub fn host_fingerprint_present(data_dir: Option<&Path>) -> bool {
    data_dir.is_some_and(|d| d.join(COPY_FILE).is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{RegisteredContainer, RegisteredRepo};

    fn state() -> State {
        State {
            registered_repos: vec![
                RegisteredRepo { path: r"C:\work\fw".into(), container: None },
                RegisteredRepo {
                    path: r"\\wsl.localhost\Ubuntu\home\e\fw".into(),
                    container: Some(RegisteredContainer {
                        name: "fw".into(),
                        definition_dir: r"C:\Users\e\AppData\Roaming\embarch\agent\fw".into(),
                        exchange_dir: r"C:\x".into(),
                    }),
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn a_unc_path_into_a_distro_is_split() {
        let w = wsl_dir(r"\\wsl.localhost\Ubuntu\home\e\fw\embarch").unwrap();
        assert_eq!((w.distro.as_str(), w.linux.as_str()), ("Ubuntu", "/home/e/fw/embarch"));
        assert!(wsl_dir(r"\\WSL$\Debian\srv").is_some());
        assert!(wsl_dir(r"C:\work").is_none());
    }

    #[test]
    fn targets_list_each_folder_once_and_reject_unsafe_paths() {
        let t = targets(&state(), true);
        assert_eq!(t.dirs.len(), 3);
        assert!(t.rejected.is_empty());
        let mut s = state();
        s.registered_repos.push(RegisteredRepo { path: "C:\\it's".into(), container: None });
        s.registered_repos.push(RegisteredRepo { path: r"C:\work\fw".into(), container: None });
        let t = targets(&s, true);
        assert_eq!(t.dirs.len(), 3);
        assert_eq!(t.rejected.len(), 1);
    }

    #[test]
    fn parse_and_coverage() {
        let dirs = vec!["/a/embarch".to_string(), "/b/def".to_string()];
        let t = "COPY OK /a/embarch/core-fingerprint\nCOPY SKIPPED /b/def\n=== done ===\n";
        let c = parse_refresh_transcript(t, &dirs, false).unwrap();
        assert_eq!(c.written, vec!["/a/embarch/core-fingerprint".to_string()]);
        assert_eq!(c.skipped, vec!["/b/def".to_string()]);
        let e = parse_refresh_transcript("COPY OK /a/embarch/core-fingerprint\n=== done ===\n", &dirs, false).unwrap_err();
        assert!(e[0].contains("/b/def"));
        assert!(parse_refresh_transcript("FAILED: step refresh: x\n", &[], false).is_err());
        assert!(parse_refresh_transcript("", &[], false).is_err());
    }

    #[test]
    fn the_hint_appears_only_after_an_install() {
        assert!(init_hint(false, false).is_none());
        assert!(init_hint(true, false).unwrap().ends_with("Run: sudo embarch fingerprints --refresh"));
        assert!(init_hint(true, true).unwrap().ends_with("Run: embarch fingerprints --refresh"));
    }
}
