//! `embarch doctor` — spec.md's check chain, each pass/warn/fail plus a fix
//! line for anything short of a pass.
//!
//! Ordered the same as doctor-chain.md's table, and largely dependency-ordered too:
//! checks 4/5/11/12/13/15 need check 3's winning candidate, checks 11/14/15
//! shell out to a binary check 1 located, and checks 7-9 need
//! check 6's config. When a prerequisite check didn't pass, the checks that
//! depend on it report themselves `Warn`-skipped rather than re-deriving (or
//! silently repeating) the same failure — the exit code still reflects the
//! one real failure, not N copies of it.
//!
//! **A skip always names the number it could not get and why.** That is the
//! rule check 11 was violating for months by returning a hardcoded warn whose
//! stated reason had stopped being true (decision 33).
//!
//! **If a future check ever renders `confirmed_at_utc_ms`** (from
//! `/probes/enrolled` or `/probes/enroll`) it must not label it in any way
//! that implies a live check — "Validated", "Last validated", "Verified", or
//! similar. That field is enrolment time only, unmoving until someone
//! re-enrolls; `embarch-core` decision 57 (`decisions/enrollment.md`) is why
//! Core does not persist a real last-validation instant beside it. The
//! honest word is **"Enrolled"** (or "Enrolled at"); a surface that wants to
//! say something about freshness has to call `POST /validate` and show that
//! response's own `validated_at_utc_ms` instead. See `tasks/umbrella/045`.

use std::error::Error as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use embarch_topology::software::{self as topology, ProbeOutcome, TopologyClass};

use crate::config::{self, Config, ProjectConfig};
use crate::env;
use crate::locate::{self, Located};
use crate::setup;
use crate::state;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Warn => "warn",
            Status::Fail => "fail",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

pub struct Check {
    pub n: u8,
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
    pub fix: Option<String>,
    /// A stable machine-readable outcome, for a check whose `status` alone
    /// does not say which state it is in (decision 37). Checks 1, 5, 10, 13,
    /// 14, 17 and 18 carry one today; `None` renders as JSON `null` rather than being
    /// omitted, so the key is always present and a consumer never has to
    /// distinguish "absent" from "no code".
    ///
    /// **Never derived from `detail`.** The whole point is that a consumer
    /// does not have to match on a sentence written for a human.
    pub code: Option<&'static str>,
    /// The one filesystem path this check's verdict is *about*, when it
    /// resolved exactly one (decision 39). Check 16 carries the
    /// `study_results/` directory it measured; every other check is `None`,
    /// which renders as JSON `null` for the same reason `code` does.
    ///
    /// Not every path a check mentions — check 16's per-project build-dir
    /// roots are several and stay in `detail`.
    pub path: Option<String>,
    pub login: Option<String>,
}

fn check(n: u8, name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        n,
        name,
        status,
        detail: detail.into(),
        fix: None,
        code: None,
        path: None,
        login: None,
    }
}

fn with_code(mut c: Check, code: &'static str) -> Check {
    c.code = Some(code);
    c
}

fn with_path(mut c: Check, path: &Path) -> Check {
    c.path = Some(path.display().to_string());
    c
}

fn with_fix(mut c: Check, fix: impl Into<String>) -> Check {
    c.fix = Some(fix.into());
    c
}

/// Everything gathered while probing Core, threaded into the checks that
/// need an authenticated call (4, 5, 12) so there is exactly one HTTP round
/// trip to a reachable Core, not three.
struct CoreProbe {
    winner_base_url: Option<String>,
    winner_class: Option<TopologyClass>,
    attempts: Vec<topology::Attempt>,
}

/// `config`'s `[core].base_url`, when it's a literal address rather than
/// `"auto"` — a config predating decision 9, or one that opted back out of
/// discovery. Every real config in the suite uses `"auto"` today, but
/// `doctor` diagnosing a Core other than the one a declared `base_url`
/// actually names would be worse than the extra branch this avoids.
fn declared_base_url(config: Option<&Config>) -> Option<&str> {
    let core = &config?.core;
    if core.is_auto() {
        return None;
    }
    Some(core.base_url.trim_end_matches('/'))
}

async fn probe_topology(config: Option<&Config>, host: Option<&str>, port: u16) -> CoreProbe {
    // `embarch-topology` decisions 2, 3: live, in-process, every
    // call — `doctor` still wants a probe result even for a declared
    // `base_url` (unlike embarch-api's `core_client.rs`, which trusts a
    // declared address outright), so this always passes through the crate's
    // one probing implementation rather than short-circuiting locally.
    let resolved =
        topology::resolve_software_topology(port, host, declared_base_url(config)).await;
    CoreProbe {
        winner_base_url: resolved.winner.as_ref().map(|c| c.base_url.clone()),
        winner_class: resolved.winner.as_ref().map(|c| c.class),
        attempts: resolved.attempts,
    }
}

fn attempts_detail(attempts: &[topology::Attempt]) -> String {
    attempts
        .iter()
        .map(|a| {
            let why = match a.outcome {
                ProbeOutcome::Unreachable => "nothing listening".to_string(),
                ProbeOutcome::NotCore { status } => format!("answered HTTP {status}, but isn't Core"),
                ProbeOutcome::Core { .. } => unreachable!("a hit would have won"),
            };
            format!("{} ({}) — {why}", a.candidate.base_url, a.candidate.class.as_str())
        })
        .collect::<Vec<_>>()
        .join("; ")
}

// ---- check 1: binaries -----------------------------------------------------

fn binary_version(path: &Path) -> Option<String> {
    let output = Command::new(path).arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok().map(|s| s.trim().to_string())
}

/// Compare each component's real `--version` output against a suite
/// manifest's recorded tag, when both a manifest and a real version are
/// available. `None` for a component means "nothing to say" (manifest
/// absent, or that binary's `--version` didn't resolve) rather than a
/// mismatch — check_binaries decides what silence means.
fn manifest_mismatches(m: &crate::manifest::Manifest, c_ver: Option<&str>, a_ver: Option<&str>) -> Vec<String> {
    let mut mismatches = Vec::new();
    // Umbrella can check its own version against the manifest with no
    // subprocess at all — it's this binary's own compiled-in Cargo version.
    let self_ver = format!("embarch {}", env!("CARGO_PKG_VERSION"));
    if !crate::manifest::agrees(&m.components.embarch, &self_ver) {
        mismatches.push(format!("embarch: manifest says {}, this binary is {self_ver}", m.components.embarch));
    }
    if let Some(v) = c_ver {
        if !crate::manifest::agrees(&m.components.embarch_core, v) {
            mismatches.push(format!("embarch-core: manifest says {}, binary says {v}", m.components.embarch_core));
        }
    }
    if let Some(v) = a_ver {
        if !crate::manifest::agrees(&m.components.embarch_api, v) {
            mismatches.push(format!("embarch-api: manifest says {}, binary says {v}", m.components.embarch_api));
        }
    }
    mismatches
}

/// `c_ver`/`a_ver` are each component's `--version` output, resolved **once**
/// in the driver: check 15 wants Core's, and spawning the same binary twice to
/// ask it the same question would let the two checks disagree.
/// Which machine Core belongs to, for the two checks that must not demand a
/// local `embarch-core` where none belongs (decision 38). Only ever consulted
/// when no binary could be located at all, which is what makes the WSL2 arm
/// safe: decision 30's mirrored-networking ambiguity means a `local` winner
/// under WSL2 says "something answered at loopback", not "Core is in the
/// guest" — and a guest-local Core that `setup` installed would have been
/// located on `PATH` before this was asked.
fn core_belongs_to(winner: Option<TopologyClass>, host: Option<&str>, under_wsl2: bool) -> TopologyClass {
    match winner {
        Some(TopologyClass::Remote) => TopologyClass::Remote,
        _ if host.is_some() => TopologyClass::Remote,
        _ if under_wsl2 => TopologyClass::WslHost,
        Some(class) => class,
        None => TopologyClass::Local,
    }
}

/// What to say about *which* `embarch-api` was located, when it was not the
/// one a reader would assume.
///
/// Silent for `PATH` and for an explicit `EMBARCH_API_BIN`, which say
/// themselves. Explicit for decision 42's two new sources, because after it
/// check 1 can locate a binary that is not the installed copy, and checks 8,
/// 10 and 11 are all statements about the copy it picked.
fn api_provenance_note(a: &Located) -> String {
    match a.found_by {
        locate::FoundBy::AgentCliRegistration => {
            let mut note = " Located via the agent CLI's own MCP registration, which is the \
                            embarch-api an agent actually runs."
                .to_string();
            if let Some(installed) = locate::canonical_api_path() {
                if installed.is_file() && installed != a.path {
                    note.push_str(&format!(
                        " A different copy is installed at {} — that is a mixed install, and \
                         checks 8, 10 and 11 are about the registered one.",
                        installed.display()
                    ));
                }
            }
            note
        }
        locate::FoundBy::CanonicalInstall => " Found where `setup` installed it rather than on PATH: \
                                              the suite's env file is sourced from a shell rc, so a \
                                              non-interactive shell cannot run it by name."
            .to_string(),
        _ => String::new(),
    }
}

fn check_binaries(
    core: Option<&Located>,
    api: Option<&Located>,
    c_ver: Option<&str>,
    a_ver: Option<&str>,
    class: TopologyClass,
) -> Check {
    // `c_ver`/`a_ver` are `--version`'s stdout, another program's output —
    // normalised here, at the point this check starts building `detail` from
    // it, so every arm below (the plain display and `manifest_mismatches`'
    // echoed values alike) gets clean text (decision 43).
    let c_ver = c_ver.map(one_line);
    let a_ver = a_ver.map(one_line);
    let c_ver = c_ver.as_deref();
    let a_ver = a_ver.as_deref();
    match (core, api) {
        (Some(c), Some(a)) => {
            let c_display = c_ver.unwrap_or("version unknown");
            let a_display = a_ver.unwrap_or("version unknown");
            let found = format!(
                "embarch-core: {} ({c_display}); embarch-api: {} ({a_display})",
                c.path.display(),
                a.path.display()
            );
            let api_note = api_provenance_note(a);

            let manifest = crate::manifest::find_next_to_me().and_then(|p| crate::manifest::load(&p));
            match manifest {
                None => with_code(
                    check(
                        1,
                        "binaries found",
                        Status::Pass,
                        format!(
                            "{found}. No suite manifest next to this binary — either not installed from a \
                             suite archive (decision 42), or a per-repo/debug build; \
                             version-vs-manifest comparison skipped.{api_note}"
                        ),
                    ),
                    "no-manifest",
                ),
                Some(m) => {
                    // The manifest describes the archive *this* binary came
                    // from. On `wsl-host` that is a Linux archive and Core is a
                    // Windows exe out of a different one, so the manifest has
                    // nothing to say about it and saying it anyway would be a
                    // confident verdict about the wrong artifact (decision 38).
                    let cross_target_core = c.windows_exe_from_wsl2 && !m.target.contains("windows");
                    let compared_core = if cross_target_core { None } else { c_ver };
                    let note = if cross_target_core {
                        format!(
                            " embarch-core is a Windows build and this manifest is the {} one; check 15 \
                             compares it against the running Core instead.",
                            if m.target.is_empty() { "untargeted" } else { &m.target }
                        )
                    } else {
                        String::new()
                    };
                    let mismatches = manifest_mismatches(&m, compared_core, a_ver);
                    if mismatches.is_empty() {
                        with_code(
                            check(
                                1,
                                "binaries found",
                                Status::Pass,
                                format!(
                                    "{found}. Matches suite manifest v{} ({}).{note}{api_note}",
                                    m.suite_version, m.target
                                ),
                            ),
                            if cross_target_core { "manifest-partial" } else { "manifest-match" },
                        )
                    } else {
                        with_code(
                            with_fix(
                                check(
                                    1,
                                    "binaries found",
                                    Status::Warn,
                                    format!(
                                        "{found}. Suite manifest v{} mismatch: {}.{note}{api_note}",
                                        m.suite_version,
                                        mismatches.join("; ")
                                    ),
                                ),
                                "reinstall from a matching suite archive, so all three binaries come from the \
                                 same release",
                            ),
                            "manifest-mismatch",
                        )
                    }
                }
            }
        }
        // Decision 38: on `wsl-host` and `remote` there is no local
        // `embarch-core` to expect, and `setup` already treats its absence as
        // correct. Reporting it as a Fail made the first line of the first live
        // `doctor` run a false red on a healthy machine.
        (None, Some(_)) if class != TopologyClass::Local => with_code(
            with_fix(
                check(
                    1,
                    "binaries found",
                    Status::Warn,
                    format!(
                        "embarch-api: {}; no embarch-core on this machine, which is correct for \
                         topology `{}` — Core's binary lives {}. Checks 14 and 15 cannot ask it \
                         anything, and say so.",
                        api.map(|a| a.path.display().to_string()).unwrap_or_default(),
                        class.as_str(),
                        if class == TopologyClass::Remote {
                            "on the machine running it"
                        } else {
                            "on the Windows side, and its service registration could not be read"
                        },
                    ),
                ),
                "nothing to fix unless checks 14 and 15 are wanted: point EMBARCH_CORE_EXE at the \
                 exe this machine's Core runs (on wsl-host, its /mnt/c path)",
            ),
            "core-not-local",
        ),
        _ => with_code(
            with_fix(
                check(
                    1,
                    "binaries found",
                    Status::Fail,
                    format!(
                        "embarch-core: {}; embarch-api: {}",
                        core.map(|c| c.path.display().to_string()).unwrap_or_else(|| "not found".to_string()),
                        api.map(|a| a.path.display().to_string()).unwrap_or_else(|| "not found".to_string()),
                    ),
                ),
                "download the suite archive and unpack both binaries next to `embarch`, or set \
                 EMBARCH_CORE_EXE / EMBARCH_API_BIN",
            ),
            "not-found",
        ),
    }
}

// ---- check 2: service installed and running --------------------------------

/// `config_host` and `saved_host` arrive separately — never pre-merged —
/// **so the Fail detail can name which one it read.** `setup::infer_class`
/// itself only wants "a host or none", but `config.core.host` is the
/// operator's current word and `saved.host` is `apply_plan`'s sticky
/// leftover from an earlier `setup` run for *any* class (`open.md`); a
/// `Fail` that only ever said "not reachable" sent an operator on a `wsl-host`
/// bench chasing "on another machine" with nothing to tell them the class
/// came from a stale flag, not the bench they're standing at.
///
/// **Deliberately does not fix that staleness.** `saved.host` still feeds
/// `infer_class` exactly as before and nothing here clears it — the verdict
/// and every fix line are unchanged. Naming the evidence is the harmless
/// half; changing what `saved.host` does would be a behaviour change on real
/// machines made on a guess, and `open.md` records that as withheld on
/// purpose.
fn check_service(
    probe: &CoreProbe,
    config_host: Option<&str>,
    saved_host: Option<&str>,
    core: Option<&Located>,
) -> Check {
    if probe.winner_base_url.is_some() {
        return check(
            2,
            "Core service installed, and running",
            Status::Pass,
            "Core answered a probe, so it's running. (Can't tell installed-as-a-service apart from \
             `embarch up --foreground` without side effects — either is fine.)",
        );
    }

    let host = config_host.or(saved_host);
    let class = setup::infer_class(host, core);

    // What let this check conclude `class` — read off the same two inputs
    // `infer_class` was fed, not re-derived from `class` itself, so the
    // sentence names the actual evidence rather than restating the verdict.
    let host_evidence = match (config_host, saved_host) {
        (Some(h), _) => Some(format!("`config.core.host` of `{h}`")),
        (None, Some(h)) => Some(format!(
            "a saved `--host` of `{h}`, recorded by an earlier `setup`"
        )),
        (None, None) => None,
    };
    let detail = match class {
        TopologyClass::Remote => format!(
            "inferred `remote` from {}",
            host_evidence.unwrap_or_else(|| "a host override".to_string())
        ),
        TopologyClass::WslHost => "inferred `wsl-host`: no `--host` override, and embarch-core \
                                    resolved to a Windows binary reached through WSL2"
            .to_string(),
        TopologyClass::Local => "inferred `local`: no `--host` override".to_string(),
    };

    let fix = match (class, core) {
        (TopologyClass::Remote, _) => {
            format!(
                "Core runs on another machine, and registering it is that machine's step. There, \
                 elevated: `embarch install-core <release>` (Windows and Linux), then, since that \
                 binds loopback, {}.",
                setup::rebind_route(embarch_topology::software::recommended_bind_address(class))
            )
        }
        (TopologyClass::WslHost, Some(_)) => format!(
            "Core belongs on the Windows side. Register it with {}, then, since that binds \
             loopback, {}.",
            setup::registration_route(true),
            setup::rebind_route(embarch_topology::software::recommended_bind_address(class))
        ),
        (TopologyClass::Local, Some(c)) => {
            // One space before the parenthesis, not three: the module-wide
            // guard below (`no_check_renders_a_run_of_two_or_more_spaces`)
            // reads any multi-space run as a wrapped literal, and a hand-set
            // gap that has to be spelled out as an exception is worth less
            // than the guard.
            format!(
                "Register it with {} (a plain `install` registers nothing); if already \
                 registered: sudo \"{}\" start",
                setup::registration_route(false),
                c.path.display()
            )
        }
        (_, None) => "embarch-core not found — run `embarch setup` first.".to_string(),
    };
    with_fix(
        check(2, "Core service installed, and running", Status::Fail, detail),
        fix,
    )
}

// ---- check 3: Core reachable ------------------------------------------------

fn check_reachable(probe: &CoreProbe) -> Check {
    match (&probe.winner_base_url, &probe.winner_class) {
        (Some(url), Some(class)) => check(
            3,
            "Core reachable",
            Status::Pass,
            format!("{url} ({})", class.as_str()),
        ),
        _ => with_fix(
            check(
                3,
                "Core reachable",
                Status::Fail,
                format!("nothing answered. Tried: {}", attempts_detail(&probe.attempts)),
            ),
            "start Core (`embarch up`), or pass a host if it's on another machine",
        ),
    }
}

// ---- check 4: token resolves and matches -----------------------------------

/// How long Core gets to answer a call it can serve **without opening a link
/// to a board** — `GET /status` (check 4) and `GET /dev-bench/port`
/// (check 12). Neither is a bare in-memory read: Core enumerates devices for
/// both, `hardware::list_probes` for one and `resolve_dev_bench_port` for the
/// other. What they share is what they do *not* do — no serial link opened,
/// no `hw_lock` taken, nothing waited on from a board.
///
/// **Both calls are now measured under it** [three authenticated GETs each,
/// 2026-09-07, primary `wsl-host` bench, both boards attached and validated]:
/// `/status` 126.5/99.6/100.0 ms, `/dev-bench/port` 5.8/12.5/5.0 ms — the
/// cheapest call in the chain, and the one whose place here used to be an
/// argument from what Core does for it rather than a timing (decision 44).
///
/// Deliberately short. `doctor` runs the whole chain and is already the heavy
/// command (decision 11), and a Core that cannot finish a device scan in half
/// a second is itself a finding. Coincidentally the same value
/// `embarch-topology`'s candidate-probing uses internally, and still a
/// separate constant: that number answers a different question and is free to
/// move without dragging this one.
pub(crate) const DEVICE_SCAN_GET_TIMEOUT: Duration = Duration::from_millis(500);

/// How long Core gets to answer `GET /dev-bench/hello` (checks 11 and 13),
/// which it cannot answer at all until it has **opened the bench's serial
/// link, completed the `Hello`/`HelloAck` handshake, taken the boot log the
/// bench flushes only after that ack (`embarch-core` decision 37), and closed
/// the link again**. A budget sized for a device scan covers none of that,
/// and this call inheriting [`DEVICE_SCAN_GET_TIMEOUT`] is why checks 11 and
/// 13 reported *unavailable* on a bench that was handshaking three times out
/// of three (decision 44, `tasks/umbrella/030`).
///
/// **Measured** [three authenticated GETs, 2026-09-07, primary `wsl-host`
/// bench, both boards attached and validated]: **719.7 / 730.1 / 746.9 ms**,
/// so the handshake costs about 0.73 s and the 500 ms it used to inherit was
/// short by roughly 230 ms — 1.4× under, which is the kind of wrong that reads
/// as an intermittent bench. 10 s stands, now with ~13× headroom rather than
/// by analogy with [`MCP_HANDSHAKE_TIMEOUT`], and still under `embarch-api`'s
/// 15 s `serial_timeout_secs` for a call over the same link. **A budget is
/// spent only by a call that does not answer** — a handshake that completes
/// returns when it completes, so a generous one costs a healthy run nothing.
const LINK_HANDSHAKE_GET_TIMEOUT: Duration = Duration::from_secs(10);

/// Everything `GET /status` answered with, parsed once
/// ([embarch-core/interfaces.md](../embarch-core/interfaces.md)'s `/status`
/// row). Checks 5, 11 and 15 each want a different field off the same body,
/// and there is still exactly one authenticated round trip.
struct AuthedStatus {
    probes: Vec<serde_json::Value>,
    /// `host_type_schema_version`, falling back to the older spelling
    /// `study_designer_schema_version` (the new key wins when a body carries
    /// both) — `HOST_TYPE_SCHEMA_VERSION` as compiled into the Core that
    /// answered. `None` for a Core serving neither, which check 11 reports as
    /// a missing number rather than as agreement.
    host_type_schema_version: Option<u32>,
    /// `core_version` — the answering Core's own crate version
    /// (`embarch-core` decision 13, 2026-09-03). `None` for a Core predating
    /// it. Deliberately **not** one of check 11's schema numbers: check 15
    /// asks a different question with it.
    core_version: Option<String>,
    /// `binary_sha256` — full lowercase-hex SHA-256 of the running Core's own
    /// binary, cached once at Core's first request (`embarch-core` decision
    /// 68, citing 67). `None` for a Core predating the field, or one whose
    /// own self-read failed — either reads as "unknown", never a mismatch
    /// (`embarch-umbrella` decision 56).
    binary_sha256: Option<String>,
}

/// Foreign text on one line: every run of whitespace — a newline included —
/// collapsed to a single space, other control characters dropped.
///
/// Applied at **every** point where this module introduces another program's
/// words into a `detail`, which is where
/// [decision 43](../../embarch-doc/embarch-umbrella/decisions/message-rendering.md)
/// says the normalisation belongs. `tasks/umbrella/031` closed the general
/// case: check 1 — which interpolates `embarch-core --version`'s stdout — was
/// the last unnormalised site, and its stdout half is `tasks/core/015`.
///
/// Collapses whitespace runs to one space, drops control characters, and
/// consumes a whole ANSI CSI escape sequence (`ESC [ … final-byte`) rather
/// than just the leading `ESC` — a bare control-character drop leaves the
/// sequence's body (`2m`, `0m`, `33m`, …) behind as literal text, which is
/// not what decision 43 means by "escapes stripped" (`embarch-umbrella`
/// decision 43, `tasks/umbrella/031`).
fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next(); // consume the '['
            // Consume parameter/intermediate bytes through the final byte
            // (0x40..=0x7E) that ends a CSI sequence. A malformed sequence
            // with no final byte consumes to the end of the string, which is
            // no worse than leaving an unterminated escape behind verbatim.
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        if c.is_whitespace() {
            pending_space = !out.is_empty();
        } else if !c.is_control() {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(c);
        }
    }
    out
}

/// An error and every error below it, one line, outermost first.
///
/// `reqwest::Error`'s `Display` **drops its source**, so the message alone
/// cannot say what went wrong underneath it. That is not a detail: three live
/// runs printed `error sending request for url (…)` and the cause stayed a
/// question afterwards, because that is what both a timed-out request and a
/// refused connection render as (`tasks/umbrella/030`, and the test
/// `reqwests_display_alone_does_not_say_which_failure_it_was` holds it).
fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![e.to_string()];
    let mut source = e.source();
    while let Some(inner) = source {
        parts.push(inner.to_string());
        source = inner.source();
    }
    one_line(&parts.join(": "))
}

/// Which failure it was, in the words a reader can act on.
///
/// **A timed-out request names the budget it exceeded**, because that number
/// is this module's own and is the thing to change; a refused connection
/// names the connection, because nothing here can fix it. Timing out wins
/// where both are set — a connect attempt that ran out the clock is a budget
/// question first, and `is_connect` alone would hide the number.
///
/// Pure, and taking the two predicates rather than the error, so the naming
/// is testable without a live socket for each arm.
fn request_failure_verb(timed_out: bool, could_not_connect: bool, budget: Duration) -> String {
    if timed_out {
        format!("timed out after {} ms", budget.as_millis())
    } else if could_not_connect {
        "could not connect".to_string()
    } else {
        "failed".to_string()
    }
}

/// The one sentence a reader of check 4, 11, 12 or 13 gets when a call to
/// Core did not come back.
///
/// **The chain starts below `reqwest`'s own error, not at it.** That layer
/// renders `error sending request for url (<url>)` and nothing more: the URL
/// is already in this sentence and the verb now says what that layer would
/// not, so repeating it would push the part that carries the diagnosis —
/// `operation timed out`, `tcp connect error: …` — off the end of the line.
/// Where there is no source, the error itself is still printed rather than
/// dropped.
fn describe_request_failure(url: &str, budget: Duration, e: &reqwest::Error) -> String {
    let cause = e.source().map(error_chain).unwrap_or_else(|| one_line(&e.to_string()));
    format!(
        "request to {url} {}: {cause}",
        request_failure_verb(e.is_timeout(), e.is_connect(), budget)
    )
}

/// One authenticated `GET`, under the budget **the caller** chose.
///
/// The budget is a parameter and not a constant read in here, because it is a
/// property of what Core must do before it can answer *that path* — not of
/// the request. Until 2026-09-06 this function set one budget for every
/// caller, and the single call that opens a serial link silently inherited
/// the one sized for a device scan (decision 44). A parameter makes the next
/// call site state which kind of call it is.
///
/// `pub(crate)`: `main.rs`'s `status` command shares this and
/// [`DEVICE_SCAN_GET_TIMEOUT`] rather than opening a second `reqwest` client
/// and a second copy of the failure-describing logic for the same
/// authenticated `GET /status` call (decision 46).
pub(crate) async fn authed_get(base_url: &str, path: &str, token: &str, budget: Duration) -> Result<(u16, String), String> {
    let client = reqwest::Client::new();
    let url = format!("{}{path}", base_url.trim_end_matches('/'));
    let response = client
        .get(&url)
        .bearer_auth(token)
        .timeout(budget)
        .send()
        .await
        .map_err(|e| describe_request_failure(&url, budget, &e))?;
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    Ok((status, body))
}

const CHECK_4_NAME: &str = "token resolves and matches";

/// What check 4's `async` half learned, before any of it is judged. Each
/// variant is exactly one thing the gathering step can come back with — a
/// missing winner, a token-resolution error, or one `GET /status` outcome —
/// so [`judge_token`] can be handed any of them without a network, a Core or
/// a bench (decision 33; same split as [`judge_growth`]/[`check_growth`]).
enum TokenAttempt {
    Unreachable,
    TokenError(String),
    Ok200(String),
    Unauthorized,
    OtherStatus(u16, String),
    RequestFailed(String),
}

/// The pure half of check 4, so every arm is testable without a live Core.
fn judge_token(attempt: TokenAttempt) -> (Check, Option<AuthedStatus>) {
    match attempt {
        TokenAttempt::Unreachable => (
            check(4, CHECK_4_NAME, Status::Warn, "skipped — Core isn't reachable (see check 3)"),
            None,
        ),
        TokenAttempt::TokenError(e) => (
            with_fix(
                check(4, CHECK_4_NAME, Status::Fail, e),
                "see ../../embarch-doc/embarch-token.md",
            ),
            None,
        ),
        TokenAttempt::Ok200(body) => {
            let parsed = serde_json::from_str::<serde_json::Value>(&body).ok();
            let probes = parsed
                .as_ref()
                .and_then(|v| v.get("probes"))
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            let host_type_schema_version = parsed.as_ref().and_then(|v| {
                v.get("host_type_schema_version")
                    .or_else(|| v.get("study_designer_schema_version"))
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u32::try_from(n).ok())
            });
            let core_version = parsed
                .as_ref()
                .and_then(|v| v.get("core_version"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let binary_sha256 = parsed
                .as_ref()
                .and_then(|v| v.get("binary_sha256"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            (
                check(4, CHECK_4_NAME, Status::Pass, "authenticated (200)"),
                Some(AuthedStatus { probes, host_type_schema_version, core_version, binary_sha256 }),
            )
        }
        TokenAttempt::Unauthorized => (
            with_fix(
                check(4, CHECK_4_NAME, Status::Fail, "Core rejected the token (401)"),
                "the resolved token doesn't match Core's. See ../../embarch-doc/embarch-token.md — if \
                 Core was reinstalled its token file changed underneath the old value.",
            ),
            None,
        ),
        TokenAttempt::OtherStatus(status, body) => (
            with_fix(
                check(
                    4,
                    CHECK_4_NAME,
                    Status::Fail,
                    format!("unexpected HTTP {status}: {}", one_line(&body)),
                ),
                "this isn't a token problem — something answered but isn't behaving like Core",
            ),
            None,
        ),
        TokenAttempt::RequestFailed(e) => (
            with_fix(
                check(4, CHECK_4_NAME, Status::Fail, e),
                "Core answered the unauthenticated topology probe but not this request — check for a \
                 flaky connection",
            ),
            None,
        ),
    }
}

async fn check_token(probe: &CoreProbe, config: Option<&Config>) -> (Check, Option<AuthedStatus>) {
    let Some(base_url) = &probe.winner_base_url else {
        return judge_token(TokenAttempt::Unreachable);
    };

    let (token_cfg, token_env) = config
        .map(|c| (c.core.token.clone(), c.core.token_env.clone()))
        .unwrap_or((None, None));

    let token = match embarch_core_client::token_discovery::resolve_token(token_cfg, token_env) {
        Ok(t) => t,
        Err(e) => return judge_token(TokenAttempt::TokenError(format!("{e:#}"))),
    };

    match authed_get(base_url, "/status", &token, DEVICE_SCAN_GET_TIMEOUT).await {
        Ok((200, body)) => judge_token(TokenAttempt::Ok200(body)),
        Ok((401, _)) => judge_token(TokenAttempt::Unauthorized),
        Ok((status, body)) => judge_token(TokenAttempt::OtherStatus(status, body)),
        Err(e) => judge_token(TokenAttempt::RequestFailed(e)),
    }
}

// ---- check 5: probe list ----------------------------------------------------

/// Where a Linux kernel exposes one directory per enumerated USB device, each
/// with a world-readable `idVendor`. **Reading it needs no permission at all**,
/// which is the whole reason this check can see a probe the enumeration could
/// not open (decision 18): sysfs attributes are readable by anyone, while
/// `/dev/bus/usb/...` is the node a udev rule has to grant.
const SYSFS_USB_DEVICES: &str = "/sys/bus/usb/devices";

/// USB vendor IDs, lowercase hex as sysfs writes them, that mean "this is a
/// debug probe" strongly enough to turn a zero-probe warn into a fail.
///
/// **Deliberately not here: `0403` (FTDI).** Several JTAG adapters use it, and
/// so does every third USB-serial cable on the bench — including the outpost
/// link and the dev-bench console. A vendor ID that is a debug probe *some* of
/// the time would make this check fail on a machine with no probe at all,
/// which is worse than the warn it replaces.
const DEBUG_PROBE_VENDOR_IDS: &[(&str, &str)] = &[
    ("1366", "SEGGER — J-Link, including the on-board J-Link on every Nordic DK"),
    ("0d28", "ARM CMSIS-DAP / DAPLink"),
    ("0483", "STMicroelectronics — ST-Link"),
    ("1fc9", "NXP — LPC-Link2"),
    ("03eb", "Microchip/Atmel — EDBG, Atmel-ICE"),
    ("2e8a", "Raspberry Pi — Debug Probe"),
    ("1d50", "OpenMoko-assigned — Black Magic Probe"),
    ("0451", "Texas Instruments — XDS110"),
    ("c251", "Keil — ULINK"),
];

/// One USB device whose vendor ID is on the list above.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UsbProbeHit {
    vendor_id: String,
    /// What `DEBUG_PROBE_VENDOR_IDS` calls that vendor.
    vendor: &'static str,
    /// The kernel's `product` string, when the device published one. Purely
    /// for the message — the verdict never depends on it.
    product: Option<String>,
}

/// What the USB device tree was able to say, which is not the same question as
/// what it holds. **Both "there is no probe" and "nobody could look" end in the
/// same warn today**, and the two have to stay distinguishable in `--json`
/// (decision 37) or a UI cannot tell a clean machine from an unanswerable one.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UsbScan {
    /// Not a Linux host. macOS and Windows do not have this permission model,
    /// so decision 18 leaves their behaviour exactly as it was.
    NotLinux,
    /// Linux, but Core enumerates probes on a *different* machine — `wsl-host`
    /// or `remote`. Scanning this host's USB tree would answer confidently
    /// about the wrong computer, which is check 14's mistake (decision 31)
    /// repeated with a different peripheral.
    CoreElsewhere,
    /// Linux, Core on this machine: every device on the bus whose vendor ID is
    /// a known debug-probe vendor.
    Scanned(Vec<UsbProbeHit>),
}

/// Decides whether the scan can mean anything before running it. `cfg!` rather
/// than `#[cfg]` so the scanner and every branch below compile — and are
/// tested — on all three hosts.
///
/// `class == Local` alone is not enough under WSL2: decision 30 is that
/// mirrored networking makes a Windows-hosted Core answer at loopback exactly
/// like a guest-hosted one, so `class` cannot tell them apart, and scanning
/// this machine's bus on the strength of `class` alone would be a confident
/// verdict about the wrong machine — the mistake decision 18 exists to avoid.
/// What *can* tell them apart is the same evidence checks 1 and 14 already
/// read through `locate_core` (decision 38): a located `embarch-core` that is
/// a native Linux binary, not a Windows exe reached through WSL2 interop, is
/// real evidence Core is on this machine. No located binary at all is the
/// case `core_belongs_to` already treats as "assume the Windows host", for
/// the same reason repeated here: a guest-local Core that `setup` installed
/// would already be on `PATH`.
fn usb_scan_for(class: Option<TopologyClass>, core: Option<&Located>, under_wsl2: bool) -> UsbScan {
    if !cfg!(target_os = "linux") {
        return UsbScan::NotLinux;
    }
    let core_is_this_machine = !under_wsl2 || core.is_some_and(|c| !c.windows_exe_from_wsl2);
    match class {
        Some(TopologyClass::Local) if core_is_this_machine => {
            UsbScan::Scanned(scan_usb_debug_probes(Path::new(SYSFS_USB_DEVICES)))
        }
        _ => UsbScan::CoreElsewhere,
    }
}

/// Reads `<devices>/*/idVendor`. Interface directories (`1-2:1.0`) carry no
/// `idVendor`, so they drop out by failing the read rather than by a name
/// rule; a missing tree reads as an empty bus, never as an error, because a
/// diagnostic that fails to diagnose must not fail the run.
fn scan_usb_debug_probes(devices: &Path) -> Vec<UsbProbeHit> {
    let Ok(entries) = std::fs::read_dir(devices) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let Ok(raw) = std::fs::read_to_string(dir.join("idVendor")) else {
            continue;
        };
        let vendor_id = raw.trim().to_ascii_lowercase();
        let Some((_, vendor)) = DEBUG_PROBE_VENDOR_IDS.iter().find(|(id, _)| *id == vendor_id)
        else {
            continue;
        };
        let product = std::fs::read_to_string(dir.join("product"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        hits.push(UsbProbeHit { vendor_id, vendor, product });
    }
    hits.sort_by(|a, b| (&a.vendor_id, &a.product).cmp(&(&b.vendor_id, &b.product)));
    hits.dedup();
    hits
}

fn describe_hit(hit: &UsbProbeHit) -> String {
    match &hit.product {
        Some(p) => format!("{p} ({}, {})", hit.vendor_id, hit.vendor),
        None => format!("{} ({})", hit.vendor_id, hit.vendor),
    }
}

const CHECK_5_NAME: &str = "at least one debug probe visible";

fn check_probes(authed: Option<&AuthedStatus>, scan: &UsbScan) -> Check {
    let Some(a) = authed else {
        return with_code(
            check(5, CHECK_5_NAME, Status::Warn, "skipped — no authenticated status (see check 4)"),
            "no-status",
        );
    };
    if !a.probes.is_empty() {
        return with_code(
            check(5, CHECK_5_NAME, Status::Pass, format!("{} probe(s)", a.probes.len())),
            "probes-present",
        );
    }
    match scan {
        UsbScan::Scanned(hits) if !hits.is_empty() => {
            let listed = hits.iter().map(describe_hit).collect::<Vec<_>>().join("; ");
            with_code(
                with_fix(
                    check(
                        5,
                        CHECK_5_NAME,
                        Status::Fail,
                        format!(
                            "Core enumerated no probes, but this machine's USB bus holds {}. \
                             Attached and not permitted, not unplugged.",
                            listed
                        ),
                    ),
                    "the current user can't open the probe's USB node. Install debug-probe udev \
                     rules into /etc/udev/rules.d/ (probe-rs ships 69-probe-rs.rules), then \
                     `sudo udevadm control --reload && sudo udevadm trigger`, and unplug and \
                     re-plug the probe. Nothing here can grant that permission for you.",
                ),
                "probe-not-permitted",
            )
        }
        UsbScan::Scanned(_) => with_code(
            check(
                5,
                CHECK_5_NAME,
                Status::Warn,
                "no probes reported, and no known debug-probe vendor ID on this machine's USB bus \
                 either — genuinely nothing plugged in",
            ),
            "no-probe-found",
        ),
        UsbScan::NotLinux => with_code(
            check(5, CHECK_5_NAME, Status::Warn, "no probes reported — fine if none is plugged in right now"),
            "no-probe-unchecked",
        ),
        UsbScan::CoreElsewhere => with_code(
            check(
                5,
                CHECK_5_NAME,
                Status::Warn,
                "no probes reported — fine if none is plugged in right now. Core enumerates on \
                 another machine, so this host's USB bus can't tell attached-but-not-permitted \
                 apart from unplugged.",
            ),
            "no-probe-unchecked",
        ),
    }
}

// ---- check 6: config loads, source_path exists -----------------------------

/// What the located `embarch-api` said about the config file itself, asked
/// the same way check 8 asks about targets (`list-projects` triggers the
/// same `Config::load_from_path` -> `validate()` every real subcommand
/// does, per `embarch-api/src/main.rs`'s `async_main`).
#[derive(Debug, PartialEq, Eq)]
enum LoaderVerdict {
    /// The real loader accepted this file outright.
    Ok,
    /// It answered, and its answer is refusal — `embarch-api`'s own error
    /// text, naming the exact field or invariant this config trips.
    Rejected(String),
    /// No verdict could be obtained. Never a verdict about the config file
    /// itself.
    Unanswerable(String),
}

/// Parse one `embarch-api --config <path> --json list-projects` run. Split
/// out for the same reason `api_targets_from_output` is: testable with no
/// `embarch-api` on the machine.
fn api_config_verdict_from_output(exit_code: Option<i32>, stdout: &str) -> LoaderVerdict {
    if exit_code == Some(2) {
        return LoaderVerdict::Unanswerable(
            "the located embarch-api rejected `list-projects` (clap exited 2)".to_string(),
        );
    }
    let parsed = match serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        Ok(v) => v,
        Err(e) => {
            return LoaderVerdict::Unanswerable(format!(
                "`embarch-api --json list-projects` printed no JSON object ({e})"
            ))
        }
    };
    match parsed.get("success").and_then(serde_json::Value::as_bool) {
        Some(true) => LoaderVerdict::Ok,
        Some(false) => {
            let why = parsed
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("no reason given");
            LoaderVerdict::Rejected(why.to_string())
        }
        None => LoaderVerdict::Unanswerable(
            "`embarch-api --json list-projects` answered without a `success` field".to_string(),
        ),
    }
}

/// Ask the **located** `embarch-api` whether it would even start on this
/// config — the same shell-out check 8 already does one function away
/// (`api_target_answer`), for the same reason: there is a real loader one
/// process away, and this crate's own permissive mirror (below) cannot
/// answer for it (decision 16, `doctor-chain.md` check 6's row).
fn api_config_verdict(api: Option<&Located>, config_path: &Path) -> LoaderVerdict {
    let Some(api) = api else {
        return LoaderVerdict::Unanswerable("embarch-api not located (see check 1)".to_string());
    };
    let out = Command::new(&api.path)
        .arg("--config")
        .arg(config_path)
        .args(["--json", "list-projects"])
        .output();
    match out {
        Ok(o) => api_config_verdict_from_output(o.status.code(), &String::from_utf8_lossy(&o.stdout)),
        Err(e) => {
            LoaderVerdict::Unanswerable(format!("couldn't run `{} list-projects`: {e}", api.path.display()))
        }
    }
}

fn check_config(config_path: Option<&Path>, api: Option<&Located>) -> (Check, Option<Config>) {
    let Some(path) = config_path else {
        return (
            with_fix(
                check(6, "embarch-api config loads", Status::Fail, "no embarch/embarch.toml found"),
                "run `embarch init` from inside the firmware repo",
            ),
            None,
        );
    };

    // The permissive local mirror (this file's header explains why it's
    // permissive: `doctor`'s job is to report what's wrong, not fail fast on
    // the first bad field). Parsed regardless of the real loader's verdict
    // below, so checks 7-9 still get project data on a config the real
    // loader would refuse for a reason none of them read (`flash_format`,
    // retired fields, `.validate()`'s cross-field rules), and so a Fail
    // below can say *which* field looks wrong, not just that one exists —
    // decision 16's actual requirement.
    let local = Config::load_from_path(path);

    match api_config_verdict(api, path) {
        LoaderVerdict::Ok => match local {
            Ok(config) => (
                check(
                    6,
                    "embarch-api config loads",
                    Status::Pass,
                    format!(
                        "{} — embarch-api itself accepts this file ({} project(s))",
                        path.display(),
                        config.projects.len()
                    ),
                ),
                Some(config),
            ),
            // embarch-api's own loader is a superset of what this crate's
            // mirror can parse (e.g. a project field this mirror doesn't
            // declare at all), so a mirror parse failure here is a fact
            // about the mirror, not about the config — reported as a Warn,
            // never a Fail, since the loader whose title this check names
            // already said yes.
            Err(e) => (
                check(
                    6,
                    "embarch-api config loads",
                    Status::Warn,
                    format!(
                        "embarch-api accepts {} but this doctor's own reader could not parse it \
                         ({e:#}) — checks 7-9 have no project data this run",
                        path.display()
                    ),
                ),
                None,
            ),
        },
        LoaderVerdict::Rejected(why) => {
            let detail = match &local {
                Ok(_) => why,
                Err(e) => format!("{why} (this doctor's own reader also failed to parse it: {e:#})"),
            };
            (
                with_fix(
                    check(
                        6,
                        "embarch-api config loads",
                        Status::Fail,
                        format!("embarch-api refuses {}: {detail}", path.display()),
                    ),
                    "fix embarch/embarch.toml for the reason embarch-api gave above",
                ),
                local.ok(),
            )
        }
        LoaderVerdict::Unanswerable(why) => match local {
            Ok(config) => {
                let missing: Vec<&str> = config
                    .projects
                    .iter()
                    .filter(|p| !p.source_path.exists())
                    .map(|p| p.name.as_str())
                    .collect();
                let base = format!(
                    "couldn't ask embarch-api directly ({why}) — falling back to a permissive \
                     local read of {}",
                    path.display()
                );
                if missing.is_empty() {
                    (
                        check(
                            6,
                            "embarch-api config loads",
                            Status::Warn,
                            format!("{base}: parses, {} project(s), every source_path exists", config.projects.len()),
                        ),
                        Some(config),
                    )
                } else {
                    (
                        with_fix(
                            check(
                                6,
                                "embarch-api config loads",
                                Status::Warn,
                                format!("{base}: source_path missing for: {}", missing.join(", ")),
                            ),
                            "fix `source_path` in embarch/embarch.toml for the project(s) listed",
                        ),
                        Some(config),
                    )
                }
            }
            Err(e) => (
                check(
                    6,
                    "embarch-api config loads",
                    Status::Fail,
                    format!("couldn't ask embarch-api directly ({why}), and this doctor's own permissive reader also failed: {e:#}"),
                ),
                None,
            ),
        },
    }
}

// ---- check 7: build_command[0] resolves ------------------------------------

fn is_executable(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolve `program` the way a shell would: as a path (if it looks like one)
/// relative to `cwd`, otherwise by searching `PATH`.
fn resolve_program(program: &str, cwd: &Path) -> Option<PathBuf> {
    let looks_like_path = program.contains('/') || program.contains('\\') || program.contains(':');
    if looks_like_path {
        let candidate = if Path::new(program).is_absolute() {
            PathBuf::from(program)
        } else {
            cwd.join(program)
        };
        return is_executable(&candidate).then_some(candidate);
    }

    let path_var = std::env::var("PATH").ok()?;
    locate::path_dirs(&path_var, cfg!(windows))
        .into_iter()
        .map(|dir| dir.join(program))
        .find(|c| is_executable(c))
}

fn check_build_commands(projects: &[ProjectConfig]) -> Check {
    if projects.is_empty() {
        return check(7, "build_command[0] resolves to an executable", Status::Warn, "no projects configured");
    }

    let mut unresolved = Vec::new();
    for p in projects {
        if p.is_zephyr_west() {
            // decision 17: a zephyr-west project has no
            // build_command at all — west_binary is the equivalent
            // executable-on-PATH preflight.
            let Some(west) = p.west_binary.as_ref().and_then(|w| w.to_str()) else {
                unresolved.push(format!("{}: west_binary is not set", p.name));
                continue;
            };
            if resolve_program(west, &p.source_path).is_none() {
                unresolved.push(format!("{}: west_binary `{west}` not found on PATH or at that path", p.name));
            }
            continue;
        }
        let Some(program) = p.build_command.as_ref().and_then(|c| c.first()) else {
            unresolved.push(format!("{}: build_command is empty", p.name));
            continue;
        };
        if resolve_program(program, &p.build_dir()).is_none() {
            unresolved.push(format!("{}: `{program}` not found on PATH or at that path", p.name));
        }
    }

    if unresolved.is_empty() {
        check(7, "build_command[0] resolves to an executable", Status::Pass, format!("{} project(s) checked", projects.len()))
    } else {
        with_fix(
            check(7, "build_command[0] resolves to an executable", Status::Fail, unresolved.join("; ")),
            "install the missing tool, or fix build_command/west_binary in embarch/embarch.toml",
        )
    }
}

// ---- check 8: chip placeholder / live target discovery -----------------------

const CHIP_PLACEHOLDER: &str = "CHANGE-ME";

const CHECK8_NAME: &str = "chip resolvable (static: not a placeholder; zephyr-west: a real target exists)";

/// What the located `embarch-api` said when asked to list a project's
/// targets. Three outcomes, not two, because "the repo has no valid target"
/// and "nobody could be asked" are different facts and only the first is a
/// verdict about the machine being diagnosed.
#[derive(Debug, PartialEq, Eq)]
enum TargetAnswer {
    /// It answered, with this many file-backing-validated targets.
    Count(usize),
    /// It answered, and its answer is that the project cannot be scanned —
    /// `embarch-api`'s own error text, which is more specific than anything
    /// this crate could say about someone else's repo layout.
    Rejected(String),
    /// The number could not be obtained at all. A warn naming why, never a
    /// pass ([`doctor-chain.md`'s rule for the whole chain](../../embarch-doc/embarch-umbrella/interfaces/doctor-chain.md)).
    Unanswerable(String),
}

/// Parse one `embarch-api --config <path> --json list-targets <project>` run.
///
/// Split out from the spawn for the same reason check 11's
/// `api_host_from_output` is: the interesting behaviour is the decoding of
/// somebody else's exit code and stdout, and that is testable with no
/// `embarch-api` on the machine.
///
/// `--json` puts the result on **stdout** whether it succeeded or not
/// (`embarch-api`'s `finish`/`error_result`), exiting 1 on failure, so a
/// non-zero exit with a parseable object is still an answer.
fn api_targets_from_output(exit_code: Option<i32>, stdout: &str) -> TargetAnswer {
    if exit_code == Some(2) {
        return TargetAnswer::Unanswerable(
            "the located embarch-api rejected `list-targets` (clap exited 2)".to_string(),
        );
    }
    let parsed = match serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        Ok(v) => v,
        Err(e) => {
            return TargetAnswer::Unanswerable(format!(
                "`embarch-api --json list-targets` printed no JSON object ({e})"
            ))
        }
    };
    if parsed.get("success").and_then(serde_json::Value::as_bool) == Some(false) {
        let why = parsed
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("no reason given");
        return TargetAnswer::Rejected(why.to_string());
    }
    match parsed.get("targets").and_then(serde_json::Value::as_array) {
        Some(targets) => TargetAnswer::Count(targets.len()),
        None => TargetAnswer::Unanswerable(
            "`embarch-api --json list-targets` answered without a `targets` array".to_string(),
        ),
    }
}

/// Ask the **located** `embarch-api` how many real targets a zephyr-west
/// project has.
///
/// Decision 17's amendment, built 2026-09-05. Unlike topology detection or
/// token reading — copied into this crate because they must work *before*
/// there is anything to ask — this runs after `init`, against a config that
/// exists, so there is a real scanner one process away and no reason to
/// keep a second, coarser one here. It needs no Core: `list_targets` is a
/// filesystem scan plus the project's own config.
fn api_target_answer(
    api: Option<&Located>,
    config_path: Option<&Path>,
    project: &str,
) -> TargetAnswer {
    let Some(api) = api else {
        return TargetAnswer::Unanswerable("embarch-api not located (see check 1)".to_string());
    };
    let Some(config_path) = config_path else {
        return TargetAnswer::Unanswerable("no embarch-api config found (see check 6)".to_string());
    };
    // `--config` and `--json` are top-level flags on `embarch-api`'s parser
    // and neither is `global`, so both go **before** the subcommand or clap
    // exits 2 — the same ordering trap check 11 documents.
    let out = Command::new(&api.path)
        .arg("--config")
        .arg(config_path)
        .args(["--json", "list-targets", project])
        .output();
    match out {
        Ok(o) => api_targets_from_output(o.status.code(), &String::from_utf8_lossy(&o.stdout)),
        Err(e) => TargetAnswer::Unanswerable(format!(
            "couldn't run `{} list-targets`: {e}",
            api.path.display()
        )),
    }
}

/// For a `discovery = "static"` project: `chip` isn't still `init`'s
/// placeholder. For a `discovery = "zephyr-west"` project (decision
/// 17): there's nowhere for a placeholder to live at all — `chip`
/// is resolved per call — so this checks the thing that actually matters
/// instead, that at least one real target exists, by asking `embarch-api`'s
/// own listing rather than approximating it here.
fn check_chip(projects: &[ProjectConfig], config_path: Option<&Path>, api: Option<&Located>) -> Check {
    if projects.is_empty() {
        return check(8, CHECK8_NAME, Status::Warn, "no projects configured");
    }

    let mut problems = Vec::new();
    let mut unanswered = Vec::new();
    for p in projects {
        if p.is_zephyr_west() {
            match api_target_answer(api, config_path, &p.name) {
                TargetAnswer::Count(0) => problems.push(format!(
                    "{}: embarch-api list-targets found no valid target under boards/ + app/",
                    p.name
                )),
                TargetAnswer::Count(_) => {}
                TargetAnswer::Rejected(why) => {
                    problems.push(format!("{}: embarch-api could not list targets — {why}", p.name))
                }
                TargetAnswer::Unanswerable(why) => unanswered.push(format!("{}: {why}", p.name)),
            }
        } else if p.chip.as_deref() == Some(CHIP_PLACEHOLDER) {
            problems.push(format!("{}: chip still CHANGE-ME", p.name));
        }
    }

    if !problems.is_empty() {
        return with_fix(
            check(8, CHECK8_NAME, Status::Fail, problems.join("; ")),
            "static: run `embarch-core chip-list <soc-substring>`, then set \
             `chip` in embarch/embarch.toml. zephyr-west: run `embarch-api list-targets <project>` and \
             fix what it reports — boards/*/*.yml and app/*/CMakeLists.txt must declare at least one \
             real, file-backed target.",
        );
    }
    if !unanswered.is_empty() {
        return with_fix(
            check(8, CHECK8_NAME, Status::Warn, unanswered.join("; ")),
            "this check asks the located embarch-api rather than guessing — fix checks 1 and 6 first, \
             then re-run `embarch doctor`.",
        );
    }
    check(8, CHECK8_NAME, Status::Pass, format!("{} project(s) checked", projects.len()))
}

// ---- check 9: artifact_path resolvable -------------------------------------

const CHECK9_NAME: &str = "artifact_path resolvable";

/// Check 9 was `artifact_path` **and** its Windows-visible `artifact_path_for_core`
/// twin: it reverse-translated the UNC form and compared canonicalized paths.
/// That half is gone — `embarch-api` retired `artifact_path_for_core` (its
/// decision 15) and this repo stopped scaffolding it (suite task 038), so
/// there is nothing left to compare against and a check that still asked
/// would be diagnosing a field nothing writes.
///
/// **The number is kept and the check re-scoped, not retired.** Check numbers
/// are cited from `interfaces/doctor-chain.md` and from operator-facing text;
/// a retired-in-place 9 with a renumbered 10..n behind it would invalidate
/// every one of those citations to save nothing. What remains is the half
/// that was always doing the work on its own: **`artifact_path` names a file
/// that exists.**
fn check_artifact_paths(projects: &[ProjectConfig]) -> Check {
    if projects.is_empty() {
        return check(9, CHECK9_NAME, Status::Warn, "no projects configured");
    }

    let mut notes = Vec::new();
    let mut worst = Status::Pass;

    for p in projects {
        if p.is_zephyr_west() {
            // decision 17: `artifact_path` is resolved live, per call, from
            // the build dir `embarch-api` picks — nothing is stored here to
            // resolve ahead of time.
            notes.push(format!("{}: ok — resolved per call, nothing stored to check ahead of time", p.name));
            continue;
        }

        let Some(resolved) = config::artifact_path_under_build_dir(p) else {
            notes.push(format!("{}: no artifact_path configured", p.name));
            worst = Status::Fail;
            continue;
        };
        if !resolved.exists() {
            notes.push(format!("{}: no artifact at {} yet (build it first)", p.name, resolved.display()));
            if worst == Status::Pass {
                worst = Status::Warn;
            }
            continue;
        }
        notes.push(format!("{}: ok — {}", p.name, resolved.display()));
    }

    check(9, CHECK9_NAME, worst, notes.join("; "))
}

// ---- check 10: the MCP server is registered *and* answers --------------------

const MCP_SERVER_NAME: &str = crate::claude_cli::MCP_SERVER_NAME;
const LEGACY_MCP_SERVER_NAME: &str = crate::claude_cli::LEGACY_MCP_SERVER_NAME;

/// How long the registered command gets to come up and answer one
/// `initialize`. Short on purpose: `doctor` is already the heavy command
/// (decision 11), and a server that needs longer than this to say hello is a
/// finding rather than a slow success. Measured against nothing — this is an
/// assumed budget, and the timeout outcome is reported distinctly (decision
/// 23) precisely so a wrong budget shows up as itself instead of as a failure.
const MCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The MCP protocol revision this handshake asks for. A server that speaks a
/// different one is expected to answer with the revision it does speak rather
/// than to error, so this number being stale is not by itself a failure —
/// what the check reads is whether a well-formed `result` came back at all.
const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// Cap on captured stderr, so a server that fails by printing forever cannot
/// grow `doctor`'s output without bound.
const MCP_STDERR_CAP: usize = 2000;

/// What the agent CLI's own config said, in the four shapes that lead to
/// different verdicts. Separated from the verdict so the lookup is testable
/// against a fabricated config rather than against whatever this machine
/// happens to have registered.
#[derive(Debug, PartialEq, Eq)]
enum McpRegistration {
    /// No readable agent-CLI config on this machine. Not a fault: `doctor`
    /// runs on machines that never registered anything.
    NoCli { why: String },
    /// There is a config, and nothing of ours is registered for this
    /// directory or for this user.
    NotRegistered { looked_in: String },
    /// Registered, and the entry named a command this check can spawn.
    Registered {
        /// The name it is registered under.
        name: String,
        scope: &'static str,
        command: String,
        args: Vec<String>,
        /// The entry's own `env`, applied over `doctor`'s environment on the
        /// spawn — the half of decision 23's stated gap that reading the
        /// config structurally closed.
        env: Vec<(String, String)>,
    },
    /// Registered, and there is nothing here to spawn: an entry with no
    /// `command`, or a remote-transport (`http`/`sse`) registration this check
    /// has no way to start. **Its own verdict, not a pass** — this check's
    /// whole reason for existing is that a registration entry proves nothing,
    /// so falling back to "well, it's registered" would be the bug decision 23
    /// was written against.
    UnreadableEntry { name: String, why: String },
}

/// What one spawn of the registered command did. Three outcomes, kept apart
/// all the way into `--json` (decision 23, decision 37).
#[derive(Debug, PartialEq, Eq)]
enum HandshakeOutcome {
    /// A JSON-RPC `result` came back for our `initialize`. The string is
    /// whatever the server called itself, when it said.
    Answered(String),
    /// It never started, exited first, or answered an `error`.
    Failed(String),
    /// It started and said nothing in time.
    TimedOut,
}

/// The binary a registration must name for this check to claim it, whatever
/// key it is filed under. **The name is the weak half of the identity and the
/// command is the strong half** (decision 40).
const MCP_SERVER_BINARY: &str = "embarch-api";

fn entry_command(entry: &serde_json::Value) -> Option<&str> {
    entry.get("command")?.as_str().filter(|c| !c.is_empty())
}

fn names_our_binary(entry: &serde_json::Value) -> bool {
    entry_command(entry)
        .and_then(|c| Path::new(c).file_stem().map(|s| s == MCP_SERVER_BINARY))
        .unwrap_or(false)
}

fn string_list(entry: &serde_json::Value, key: &str) -> Vec<String> {
    entry
        .get(key)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Find our registration in an already-parsed `.claude.json`: local scope for
/// `cwd` first, then user scope.
///
/// **Three ways for an entry to be ours, in that order** (decision 40): the
/// canonical name, then any entry whose `command` is an `embarch-api` binary,
/// then the name the reference machine happens to use. The middle one is why a
/// server registered under a nickname no longer reads as *not registered*.
///
/// Pure over the parsed value so the whole lookup is testable on a machine
/// that has no `.claude.json` at all.
fn find_registration(config: &serde_json::Value, cwd: &Path) -> McpRegistration {
    let cwd = cwd.to_string_lossy().into_owned();
    let scopes: [(&'static str, Option<&serde_json::Value>); 2] = [
        (
            "local",
            config.get("projects").and_then(|p| p.get(&cwd)).and_then(|p| p.get("mcpServers")),
        ),
        ("user", config.get("mcpServers")),
    ];

    for (scope, servers) in scopes {
        let Some(servers) = servers.and_then(|s| s.as_object()) else { continue };
        let pick = servers
            .iter()
            .find(|(k, _)| k.as_str() == MCP_SERVER_NAME)
            .or_else(|| servers.iter().find(|(_, v)| names_our_binary(v)))
            .or_else(|| servers.iter().find(|(k, _)| k.as_str() == LEGACY_MCP_SERVER_NAME));
        let Some((name, entry)) = pick else { continue };

        return match entry_command(entry) {
            Some(command) => McpRegistration::Registered {
                name: name.clone(),
                scope,
                command: command.to_string(),
                args: string_list(entry, "args"),
                env: entry
                    .get("env")
                    .and_then(|e| e.as_object())
                    .map(|e| {
                        e.iter().filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string()))).collect()
                    })
                    .unwrap_or_default(),
            },
            None => McpRegistration::UnreadableEntry {
                name: name.clone(),
                why: match entry.get("type").and_then(|t| t.as_str()) {
                    // Shares `unreadable-entry`'s code rather than taking a new
                    // one: `init` only ever writes stdio, so this is a
                    // defensive branch, and both states are the same
                    // actionable thing — nothing here to spawn.
                    Some(t) if t != "stdio" => format!("it is registered over `{t}`, which this check cannot spawn"),
                    _ => "the entry names no command".to_string(),
                },
            },
        };
    }

    McpRegistration::NotRegistered { looked_in: cwd }
}

fn mcp_registration(cwd: &Path) -> McpRegistration {
    mcp_registration_in(&crate::claude_cli::config_json_paths(), cwd)
}

fn mcp_registration_in(paths: &[PathBuf], cwd: &Path) -> McpRegistration {
    match crate::claude_cli::read_first(paths) {
        Ok((_, v)) => find_registration(&v, cwd),
        Err(why) => McpRegistration::NoCli { why },
    }
}

/// Spawn `command` and complete one JSON-RPC `initialize` round trip over its
/// stdio, giving up after `timeout`.
///
/// **A hand-rolled one-shot exchange, deliberately not an MCP client**
/// (decision 23): one request, one matching response, no session kept. The
/// process is killed either way — this check starts a server it has no
/// intention of using.
fn mcp_initialize(
    command: &str,
    args: &[String],
    env: &[(String, String)],
    timeout: Duration,
) -> HandshakeOutcome {
    let mut child = match Command::new(command)
        .args(args)
        // The registered `env`, over `doctor`'s own — the same shape the agent
        // CLI spawns with. It is the whole environment gap decision 23 could
        // close: the *rest* of the environment is still doctor's, which is
        // decision 40's stated residue.
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return HandshakeOutcome::Failed(format!("couldn't start `{command}`: {e}")),
    };

    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "embarch-doctor", "version": env!("CARGO_PKG_VERSION") },
        },
    })
    .to_string();

    let mut stdin = child.stdin.take().expect("stdin piped");
    let stdout = child.stdout.take().expect("stdout piped");
    let mut stderr = child.stderr.take().expect("stderr piped");

    // Drained on its own thread rather than read at the end: a server that
    // fails by logging can fill the pipe buffer and block on the write, which
    // would turn every noisy failure into a timeout.
    let (err_tx, err_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf.truncate(MCP_STDERR_CAP);
        let _ = err_tx.send(String::from_utf8_lossy(&buf).trim().to_string());
    });

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        // `stdin` is moved in and held until this thread ends, so the server
        // does not see EOF — an MCP server reads stdin for the life of the
        // session, and closing it is a shutdown signal, not a flush.
        //
        // **A broken pipe here is not the finding.** A server that dies on its
        // own arguments is gone before this write lands, and reporting
        // "couldn't write to its stdin" would name the symptom while the
        // reason — its own stderr, and the fact that it exited — is one line
        // away. So EPIPE falls through into the read loop, which sees EOF and
        // reports the exit. It also made this racy: whether the write beat the
        // exit decided which of two messages came out.
        if let Err(e) = writeln!(stdin, "{request}").and_then(|()| stdin.flush()) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                let _ = tx.send(HandshakeOutcome::Failed(format!("couldn't write to its stdin: {e}")));
                return;
            }
        }

        let mut saw_output = false;
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            saw_output = true;
            // Anything that is not our answer — a log line, a notification,
            // a banner — is skipped rather than read as a failure.
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
            if v.get("id").and_then(|i| i.as_u64()) != Some(1) {
                continue;
            }
            let outcome = if let Some(result) = v.get("result") {
                let name = result
                    .get("serverInfo")
                    .and_then(|s| s.get("name"))
                    .and_then(|n| n.as_str())
                    .unwrap_or("no serverInfo");
                HandshakeOutcome::Answered(name.to_string())
            } else if let Some(err) = v.get("error") {
                HandshakeOutcome::Failed(format!("it answered a JSON-RPC error: {err}"))
            } else {
                HandshakeOutcome::Failed("it answered without a result or an error".to_string())
            };
            let _ = tx.send(outcome);
            return;
        }

        let _ = tx.send(HandshakeOutcome::Failed(if saw_output {
            "it exited without answering initialize".to_string()
        } else {
            "it exited without saying anything".to_string()
        }));
    });

    let outcome = rx.recv_timeout(timeout);
    // Killed either way: on success there is a live server we do not want, and
    // on a timeout killing it is also what unblocks the reader thread on EOF.
    let _ = child.kill();
    let _ = child.wait();

    match outcome {
        Ok(HandshakeOutcome::Failed(why)) => {
            let stderr = err_rx.recv_timeout(Duration::from_millis(500)).unwrap_or_default();
            HandshakeOutcome::Failed(if stderr.is_empty() {
                why
            } else {
                format!("{why} — stderr: {}", stderr.replace('\n', " / "))
            })
        }
        Ok(other) => other,
        Err(_) => HandshakeOutcome::TimedOut,
    }
}

/// The verdict, split out from both the config read and the spawn so the
/// mapping is testable on its own.
fn judge_mcp(reg: &McpRegistration, handshake: Option<&HandshakeOutcome>, register_fix: &str) -> Check {
    const NAME: &str = "MCP server registered and answering";

    match (reg, handshake) {
        (McpRegistration::NoCli { why }, _) => with_code(
            with_fix(
                check(10, NAME, Status::Warn, format!("no agent-CLI config to read — {why}")),
                register_fix.to_string(),
            ),
            "no-cli",
        ),
        (McpRegistration::NotRegistered { looked_in }, _) => with_code(
            with_fix(
                check(10, NAME, Status::Fail, format!("nothing registered for {looked_in}, under any name")),
                register_fix.to_string(),
            ),
            "not-registered",
        ),
        (McpRegistration::UnreadableEntry { name, why }, _) => with_code(
            with_fix(
                check(10, NAME, Status::Warn, format!("registered as `{name}`, but {why} — can't handshake")),
                format!("re-register it as a stdio server naming the binary: {register_fix}"),
            ),
            "unreadable-entry",
        ),
        (McpRegistration::Registered { name, scope, command, args, .. }, outcome) => {
            let line = || {
                std::iter::once(command.clone())
                    .chain(args.iter().cloned())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let as_ = format!("registered as `{name}` ({scope} scope)");
            match outcome {
                // Only reachable if a caller forgets to run the handshake;
                // reported as itself rather than defaulting to a pass.
                None => with_code(
                    check(10, NAME, Status::Warn, format!("{as_}; handshake not attempted")),
                    "no-handshake",
                ),
                Some(HandshakeOutcome::Answered(server)) => with_code(
                    check(10, NAME, Status::Pass, format!("{as_}, and it answered initialize ({server})")),
                    "handshake-ok",
                ),
                Some(HandshakeOutcome::Failed(why)) => with_code(
                    with_fix(
                        check(10, NAME, Status::Fail, format!("{as_}, but the handshake failed — {why}")),
                        format!(
                            "the registration exists and the command behind it is broken, so re-adding it fixes \
                             nothing on its own. Run `{}` by hand to see why; if the binary moved, re-register: {register_fix}",
                            line()
                        ),
                    ),
                    "handshake-failed",
                ),
                Some(HandshakeOutcome::TimedOut) => with_code(
                    with_fix(
                        check(
                            10,
                            NAME,
                            Status::Fail,
                            format!("{as_}, but it answered nothing within {}s", MCP_HANDSHAKE_TIMEOUT.as_secs()),
                        ),
                        format!(
                            "run `{}` by hand and send it an initialize — it started, so this is the server \
                             hanging rather than a missing registration",
                            line()
                        ),
                    ),
                    "handshake-timeout",
                ),
            }
        }
    }
}

/// The registration for `doctor`'s own working directory.
///
/// Local scope is keyed by absolute working directory, so a registration is
/// about *where doctor is run from* — the same directory the agent CLI would
/// resolve it in. An unreadable cwd is reported as its own reason rather than
/// silently searching the wrong key.
///
/// **Read once, in the driver** (decision 42): check 10 spawns what this
/// names and check 1 now *locates* what this names, and two reads of the same
/// file could disagree about which binary the run is talking about.
fn mcp_registration_for_cwd() -> McpRegistration {
    match std::env::current_dir() {
        Ok(cwd) => mcp_registration(&cwd),
        Err(e) => McpRegistration::NoCli { why: format!("could not read the working directory ({e})") },
    }
}

/// The `embarch-api` path a registration names, for `locate_api` — `None` for
/// every other state, all of which mean the same thing to it: no reading on
/// offer, fall through to the guesses.
fn registered_api_command(reg: &McpRegistration) -> Option<PathBuf> {
    match reg {
        McpRegistration::Registered { command, .. } => Some(PathBuf::from(command)),
        _ => None,
    }
}

fn check_mcp(config_path: Option<&Path>, api: Option<&Located>, reg: &McpRegistration) -> Check {
    let register_fix = crate::claude_cli::add_user_command(
        &api.map(|a| a.path.display().to_string()).unwrap_or_else(|| "<path to embarch-api>".to_string()),
    );

    if let McpRegistration::Registered { name, scope, args, .. } = reg {
        if config_path.is_none() && !args.iter().any(|a| a == "--config") {
            return judge_no_repo_here(name, scope);
        }
    }
    let handshake = match reg {
        McpRegistration::Registered { command, args, env, .. } => {
            Some(mcp_initialize(command, args, env, MCP_HANDSHAKE_TIMEOUT))
        }
        _ => None,
    };
    judge_mcp(reg, handshake.as_ref(), &register_fix)
}

fn judge_no_repo_here(name: &str, scope: &str) -> Check {
    with_code(
        with_fix(
            check(
                10,
                "MCP server registered and answering",
                Status::Warn,
                format!(
                    "registered as `{name}` ({scope} scope) with no --config: it reads the embarch/embarch.toml at or above the session's folder, and there is none above this one, so the handshake was not attempted"
                ),
            ),
            "run `embarch doctor` from inside a firmware repo that has embarch/embarch.toml to test the handshake".to_string(),
        ),
        "no-repo-here",
    )
}

// ---- /dev-bench/hello, fetched once for checks 11 and 13 --------------------

/// What `/dev-bench/hello` answered
/// ([embarch-core/interfaces.md](../embarch-core/interfaces.md)), parsed once.
///
/// **Fetched in the driver rather than by each check that wants it**, because
/// this endpoint is not a read: it opens the serial link to the bench long
/// enough to handshake and closes it again, and Core guards it with a `409`
/// against an in-flight study. Two checks asking separately would be two link
/// opens for one answer.
///
/// **And it is fetched under [`LINK_HANDSHAKE_GET_TIMEOUT`], not the budget
/// the reads use** — the same fact about this call, applied to how long it is
/// waited for (decision 44).
struct HelloAck {
    /// `embarch-study-designer`'s `DEV_BENCH_WIRE_SCHEMA_VERSION` as compiled
    /// into the firmware currently flashed on the bench.
    schema_version: Option<u32>,
    /// **Core's own verdict** on that number against the wire constant *Core*
    /// was built against. Check 11 reports this rather than recomputing it:
    /// Core's compiled wire constant is not served anywhere, and a second
    /// comparison here would be a mirror that drifts.
    compatible: Option<bool>,
    /// The bench's own build — its wire `HelloAck.firmware_version` — which
    /// Core serves on this route as `dev_bench_version` since `embarch-core`
    /// decision 108. **Read under that key only.** A Core older than the
    /// rename serves it as `firmware_version`, and that key is not read as a
    /// fallback: on a `Study` the same name is the DUT's, which is the
    /// collision the rename ended, and `None` here becomes check 13's own
    /// warn naming the cause rather than a comparison against a guess.
    dev_bench_version: Option<String>,
    raw: String,
}

/// Why there is no [`HelloAck`]. Carrying the reason rather than an
/// `Option<HelloAck>` is what lets checks 11 and 13 each say *which* state
/// they are in instead of reporting a bare "unavailable".
enum HelloOutcome {
    Answered(HelloAck),
    /// `404` — Core sees no bench. An ordinary state on a machine that has
    /// none, not a fault.
    NoBench,
    /// `503` (`hw_lock` held, core decision 14) or `409` (a study or another
    /// hello holds the link, core decision 4/14/15): the bench is **busy**, not
    /// broken. Carries Core's plain-text body, which names the holder (Core
    /// states no structured field for it, so the body is quoted, not parsed).
    Busy { status: u16, body: String },
    /// Anything else: Core unreachable, no token, an HTTP error. The string is
    /// the reason, phrased to follow "skipped — ".
    Unavailable(String),
}

impl HelloOutcome {
    /// "busy (HTTP 503): <Core's body>", phrased to follow "skipped — ".
    fn busy_reason(status: u16, body: &str) -> String {
        format!("dev-bench is busy (HTTP {status}): {}", one_line(body))
    }
}

async fn fetch_dev_bench_hello(
    probe: &CoreProbe,
    authed: Option<&AuthedStatus>,
    config: Option<&Config>,
) -> HelloOutcome {
    let Some(base_url) = &probe.winner_base_url else {
        return HelloOutcome::Unavailable("Core isn't reachable (see check 3)".to_string());
    };
    if authed.is_none() {
        return HelloOutcome::Unavailable("no authenticated status (see check 4)".to_string());
    }

    let (token_cfg, token_env) = config
        .map(|c| (c.core.token.clone(), c.core.token_env.clone()))
        .unwrap_or((None, None));
    let token = match embarch_core_client::token_discovery::resolve_token(token_cfg, token_env) {
        Ok(t) => t,
        Err(_) => return HelloOutcome::Unavailable("could not resolve token".to_string()),
    };

    match authed_get(base_url, "/dev-bench/hello", &token, LINK_HANDSHAKE_GET_TIMEOUT).await {
        Ok((200, body)) => HelloOutcome::Answered(parse_hello_ack(body)),
        Ok((404, _)) => HelloOutcome::NoBench,
        Ok((status @ (409 | 503), body)) => HelloOutcome::Busy { status, body },
        Ok((status, body)) => HelloOutcome::Unavailable(format!("HTTP {status}: {}", one_line(&body))),
        Err(e) => HelloOutcome::Unavailable(e),
    }
}

/// `/dev-bench/hello`'s `200` body, read field by field so a missing or
/// malformed one is `None` rather than a failed parse of the whole answer.
fn parse_hello_ack(body: String) -> HelloAck {
    let parsed = serde_json::from_str::<serde_json::Value>(&body).ok();
    HelloAck {
        schema_version: parsed
            .as_ref()
            .and_then(|v| v.get("schema_version"))
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok()),
        compatible: parsed.as_ref().and_then(|v| v.get("compatible")).and_then(|v| v.as_bool()),
        dev_bench_version: parsed
            .as_ref()
            .and_then(|v| v.get("dev_bench_version"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        raw: body,
    }
}

// ---- check 11: the study-designer schema versions ---------------------------

/// The numbers check 11 compares, each one either a value or the reason it
/// isn't there. Split out from the check so the comparison can be tested with
/// the numbers injected, without a live Core, a bench, or an `embarch-api` on
/// disk (decisions 33, 35).
struct SchemaVersions<'a> {
    /// `/status`'s `host_type_schema_version` (or the older
    /// `study_designer_schema_version`): the host-type constant
    /// **the deployed Core** was built against.
    core_host: Result<u32, &'a str>,
    /// `host_type_schema_version` off the **located `embarch-api`**'s
    /// `--json versions` object (`embarch-api` decision 52) — the constant
    /// compiled into the binary that actually submits studies, and therefore
    /// the number this hop turns on.
    ///
    /// Fallible, and deliberately **not** defaulted to `umbrella_host` when it
    /// cannot be obtained: "could not ask `embarch-api`" is a different
    /// verdict from "they disagree", and a silent fallback would report a
    /// clean pass on exactly the mixed install this check exists to catch
    /// (decision 35).
    api_host: Result<u32, String>,
    /// `HOST_TYPE_SCHEMA_VERSION` as compiled into **this** binary. Always
    /// available — it is a compile-time constant of the binary doing the
    /// asking — but never the number the study hop turns on, because `embarch`
    /// submits no studies. Kept as a fourth number because disagreeing with
    /// `api_host` *is* a mixed install, and nothing else here notices one on a
    /// hand-built machine with no suite manifest for check 1 to read
    /// (decision 36).
    umbrella_host: u32,
    /// `/dev-bench/hello`'s `schema_version`: the wire constant **the flashed
    /// bench** was built against, paired with Core's own `compatible` verdict
    /// on it.
    bench_wire: Result<(u32, Option<bool>), &'a str>,
}

const CHECK_11_NAME: &str = "study-designer schema versions agree";

/// Judge the three numbers. Pure — every input is injected, nothing is
/// fetched here.
///
/// **What each comparison can actually prove**, and why they are not the same
/// comparison twice:
///
/// - `core_host` versus `api_host` is the `embarch-api` <-> `embarch-core`
///   hop, the one `embarch-api` itself refuses to submit a `Study` across
///   (`embarch-core-client`). A difference is a **fail**: the pair on this
///   machine cannot run a study at all. Both sides are now the real
///   binaries' own numbers — Core's served one, and the located
///   `embarch-api`'s compiled one (decision 35).
/// - `api_host` versus `umbrella_host` is a **different question**: whether
///   the two halves of this install came from one build. A difference blocks
///   no study, because `embarch` never submits one, so it is a **warn** with
///   the same reinstall fix check 1 gives (decision 36).
/// - The bench's wire version is a **different sequence** —
///   `DEV_BENCH_WIRE_SCHEMA_VERSION` counts its own history and is only
///   guaranteed to be `<=` the host one, so it can never be compared against
///   either host number. What is comparable is Core's `compatible` verdict,
///   which is Core comparing the bench's number against Core's own compiled
///   wire constant. `compatible: false` is the 2026-08-26 state — Core at
///   wire v13 against a bench flashed to v14 — which the handshake refused
///   correctly and loudly to whoever called it by hand, and which `doctor`
///   reported as "not available yet" the whole time.
fn judge_schema_versions(v: &SchemaVersions<'_>) -> Check {
    const N: u8 = 11;

    let mut parts: Vec<String> = Vec::new();
    let mut fixes: Vec<String> = Vec::new();
    let mut worst = Status::Pass;

    /// A `Fail` always wins; a `Warn` only upgrades a `Pass`.
    fn degrade(s: Status, worst: &mut Status) {
        if s == Status::Fail || *worst == Status::Pass {
            *worst = s;
        }
    }

    match (&v.core_host, &v.api_host) {
        (Ok(core), Ok(api)) => {
            parts.push(format!(
                "host type: Core serves v{core}, the located embarch-api was built against v{api}"
            ));
            if core != api {
                degrade(Status::Fail, &mut worst);
                fixes.push(
                    "the deployed Core and the located embarch-api were built against different \
                     embarch-study-designer host types — embarch-api will refuse to submit a study. \
                     Redeploy Core from this build (`embarch deploy-core`), or reinstall the suite \
                     archive that matches the deployed Core."
                        .to_string(),
                );
            }
        }
        (Err(why), Ok(api)) => {
            parts.push(format!(
                "host type: Core's version unavailable — {why}; the located embarch-api was built \
                 against v{api}"
            ));
            degrade(Status::Warn, &mut worst);
        }
        (Ok(core), Err(why)) => {
            parts.push(format!(
                "host type: Core serves v{core}, but the located embarch-api could not be asked — \
                 {why}"
            ));
            degrade(Status::Warn, &mut worst);
        }
        (Err(core_why), Err(api_why)) => {
            parts.push(format!(
                "host type: neither number is available — Core: {core_why}; embarch-api: {api_why}"
            ));
            degrade(Status::Warn, &mut worst);
        }
    }

    // The fourth number, and the only one that is free: this binary's own
    // compiled constant (decision 36). It settles nothing about running a
    // study — `embarch` submits none — so it never fails the check; what it
    // catches is `embarch` and `embarch-api` having come from two different
    // builds, which on a machine with no suite manifest nothing else here
    // would notice.
    match &v.api_host {
        Ok(api) if *api != v.umbrella_host => {
            parts.push(format!(
                "mixed install: this embarch was itself built against v{}, and it just located an \
                 embarch-api built against v{api}",
                v.umbrella_host
            ));
            degrade(Status::Warn, &mut worst);
            fixes.push(
                "embarch and embarch-api on this machine came from different builds. Reinstall \
                 both from one suite archive (check 1 compares all three against its manifest, \
                 where there is one). Nothing here blocks a study: embarch submits none, and it is \
                 embarch-api's number above that the study hop turns on."
                    .to_string(),
            );
        }
        Ok(_) => parts.push(format!("this embarch agrees at v{}", v.umbrella_host)),
        Err(_) => parts.push(format!(
            "this embarch was itself built against v{} — context only, and not a stand-in for the \
             number that could not be read",
            v.umbrella_host
        )),
    }

    match v.bench_wire {
        Ok((wire, Some(true))) => {
            parts.push(format!("dev-bench wire: bench reports v{wire}, and Core accepts it"))
        }
        Ok((wire, Some(false))) => {
            parts.push(format!(
                "dev-bench wire: bench reports v{wire}, and Core refuses it — the flashed firmware \
                 and the deployed Core were built against different wire versions"
            ));
            degrade(Status::Fail, &mut worst);
            fixes.push(
                "rebuild and reflash dev-bench from a checkout matching the deployed Core (check 13 \
                 names the checkout doctor compares against), or redeploy Core from the build that \
                 firmware came from."
                    .to_string(),
            );
        }
        Ok((wire, None)) => {
            parts.push(format!(
                "dev-bench wire: bench reports v{wire}, but Core returned no `compatible` verdict to \
                 judge it by"
            ));
            degrade(Status::Warn, &mut worst);
        }
        Err(why) => {
            parts.push(format!("dev-bench wire: unavailable — {why}"));
            degrade(Status::Warn, &mut worst);
        }
    }

    let c = check(N, CHECK_11_NAME, worst, parts.join("; "));
    if fixes.is_empty() {
        c
    } else {
        with_fix(c, fixes.join(" "))
    }
}

/// Read `host_type_schema_version` out of what `embarch-api --json versions`
/// printed, or say why there is no number in it.
///
/// Split from the spawn so every failure shape — an `embarch-api` too old to
/// know the subcommand, one that printed something else, one that answered
/// without the field — is testable with no binary on disk (decision 35).
fn api_host_from_output(exit_code: Option<i32>, ok: bool, stdout: &str) -> Result<u32, String> {
    if !ok {
        // `versions` reads compiled constants and always exits 0
        // (`embarch-api` decision 52), so a non-zero exit is not this surface
        // answering. Clap exits 2 on a subcommand it does not know, which is
        // precisely an embarch-api predating that decision — the same
        // "warn naming what it predates" check 14 gives an older Core.
        return Err(match exit_code {
            Some(2) => "the located embarch-api has no `versions` subcommand (clap exited 2) — it \
                        predates embarch-api decision 52"
                .to_string(),
            Some(code) => format!(
                "`embarch-api --json versions` exited {code}, and it is a surface that always exits 0"
            ),
            None => "`embarch-api --json versions` was killed by a signal".to_string(),
        });
    }
    let parsed = serde_json::from_str::<serde_json::Value>(stdout.trim())
        .map_err(|e| format!("`embarch-api --json versions` printed no JSON object ({e})"))?;
    parsed
        .get("host_type_schema_version")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| {
            "`embarch-api --json versions` answered without a `host_type_schema_version`".to_string()
        })
}

/// Ask the **located** `embarch-api` which `embarch-study-designer` host type
/// schema version it compiled.
///
/// Same reasoning as check 14's shell-out: the number wanted is a fact about a
/// *different binary*, and only that binary can state it. `versions` loads no
/// config and contacts no Core precisely so it still answers on a machine
/// whose config or Core is the thing being diagnosed (`embarch-api`
/// decision 52).
///
/// **`--json` goes before the subcommand.** It is a flag on `embarch-api`'s
/// top-level parser and is not `global`, so `embarch-api versions --json`
/// exits 2 with `unexpected argument '--json' found` [verified 2026-09-04
/// against a local build] — which this function would then report as an
/// embarch-api too old to know the subcommand.
fn api_host_schema_version(api: Option<&Located>) -> Result<u32, String> {
    let Some(api) = api else {
        return Err("embarch-api not located (see check 1)".to_string());
    };
    match Command::new(&api.path).args(["--json", "versions"]).output() {
        Ok(o) => api_host_from_output(
            o.status.code(),
            o.status.success(),
            &String::from_utf8_lossy(&o.stdout),
        ),
        Err(e) => Err(format!("couldn't run `{} --json versions`: {e}", api.path.display())),
    }
}

fn check_schema_versions(
    authed: Option<&AuthedStatus>,
    hello: &HelloOutcome,
    api: Option<&Located>,
) -> Check {
    let core_host = match authed {
        None => Err("no authenticated /status (see checks 3 and 4)"),
        Some(a) => a.host_type_schema_version.ok_or(
            "the Core that answered serves neither `host_type_schema_version` nor the older \
             `study_designer_schema_version` — it predates 2026-08-25",
        ),
    };

    let busy_why;
    let bench_wire = match hello {
        HelloOutcome::Busy { status, body } => {
            busy_why = HelloOutcome::busy_reason(*status, body);
            Err(busy_why.as_str())
        }
        HelloOutcome::Answered(ack) => match ack.schema_version {
            Some(wire) => Ok((wire, ack.compatible)),
            None => Err("dev-bench answered without a `schema_version`"),
        },
        HelloOutcome::NoBench => Err("no dev-bench plugged in"),
        HelloOutcome::Unavailable(why) => Err(why.as_str()),
    };

    judge_schema_versions(&SchemaVersions {
        core_host,
        api_host: api_host_schema_version(api),
        umbrella_host: embarch_study_designer::HOST_TYPE_SCHEMA_VERSION,
        bench_wire,
    })
}

// ---- check 12: dev-bench port -----------------------------------------------

const CHECK_12_NAME: &str = "dev-bench port detected";

/// What check 12's `async` half learned, before any of it is judged. Same
/// split as [`TokenAttempt`]/[`judge_token`]: one variant per thing the
/// gathering step can come back with, so [`judge_dev_bench`] never touches a
/// network, a Core or a bench (decision 33).
enum DevBenchAttempt {
    Unreachable,
    NoAuthedStatus,
    TokenError,
    Ok200(String),
    NotFound404,
    OtherStatus(u16, String),
    RequestFailed(String),
}

/// The pure half of check 12, so every arm is testable without a live Core.
fn judge_dev_bench(attempt: DevBenchAttempt) -> Check {
    match attempt {
        DevBenchAttempt::Unreachable => {
            check(12, CHECK_12_NAME, Status::Warn, "skipped — Core isn't reachable (see check 3)")
        }
        DevBenchAttempt::NoAuthedStatus => {
            check(12, CHECK_12_NAME, Status::Warn, "skipped — no authenticated status (see check 4)")
        }
        DevBenchAttempt::TokenError => {
            check(12, CHECK_12_NAME, Status::Warn, "skipped — could not resolve token")
        }
        DevBenchAttempt::Ok200(body) => {
            check(12, CHECK_12_NAME, Status::Pass, format!("detected: {}", one_line(&body)))
        }
        DevBenchAttempt::NotFound404 => {
            check(12, CHECK_12_NAME, Status::Pass, "not plugged in (expected if you have no bench)")
        }
        DevBenchAttempt::OtherStatus(status, body) => {
            check(12, CHECK_12_NAME, Status::Warn, format!("HTTP {status}: {}", one_line(&body)))
        }
        DevBenchAttempt::RequestFailed(e) => check(12, CHECK_12_NAME, Status::Warn, e),
    }
}

async fn check_dev_bench(probe: &CoreProbe, authed: Option<&AuthedStatus>, config: Option<&Config>) -> Check {
    let Some(base_url) = &probe.winner_base_url else {
        return judge_dev_bench(DevBenchAttempt::Unreachable);
    };
    // Not otherwise consulted here — its only job was proving a token exists
    // (check 4). Re-deriving that same token below is cheap and avoids
    // threading a raw secret through one more layer of state.
    if authed.is_none() {
        return judge_dev_bench(DevBenchAttempt::NoAuthedStatus);
    }

    let (token_cfg, token_env) = config
        .map(|c| (c.core.token.clone(), c.core.token_env.clone()))
        .unwrap_or((None, None));
    let token = match embarch_core_client::token_discovery::resolve_token(token_cfg, token_env) {
        Ok(t) => t,
        Err(_) => return judge_dev_bench(DevBenchAttempt::TokenError),
    };

    match authed_get(base_url, "/dev-bench/port", &token, DEVICE_SCAN_GET_TIMEOUT).await {
        Ok((200, body)) => judge_dev_bench(DevBenchAttempt::Ok200(body)),
        Ok((404, _)) => judge_dev_bench(DevBenchAttempt::NotFound404),
        Ok((status, body)) => judge_dev_bench(DevBenchAttempt::OtherStatus(status, body)),
        Err(e) => judge_dev_bench(DevBenchAttempt::RequestFailed(e)),
    }
}

// ---- check 13: stale dev-bench firmware ------------------------------------

/// Where the local `embarch-dev-bench` checkout lives, for check 13's
/// `git describe`. `EMBARCH_DEV_BENCH_REPO_PATH` overrides whatever `setup
/// --dev-bench-repo` saved (`state.rs`'s `dev_bench_repo_path`, decision 19's
/// "machine-level setup state" field) — same override-beats-saved-state
/// convention `EMBARCH_CORE_EXE`/`EMBARCH_DEV_BENCH_PORT` already use
/// elsewhere in this suite.
/// Pure: `env_override` beats `saved.dev_bench_repo_path` — split out from
/// [`dev_bench_repo_path`] so the precedence is testable without mutating
/// real process env vars (same split `state.rs`'s `config_dir`/
/// `config_dir_from` already uses).
fn dev_bench_repo_path_from(env_override: Option<&str>, saved: &state::State) -> Option<PathBuf> {
    env_override.map(PathBuf::from).or_else(|| saved.dev_bench_repo_path.clone())
}

fn dev_bench_repo_path(saved: &state::State) -> Option<PathBuf> {
    dev_bench_repo_path_from(std::env::var("EMBARCH_DEV_BENCH_REPO_PATH").ok().as_deref(), saved)
}

/// `git describe --always --dirty --abbrev=8` against `repo_path` — the same
/// invocation `embarch-dev-bench/app/CMakeLists.txt` runs at build time to
/// produce `HelloAck.firmware_version`, so a matching value here means
/// "this checkout, built and flashed as-is."
fn git_describe(repo_path: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .args(["describe", "--always", "--dirty", "--abbrev=8"])
        .current_dir(repo_path)
        .output()
        .map_err(|e| format!("could not run git in {}: {e}", repo_path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "git describe failed in {}: {}",
            repo_path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Whether `remote_version` — a `HelloAck.firmware_version` as reported by
/// the flashed bench — names a commit `repo_path` still has, as opposed to
/// one a history rewrite (e.g. a client-name scrub) removed. `git describe`'s
/// output is `[<tag>-<n>-g]<hash>[-dirty]`; strip both optional parts before
/// asking `git cat-file` about the commit-ish that's left (decision 47:
/// umbrella/037 found a reported id that was not a commit, a tag or in any
/// reflog of the configured checkout, and untangling that by hand is exactly
/// what this exists to save).
fn git_object_known(repo_path: &Path, remote_version: &str) -> bool {
    let without_dirty = remote_version.strip_suffix("-dirty").unwrap_or(remote_version);
    let commit_ish = without_dirty
        .rsplit_once("-g")
        .map(|(_, hash)| hash)
        .unwrap_or(without_dirty);
    Command::new("git")
        .args(["cat-file", "-e", &format!("{commit_ish}^{{commit}}")])
        .current_dir(repo_path)
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// `embarch-dev-bench` decision 25 / `embarch-umbrella`
/// decision 19: compares the currently flashed dev-bench's
/// `HelloAck.dev_bench_version` (over `GET /dev-bench/hello`,
/// `embarch-core`'s handshake-only endpoint — no `Study` involved)
/// against `git describe` run against whichever local `embarch-dev-bench`
/// checkout is configured. A mismatch means "you changed dev-bench firmware
/// and haven't reflashed it," caught here instead of as a confusing
/// mid-study failure.
///
/// **No checkout configured is a `Fail`, not a `Warn` (decision 47).** This
/// arm only runs once `ack` exists — a bench answered `/dev-bench/hello` —
/// so "no bench at all" is already a `Pass` above, and the candidate
/// judgement this decision argues against ("a machine with no bench should
/// not be nagged") does not reach here: a bench *is* present, and the
/// check's whole purpose goes uncaught for as long as nobody runs `setup
/// --dev-bench-repo`.
///
/// **A dirty checkout is its own verdict, `dirty-checkout`, a Warn
/// (decision 19's amendment).** Local `X-dirty` against a bench flashed from
/// clean `X` is not stale; the bench matches HEAD and the tree has
/// uncommitted changes. Local `X-dirty` against bench `X-dirty` passes as
/// `match`, which proves only that both were dirty on the same commit, not
/// that the two diffs are the same.
///
/// **A `dev_bench_version` git can't find is reported as that, not as an
/// ordinary stale mismatch (decision 47).** `git describe`'s hash survives
/// unchanged in the flashed firmware even after the checkout's history is
/// later rewritten out from under it — a client-name scrub, say — so "not a
/// commit here" and "an older commit here" want different fix lines: the
/// first can't say how stale the flashed build is, only that it predates
/// the rewrite.
fn check_firmware_version(hello: &HelloOutcome, saved: &state::State) -> Check {
    const N: u8 = 13;
    const NAME: &str = "dev-bench firmware matches the local checkout";

    let ack = match hello {
        HelloOutcome::Answered(ack) => ack,
        HelloOutcome::NoBench => {
            return check(N, NAME, Status::Pass, "not plugged in (expected if you have no bench)")
        }
        HelloOutcome::Busy { status, body } => {
            return with_code(
                with_fix(
                    check(
                        N,
                        NAME,
                        Status::Warn,
                        format!("skipped — {}", HelloOutcome::busy_reason(*status, body)),
                    ),
                    "wait for the study, flash or reset named above to finish, then re-run `embarch doctor`; \
                     busy is not a firmware fault",
                ),
                "busy",
            )
        }
        HelloOutcome::Unavailable(why) => return check(N, NAME, Status::Warn, format!("skipped — {why}")),
    };
    let Some(repo_path) = dev_bench_repo_path(saved) else {
        return with_code(
            with_fix(
                check(
                    N,
                    NAME,
                    Status::Fail,
                    "a dev-bench answered, but no embarch-dev-bench checkout is configured to compare it \
                     against — this check cannot catch stale firmware until one is",
                ),
                "run `embarch setup --dev-bench-repo <path-to-your-embarch-dev-bench-checkout>`",
            ),
            "not-configured",
        );
    };

    let local_version = match git_describe(&repo_path) {
        Ok(v) => v,
        Err(e) => {
            return with_fix(
                check(N, NAME, Status::Warn, format!("could not compute local git describe: {e}")),
                format!("confirm {} is a valid embarch-dev-bench git checkout", repo_path.display()),
            );
        }
    };

    match &ack.dev_bench_version {
        Some(remote) if *remote == local_version => with_code(
            check(N, NAME, Status::Pass, format!("dev_bench_version '{remote}' matches {}", repo_path.display())),
            "match",
        ),
        // The checkout is `X-dirty` and the bench was flashed from clean `X`:
        // the bench matches HEAD, and the only difference is uncommitted
        // work. Not "stale" — rebuild-and-reflash would not clear it
        // (dev-bench's CMake runs `git describe` only at configure time).
        Some(remote)
            if local_version.strip_suffix("-dirty") == Some(remote.as_str())
                && !remote.ends_with("-dirty") =>
        {
            with_code(
                with_fix(
                    check(
                        N,
                        NAME,
                        Status::Warn,
                        format!(
                            "dev-bench reports dev_bench_version '{remote}', which matches HEAD of {}; \
                             the checkout has uncommitted changes ('{local_version}'), which this check \
                             cannot tell apart from firmware you have not flashed",
                            repo_path.display()
                        ),
                    ),
                    format!(
                        "commit or stash the changes in {} and this passes; if they are firmware changes \
                         you mean to test, rebuild with a forced reconfigure (`west build -p always`) and \
                         reflash",
                        repo_path.display()
                    ),
                ),
                "dirty-checkout",
            )
        }
        Some(remote) if git_object_known(&repo_path, remote) => with_code(
            with_fix(
                check(
                    N,
                    NAME,
                    Status::Fail,
                    format!(
                        "dev-bench reports dev_bench_version '{remote}', but {} is at '{local_version}'",
                        repo_path.display()
                    ),
                ),
                format!(
                    "rebuild and reflash dev-bench from {}: `west build -b <board> app && west flash` \
                     (or, for a board using embarch-core's native flashing support, `embarch-api flash`)",
                    repo_path.display()
                ),
            ),
            "stale",
        ),
        Some(remote) => with_code(
            with_fix(
                check(
                    N,
                    NAME,
                    Status::Fail,
                    format!(
                        "dev-bench reports dev_bench_version '{remote}', which is not a commit, tag or reflog \
                         entry in {} — its history no longer contains whatever was flashed (a rewrite, e.g. a \
                         scrub, is the likely cause), so this can't say how stale the build is",
                        repo_path.display()
                    ),
                ),
                format!(
                    "rebuild and reflash dev-bench from {}; '{remote}' can't be traced back any further than that",
                    repo_path.display()
                ),
            ),
            "unresolvable",
        ),
        // Not a pass and not a mismatch: nothing was compared. The common
        // cause is a Core older than `embarch-core` decision 108, which serves
        // the bench's build as `firmware_version` — named in the message, and
        // deliberately not read as a fallback (see `HelloAck`).
        None => with_fix(
            check(
                N,
                NAME,
                Status::Warn,
                format!(
                    "skipped — /dev-bench/hello carried no dev_bench_version to compare, so nothing was \
                     compared; a Core older than embarch-core decision 108 serves the bench's build as \
                     firmware_version instead: {}",
                    one_line(&ack.raw)
                ),
            ),
            "run a Core built at or after embarch-core decision 108 (`embarch deploy-core` for the Windows service); \
             check 15 says whether the running Core is the located build",
        ),
    }
}

// ---- check 15: is the deployed Core the build that was deployed? ------------

const CHECK_15_NAME: &str = "the running Core is the located build";

/// `/status`'s `core_version` against the located `embarch-core` binary's own
/// `--version` (`embarch-core` decision 13, `embarch-dev-workflow.md` §4a) —
/// and, where both sides have one, `/status`'s `binary_sha256` against a
/// SHA-256 of that same located binary (`embarch-core` decisions 67/68,
/// `embarch-umbrella` decision 56).
///
/// **A different question from check 11's, which is why it is a different
/// check.** Check 11 asks whether the pieces agree on a *wire contract*;
/// this asks whether the Core answering on the network is the binary someone
/// just built and deployed. `deploy-core` has printed `landed` twice in one
/// session with nothing installed, when the elevated child was cancelled, and
/// its own check compares byte length — which cannot tell a release rebuild of
/// one constant from the previous build.
///
/// **The version-only limit, stated in the check's own output rather than
/// only here:** `core_version` is `CARGO_PKG_VERSION`, so it only moves when
/// the crate version moves — a **cross-version** stale deploy is caught, a
/// same-version one is not. **Decision 56 narrows that second case**: when
/// both sides also serve a `binary_sha256`, a same-version match is no longer
/// left unmeasured — a byte-for-bit hash agreement or disagreement is a real
/// answer, not a shrug. A missing hash on either side (a Core predating
/// decision 68, or a located binary whose own read failed) falls back to the
/// old version-only verdict, unremarked beyond that verdict's own limit text.
///
/// **Warn, never fail, in every arm** — including the hash mismatch —
/// per `embarch-core` decision 13's "consumers warn, never refuse" and this
/// sub-project's decision 24: independent per-repo versions (and, now, a
/// same-version content disagreement) are an expected state in a suite still
/// iterating this fast, action a human takes, not a state `doctor` blocks on
/// (decision 56).
fn judge_core_build(
    served: Option<&str>,
    located_version_output: Option<&str>,
    served_sha256: Option<&str>,
    located_sha256: Option<&str>,
) -> Check {
    const N: u8 = 15;
    const LIMIT: &str = "only moves with the crate version, so a same-version stale deploy is \
                         invisible to this";
    const REDEPLOY_FIX: &str = "re-run `embarch deploy-core` and confirm the elevated step actually \
         ran; it reports `landed` even when the elevated child was cancelled and nothing was \
         installed (embarch-dev-workflow.md §4a).";

    let Some(served) = served else {
        return check(
            N,
            CHECK_15_NAME,
            Status::Warn,
            "the Core that answered serves no `core_version` — it predates embarch-core decision 13 \
             (2026-09-03), so which build is running can't be read over HTTP at all",
        );
    };
    let Some(local) = located_version_output.and_then(crate::manifest::version_from_output) else {
        return check(
            N,
            CHECK_15_NAME,
            Status::Warn,
            format!(
                "Core answered with core_version {served}, but there is no local embarch-core \
                 `--version` to compare it against (see check 1)"
            ),
        );
    };

    if served != local {
        return with_fix(
            check(
                N,
                CHECK_15_NAME,
                Status::Warn,
                format!(
                    "running Core answered core_version {served}, but the located embarch-core binary \
                     is {local} — the running service is not the build on disk"
                ),
            ),
            REDEPLOY_FIX,
        );
    }

    // Versions agree — exactly the case decision 34 named as blind, and the
    // one place a `binary_sha256` on both sides adds real information.
    match (served_sha256, located_sha256) {
        (Some(s), Some(l)) if s == l => check(
            N,
            CHECK_15_NAME,
            Status::Pass,
            format!(
                "running Core answered core_version {served} and binary_sha256 {s}, matching the \
                 located binary bit-for-bit"
            ),
        ),
        (Some(s), Some(l)) => with_fix(
            check(
                N,
                CHECK_15_NAME,
                Status::Warn,
                format!(
                    "running Core answered core_version {served}, matching the located binary's \
                     version, but its binary_sha256 {s} does not match the located binary's {l} — \
                     same version, different bytes: a same-version stale deploy"
                ),
            ),
            REDEPLOY_FIX,
        ),
        _ => check(
            N,
            CHECK_15_NAME,
            Status::Pass,
            format!("running Core answered core_version {served}, matching the located binary ({LIMIT})"),
        ),
    }
}

fn check_core_build(
    authed: Option<&AuthedStatus>,
    core_version_output: Option<&str>,
    located_sha256: Option<&str>,
) -> Check {
    match authed {
        None => check(
            15,
            CHECK_15_NAME,
            Status::Warn,
            "skipped — no authenticated /status (see checks 3 and 4)",
        ),
        Some(a) => judge_core_build(a.core_version.as_deref(), core_version_output, a.binary_sha256.as_deref(), located_sha256),
    }
}

/// The located `embarch-core` binary's own SHA-256, hex-encoded to compare
/// directly against `/status`'s `binary_sha256` (`embarch-core` decision 68).
/// Reuses [`crate::deploy::hash_file`] — `deploy-core`'s own landed-check
/// already hashes a located Core binary this way (decision 32); one hashing
/// routine, not two.
fn hash_located_core(path: &Path) -> Option<String> {
    crate::deploy::hash_file(path).ok().map(|digest| digest.iter().map(|b| format!("{b:02x}")).collect())
}

// ---- check 16: what grows, and by how much ----------------------------------

/// `study_results/` usage, as `doctor` measures it.
struct ResultsUsage {
    entries: usize,
    bytes: u64,
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Count `study_results/<study_id>/` entries and the bytes under them.
/// `None` means the directory does not exist — a machine that has never run
/// a study, which is a state and not a failure.
fn measure_results(dir: &Path) -> Option<ResultsUsage> {
    let read = std::fs::read_dir(dir).ok()?;
    let mut usage = ResultsUsage { entries: 0, bytes: 0 };
    for entry in read.flatten() {
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            usage.entries += 1;
            usage.bytes += dir_bytes(&entry.path(), 0);
        }
    }
    Some(usage)
}

/// Sum of regular-file sizes under `dir`.
///
/// **`DirEntry::file_type` does not follow symlinks**, so a link into a
/// parent is neither descended into nor counted as a file — a `doctor` check
/// must not be the thing that spins forever on somebody's stray symlink. The
/// depth cap is the second belt: `study_results/<id>/streams/<file>` is three
/// levels, so six is slack rather than a real limit.
fn dir_bytes(dir: &Path, depth: usize) -> u64 {
    const MAX_DEPTH: usize = 6;
    if depth > MAX_DEPTH {
        return 0;
    }
    let Ok(read) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0;
    for entry in read.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            total += dir_bytes(&entry.path(), depth + 1);
        } else if kind.is_file() {
            total += entry.metadata().map(|m| m.len()).unwrap_or(0);
        }
    }
    total
}

/// How many per-target build directories exist under a project's
/// `build_dir_root`. `None` means the root does not exist yet.
fn count_build_dirs(root: &Path) -> Option<usize> {
    let read = std::fs::read_dir(root).ok()?;
    Some(
        read.flatten()
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .count(),
    )
}

/// Check 16 — decision 26's unconditional half, and **only** that half.
///
/// It measures and never deletes. Two separate reasons, worth keeping apart:
///
/// - **`study_results/` retention is not this crate's**, and stopped being an
///   open problem when `embarch-core` shipped `sweep_study_results` /
///   `EMBARCH_STUDY_RESULTS_KEEP`. What is left for `doctor` is that the
///   sweep is a *count*, so the bytes behind those 50 runs are still nobody's
///   bound — which is exactly the number this reports.
/// - **Nothing here can name a valid build directory**, only count
///   directories. `crate::zephyr` counts targets and deliberately overcounts
///   (decision 17's amendment); naming them is `embarch-api list-targets`'s,
///   which this crate does not yet call. Deleting on an oracle this crate
///   does not have is what decision 26's "never a currently-valid target's
///   directory" clause exists to prevent.
fn check_growth(
    winner: Option<TopologyClass>,
    fallback: TopologyClass,
    projects: &[ProjectConfig],
) -> Check {
    check_growth_via(winner, fallback, projects, &embarch_topology::machine_data_dir)
}

/// [`check_growth`] with the data-directory resolver passed in, the seam a
/// test drives to stand in for a relocated `%ProgramData%` or a resolver
/// failure without touching the machine.
fn check_growth_via(
    winner: Option<TopologyClass>,
    fallback: TopologyClass,
    projects: &[ProjectConfig],
    resolver: &dyn Fn(TopologyClass) -> anyhow::Result<Option<PathBuf>>,
) -> Check {
    let (class, assumed) = match winner {
        Some(c) => (c, false),
        None => (fallback, true),
    };
    let (dir, resolve_error) = match resolver(class) {
        Ok(d) => (d.map(|d| d.join("study_results")), None),
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    let note = match (class, &dir, &resolve_error) {
        (TopologyClass::Remote, _, _) => {
            "study_results/ is on the remote Core's machine and can't be measured from here"
                .to_string()
        }
        (_, _, Some(err)) => format!(
            "the data directory of a {} Core could not be resolved: {err}",
            class.as_str()
        ),
        (_, None, None) => format!("no data directory resolves for a {} Core here", class.as_str()),
        (_, Some(_), None) if assumed => format!(
            "assuming a {} Core — check 3 found no winner to ask",
            class.as_str()
        ),
        _ => String::new(),
    };
    judge_growth(dir.as_deref(), &note, projects)
}

/// The pure half of check 16, so every test can hand it a temp directory.
/// **Nothing under test ever resolves a real data directory**, which is the
/// property that keeps `cargo test` off a live bench's captures.
fn judge_growth(
    results_dir: Option<&Path>,
    note: &str,
    projects: &[ProjectConfig],
) -> Check {
    const NAME: &str = "Result and build-directory growth";

    let mut parts: Vec<String> = Vec::new();
    let mut measured = false;

    if let Some(dir) = results_dir {
        match measure_results(dir) {
            Some(u) => {
                measured = true;
                parts.push(format!(
                    "study_results/ at {}: {} entr{}, {} — swept to embarch-core's \
                     EMBARCH_STUDY_RESULTS_KEEP (default 50), which bounds the count and not the size",
                    dir.display(),
                    u.entries,
                    if u.entries == 1 { "y" } else { "ies" },
                    human_bytes(u.bytes)
                ));
            }
            None => {
                measured = true;
                parts.push(format!("study_results/: nothing yet at {}", dir.display()));
            }
        }
    }

    let mut static_projects = 0usize;
    for project in projects {
        if !project.is_zephyr_west() {
            static_projects += 1;
            continue;
        }
        match config::resolved_build_dir_root(project) {
            None => parts.push(format!(
                "{}: zephyr-west with no build_dir_root in config, so nothing to count",
                project.name
            )),
            Some(root) => match count_build_dirs(&root) {
                Some(n) => {
                    measured = true;
                    parts.push(format!(
                        "{}: {n} build director{} under {} — nothing prunes these (decision 26)",
                        project.name,
                        if n == 1 { "y" } else { "ies" },
                        root.display()
                    ));
                }
                None => {
                    measured = true;
                    parts.push(format!(
                        "{}: no build directories yet under {}",
                        project.name,
                        root.display()
                    ));
                }
            },
        }
    }
    if static_projects > 0 {
        parts.push(format!(
            "{static_projects} static project(s): one build directory each by construction (decision 10)"
        ));
    }

    if !note.is_empty() {
        parts.push(note.to_string());
    }
    let detail = parts.join("; ");

    let verdict = if measured {
        check(16, NAME, Status::Pass, detail)
    } else {
        check(
            16,
            NAME,
            Status::Warn,
            format!(
                "nothing to measure — {}",
                if detail.is_empty() {
                    "no config loaded and no reachable data directory".to_string()
                } else {
                    detail
                }
            ),
        )
    };
    // The `--json` half of decision 39. It rides on `results_dir` rather than
    // on the verdict, so a machine that has never run a study still says
    // *where* it looked — that is the state the path is most needed for.
    match results_dir {
        Some(dir) => with_path(verdict, dir),
        None => verdict,
    }
}

// ---- check 17: Core's bind address versus what this topology needs ----------

const CHECK_17_NAME: &str = "Core's bind address matches what this topology needs";

/// Everything check 17 compares. Pure, so every branch below is testable
/// without an `sc.exe`, a service, or a listening Core.
struct BindEvidence<'a> {
    /// The class `setup` concluded and wrote into machine state — the
    /// *independent* half of the comparison. Deriving "what this topology
    /// needs" from the winning candidate instead would be tautological: the
    /// candidate that answered always agrees with itself.
    recorded: Option<TopologyClass>,
    /// Check 3's winner: the class and the address `/status` was actually
    /// reached at.
    reached: Option<(TopologyClass, &'a str)>,
    /// `--bind` out of the Windows service's own registration — **the only
    /// evidence either Fail arm has that discriminates a narrow bind.** Read
    /// when nothing answered, and also when the winner answered at loopback
    /// on a machine that needs a wide bind (see the driver). `None` where
    /// neither holds, and on every machine whose Core is not a Windows
    /// service.
    registered: Option<&'a str>,
    /// The class a re-run of **bare `embarch setup` here** would infer, out
    /// of the same `setup::infer_class` that command calls, **fed the
    /// arguments that command feeds it** — shared function *and* shared
    /// inputs, which is what makes "the two cannot disagree" true rather
    /// than merely intended (decision 22(a)'s 2026-09-06 input amendment).
    /// Notably **not** doctor's own `host`: that is `config.core.host` or a
    /// sticky `saved.host`, and `setup` reads neither — only its own
    /// `--host` flag, which the command this fix line names does not carry.
    /// Only the `bound-narrow` fix line reads it, and only to decide whether
    /// `setup` is an honest alternative to the reinstall: run natively on
    /// the Windows side of a `wsl-host` machine it infers `local`, installs
    /// the narrow bind again and overwrites the recorded class.
    setup_would_infer: TopologyClass,
    /// Whether the registered service is stopped (`Some(true)`), running
    /// (`Some(false)`), or unreadable (`None`: `sc.exe query` is a WSL2-guest
    /// probe and answers nothing from a native Windows run). Read only on
    /// the `bound-narrow` arm, whose detail must not claim a running service
    /// it never saw.
    service_stopped: Option<bool>,
}

/// What every fix line below names: `core/124`'s decision 106 made `install`
/// rewrite a registered service in place, where an older Core dies on
/// `CreateService FAILED 1073` and needs `uninstall` first.
const REINSTALL_NOTE: &str = "Core 106 or newer rewrites the registered service in place; an older \
     Core refuses with 1073, so `embarch-core uninstall` first";

/// The step that changes a registered service's address (decision 71): not a
/// plain `install --bind`, which registers nothing since core decision 157.
fn rebind_fix(needed: &str) -> String {
    format!("{} on the machine running Core ({REINSTALL_NOTE})", setup::rebind_route(needed))
}

/// Is this bind address one that only the same machine can reach?
///
/// Deliberately a small explicit set rather than a parse: these are the
/// values `install --service --bind` is ever given, and a hostname this
/// does not recognise falls through to "not loopback", which downgrades a
/// Fail to a Warn. That direction is the safe one — a wrong Fail on a working
/// machine costs more than a missed diagnosis on a hand-edited registration.
fn is_loopback_bind(addr: &str) -> bool {
    matches!(addr.trim(), "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

/// Decision 22(a): the address Core answered on, against what the topology
/// this machine was set up for actually needs.
///
/// **The failure it exists for.** `embarch-core`'s `--bind` default narrowed
/// to loopback, and on a `wsl-host` machine `setup` is what widens it back to
/// `0.0.0.0`. A Core that got installed without that widening is *reachable
/// from the interface it bound and from no other* — including the WSL2
/// gateway hop that is the only route a guest has to its Windows host. That
/// is not "Core is down", and check 3 reporting bare unreachability sends
/// someone to restart a service that is already running.
///
/// **Why the recorded class is the thing compared against.** `setup` writes
/// the class it concluded into machine state; check 3 rediscovers a class
/// from whichever candidate answered. Comparing the winner against itself
/// says nothing, so the recorded class is the only independent statement of
/// what this machine is *supposed* to be, and with none recorded this check
/// has nothing to do.
///
/// **Two disagreements, and only one of them is a Fail.** Recorded wide
/// (`0.0.0.0`) but reached at loopback is the failure above: a real breakage
/// for anything that is not on this interface. Recorded narrow
/// (`127.0.0.1`) but reached over a gateway is the *opposite* — Core is bound
/// wider than needed, everything works, and failing a `doctor` run over it
/// would be a red on a machine with nothing wrong. It warns and says which
/// direction it is. The losing argument is recorded in decision 22.
///
/// **Reaching loopback is not evidence of a narrow bind** (decision 22(a)'s
/// 2026-09-06 amendment). `candidates()` puts `Local @ 127.0.0.1` first and
/// `resolve` stops at the first responder, so a Core bound `0.0.0.0` wins
/// there exactly as one bound `127.0.0.1` does. The wide-recorded/loopback-
/// reached arm therefore does not conclude from the hit alone: it asks the
/// service registration, Fails `bind-too-narrow` only when *that* is narrow,
/// Passes `bind-matches-registered` when it is wide, and Warns
/// `bind-unproven` when it cannot be read — a Warn that says it did not look
/// at the route that matters rather than a Fail asserting what it never saw.
///
/// **`bind-too-narrow` cannot fire from a NAT-networked WSL2 guest** (decision
/// 22, measured 2026-10-29): the guest's `127.0.0.1` is its own, so a running
/// narrow Core reads as nothing answering and Fails `bound-narrow` instead.
/// The arm is reachable from a mirrored-networking guest and has never met one.
///
/// **What it refuses to restate.** With no winner and no registration to
/// read, this is a Warn that points at check 3 rather than a second Fail for
/// the same unreachability — the decision's "rather than reporting bare
/// unreachability".
fn judge_bind_address(e: &BindEvidence<'_>) -> Check {
    const N: u8 = 17;

    let Some(recorded) = e.recorded else {
        return with_fix(
            with_code(
                check(
                    N,
                    CHECK_17_NAME,
                    Status::Warn,
                    "no topology class has been recorded for this machine, so there is nothing to \
                     compare a bind address against",
                ),
                "no-recorded-class",
            ),
            "run `embarch setup` (or `embarch setup --dry-run` to see the plan first); it records \
             the class it detects.",
        );
    };
    let needed = topology::recommended_bind_address(recorded);
    let recorded_str = recorded.as_str();

    // Decision 31, as decision 38 generalised it: the registration this run
    // can read is *this* machine's service, and on a `remote` machine the
    // Core whose bind matters is another computer's. Judging one by the
    // other is the confident verdict about the wrong machine. Skipped when
    // something already answered on a route that needs the same bind —
    // that is evidence about the right machine, and it Passes below.
    if matches!(recorded, TopologyClass::Remote)
        && !e
            .reached
            .is_some_and(|(c, _)| topology::recommended_bind_address(c) == needed)
    {
        return with_fix(
            with_code(
                check(
                    N,
                    CHECK_17_NAME,
                    Status::Warn,
                    format!(
                        "this machine was set up as {recorded_str}, so the Core whose bind matters runs \
                         on another computer and needs {needed} there. Nothing \
                         readable from here describes it: a service registration on \
                         this host is a different machine's service, and no \
                         candidate answered on a route that would prove the bind"
                    ),
                ),
                "bind-elsewhere",
            ),
            "ask the machine that runs Core: `embarch doctor` there, where check 17 can read \
             its own service registration. Check 3 owns whether it is reachable from \
             here at all.",
        );
    }

    if let Some((reached_class, url)) = e.reached {
        let reached_needs = topology::recommended_bind_address(reached_class);
        if reached_needs == needed {
            return with_code(
                check(
                    N,
                    CHECK_17_NAME,
                    Status::Pass,
                    format!(
                        "reached at {url} ({}), and this machine was set up as {recorded_str}, which \
                         needs Core bound {needed} — a Core answering there is bound at least that wide",
                        reached_class.as_str()
                    ),
                ),
                "bind-matches",
            );
        }
        if needed == "0.0.0.0" && is_loopback_bind_url(url) {
            return match e.registered {
                Some(addr) if is_loopback_bind(addr) => with_fix(
                    with_code(
                        check(
                            N,
                            CHECK_17_NAME,
                            Status::Fail,
                            format!(
                                "reached at {url} ({}), and the Core service is registered `--bind \
                                 {addr}`, while this machine was set up as {recorded_str}, which \
                                 needs {needed}. The registration is the evidence, not the \
                                 loopback hit: loopback is the first candidate tried and every \
                                 bind answers there. Bound this narrow, the route a WSL2 guest \
                                 reaches its Windows host over — the default gateway — cannot \
                                 reach Core. This is not an unreachable Core; it is a Core \
                                 reachable from the wrong side",
                                reached_class.as_str()
                            ),
                        ),
                        "bind-too-narrow",
                    ),
                    // Deliberately **not** the `bound-narrow` fix's second
                    // half. Something answered, which is exactly the
                    // condition `setup` calls `already_running`: it installs
                    // nothing and then rewrites the recorded class to the
                    // winner's, after which this check passes `bind-matches`
                    // with the bind untouched and the only independent
                    // evidence destroyed.
                    format!(
                        "rewrite the registered service with the wide bind: {}. Do not \
                         re-run `embarch setup` for this: Core answered, so `setup` installs \
                         nothing and overwrites the recorded class, which greens this check \
                         without widening the bind.",
                        rebind_fix(needed)
                    ),
                ),
                Some(addr) => with_code(
                    check(
                        N,
                        CHECK_17_NAME,
                        Status::Pass,
                        format!(
                            "reached at {url} ({}), which on its own says nothing — loopback is \
                             the first candidate tried and every bind answers there — but the Core \
                             service is registered `--bind {addr}`, which covers what a \
                             {recorded_str} machine needs ({needed})",
                            reached_class.as_str()
                        ),
                    ),
                    "bind-matches-registered",
                ),
                None => with_fix(
                    with_code(
                        check(
                            N,
                            CHECK_17_NAME,
                            Status::Warn,
                            format!(
                                "reached at {url} ({}), but this machine was set up as \
                                 {recorded_str}, which needs Core bound {needed}, and no service \
                                 registration could be read to say whether it is. A loopback hit \
                                 does not discriminate: it is the first candidate tried and every \
                                 bind answers there, so whether the WSL2 gateway route works is \
                                 unknown here",
                                reached_class.as_str()
                            ),
                        ),
                        "bind-unproven",
                    ),
                    format!(
                        "ask from the side that matters: run `embarch doctor` in the WSL2 guest, \
                         or `curl http://$(ip route show default | awk '{{print $3}}'):4884/status` \
                         there. If that cannot reach Core, rewrite the registered service: {}. If nothing is \
                         registered, `{}` first.",
                        rebind_fix(needed),
                        setup::registration_route(true)
                    ),
                ),
            };
        }
        return with_code(
            check(
                N,
                CHECK_17_NAME,
                Status::Warn,
                format!(
                    "reached at {url} ({}), but this machine was set up as {recorded_str}, which \
                     only needs Core bound {needed} — Core is listening wider than this topology \
                     requires. Nothing is broken by that; it is exposure, not breakage, so this is \
                     not a failure",
                    reached_class.as_str()
                ),
            ),
            "bind-wider-than-needed",
        );
    }

    match e.registered {
        Some(addr) if needed == "0.0.0.0" && is_loopback_bind(addr) => with_fix(
            with_code(
                check(
                    N,
                    CHECK_17_NAME,
                    Status::Fail,
                    format!(
                        "nothing answered on any candidate, and the Core service is registered \
                         `--bind {addr}` while this machine was set up as {recorded_str}, which \
                         needs {needed}. {} — `setup` did not widen it",
                        match e.service_stopped {
                            Some(true) => "The service is stopped and bound narrow: starting it \
                                           alone would still be unreachable from there",
                            Some(false) => "The bind is why, not a stopped service",
                            None => "The bind is a reason; whether the service is also stopped \
                                     was not read",
                        }
                    ),
                ),
                "bound-narrow",
            ),
            // **The question is "would `setup` install a wide-bound Core
            // here", not "does the class it infers want one".** Those read
            // as the same test and are not: `recommended_bind_address` says
            // `0.0.0.0` for `remote` as well, and a `setup` that infers
            // `remote` installs *nothing* — umbrella does no remote
            // orchestration at all (decision 8). Asking the
            // bind constant therefore offered the command in the one state
            // where it cannot possibly help, which is the same defect
            // `bind-too-narrow` was stripped of one arm over. So the class
            // is matched directly, exhaustively, and each arm says what
            // that run would really do.
            match e.setup_would_infer {
                TopologyClass::WslHost => format!(
                    "rewrite the registered service with the wide bind: {}. `embarch setup` from \
                     here does not do it: it registers nothing and widens nothing, and it \
                     infers wsl-host.",
                    rebind_fix(needed)
                ),
                TopologyClass::Local => format!(
                    "rewrite the registered service with the wide bind: {}. Do not re-run `embarch \
                     setup` from here: run on this side it infers local, which needs {}, and it \
                     registers nothing — it only rewrites the recorded class, after which this \
                     check passes `bind-matches` with the bind untouched.",
                    rebind_fix(needed),
                    topology::recommended_bind_address(TopologyClass::Local)
                ),
                TopologyClass::Remote => format!(
                    "rewrite the registered service with the wide bind: {}. Do not re-run `embarch \
                     setup` from here: run on this side it infers remote, and a remote setup \
                     registers nothing at all — it records where Core lives and leaves the bind \
                     exactly as narrow as it is.",
                    rebind_fix(needed)
                ),
            },
        ),
        Some(addr) => with_code(
            check(
                N,
                CHECK_17_NAME,
                Status::Warn,
                format!(
                    "nothing answered on any candidate, but the Core service is registered `--bind \
                     {addr}`, which covers what a {recorded_str} machine needs ({needed}) — the \
                     bind address is not why. See checks 2 and 3"
                ),
            ),
            "bind-not-the-cause",
        ),
        None => with_code(
            check(
                N,
                CHECK_17_NAME,
                Status::Warn,
                format!(
                    "nothing answered on any candidate and no service registration could be read, \
                     so the address Core is bound to is unknown and cannot be compared against what \
                     a {recorded_str} machine needs ({needed}). Check 3 owns bare unreachability"
                ),
            ),
            "no-address",
        ),
    }
}

/// Is the address inside a probed candidate's base URL a loopback one?
///
/// The candidate list holds `http://127.0.0.1:4884`-shaped URLs, so the host
/// is cut out before `is_loopback_bind` judges it. Kept separate from that
/// function because the registration side is a bare address, not a URL.
fn is_loopback_bind_url(base_url: &str) -> bool {
    let rest = base_url.split("://").nth(1).unwrap_or(base_url);
    let host = rest.split('/').next().unwrap_or(rest);
    let host = match host.rsplit_once(':') {
        // `[::1]:4884` — the port, not the address's own colons.
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => h,
        _ => host,
    };
    is_loopback_bind(host)
}

/// Is an `sc.exe qc` worth spending before check 17 judges?
///
/// Two states can be changed by the answer, and only two. **Nothing
/// answered:** the registration is the only evidence there is, and it is the
/// difference between `bound-narrow` and `bind-not-the-cause`. **Something
/// answered at loopback on a machine that needs `0.0.0.0`:** the hit itself
/// cannot discriminate — loopback is the first candidate tried and every bind
/// answers there — so the registration is the difference between
/// `bind-too-narrow`, `bind-matches-registered` and `bind-unproven`.
///
/// Everywhere else the subprocess cannot move the verdict: a winner reached
/// over the gateway has *proved* the bind covers the route that matters, and
/// a `local` machine's need is loopback, which the hit already demonstrates.
///
/// **And a `remote` machine is not one of the two, though its need is
/// `0.0.0.0` too.** The registration is *this* host's service; the Core being
/// judged is somebody else's. Reading it there would only let the check say
/// something confident about the wrong machine (decision 31, generalised by
/// decision 38), so the subprocess is not spent and `judge_bind_address`
/// answers `bind-elsewhere`.
fn bind_registration_can_change_the_verdict(
    recorded: Option<TopologyClass>,
    winner_base_url: Option<&str>,
) -> bool {
    if matches!(recorded, Some(TopologyClass::Remote)) {
        return false;
    }
    match winner_base_url {
        None => true,
        Some(url) => {
            is_loopback_bind_url(url)
                && recorded.is_some_and(|r| topology::recommended_bind_address(r) == "0.0.0.0")
        }
    }
}

// ---- driver ------------------------------------------------------------------

pub async fn doctor(json: bool, config_flag: Option<&Path>) -> i32 {
    let under_wsl2 = env::under_wsl2();
    let saved = state::load();
    let core = locate::locate_core(saved.core_exe.as_deref(), under_wsl2);
    // One read of the agent CLI's config, for check 10's spawn and check 1's
    // locator alike (decision 42).
    let mcp_reg = mcp_registration_for_cwd();
    let api = locate::locate_api(registered_api_command(&mcp_reg).as_deref());

    let discovered = config::discover_config_path(config_flag);
    let config_path = discovered.as_ref().ok().cloned().flatten();
    let (check6, config) = match &discovered {
        Ok(_) => check_config(config_path.as_deref(), api.as_ref()),
        // A named path (--config or EMBARCH_API_CONFIG) that is not a file:
        // the same error the API would exit with, not a fall-through to
        // another file.
        Err(e) => (
            with_fix(
                check(6, "embarch-api config loads", Status::Fail, format!("{e:#}")),
                "point --config / EMBARCH_API_CONFIG at an existing embarch.toml, or unset them",
            ),
            None,
        ),
    };

    // Kept apart rather than merged: check 2 wants to say which one it read
    // when it fails, and `infer_class` below is content with `host`, their
    // usual merge (`config.core.host`, falling back to `apply_plan`'s sticky
    // `saved.host`).
    let config_host = config.as_ref().and_then(|c| c.core.host.clone());
    let saved_host = saved.host.clone();
    let host = config_host.clone().or(saved_host.clone());
    let port = config.as_ref().map(|c| c.core.port).unwrap_or(topology::DEFAULT_CORE_PORT);

    let core_probe = probe_topology(config.as_ref(), host.as_deref(), port).await;

    // Resolved once, here, because two checks want them: check 1 compares
    // both against the suite manifest and check 15 compares Core's against
    // what the running service answers with.
    let core_version_output = core.as_ref().and_then(|c| binary_version(&c.path));
    let api_version_output = api.as_ref().and_then(|a| binary_version(&a.path));

    // Which machine Core belongs to, asked once and used by the two checks
    // that must not demand a local binary where none belongs (decision 38).
    let core_class = core_belongs_to(core_probe.winner_class, host.as_deref(), under_wsl2);

    let check1 = check_binaries(
        core.as_ref(),
        api.as_ref(),
        core_version_output.as_deref(),
        api_version_output.as_deref(),
        core_class,
    );
    let check2 = check_service(&core_probe, config_host.as_deref(), saved_host.as_deref(), core.as_ref());
    let check3 = check_reachable(&core_probe);
    let (check4, authed) = check_token(&core_probe, config.as_ref()).await;
    // Decision 18: the USB-tree read only means something where Core
    // enumerates on *this* machine, and only on Linux. Under WSL2 that is
    // not `winner_class` alone (decision 30) — `usb_scan_for` also weighs
    // the located binary's own evidence.
    let usb_scan = usb_scan_for(core_probe.winner_class, core.as_ref(), under_wsl2);
    let check5 = check_probes(authed.as_ref(), &usb_scan);
    let projects: &[ProjectConfig] = config.as_ref().map(|c| c.projects.as_slice()).unwrap_or(&[]);
    let check7 = check_build_commands(projects);
    let check8 = check_chip(projects, config_path.as_deref(), api.as_ref());
    let check9 = check_artifact_paths(projects);
    let check10 = check_mcp(config_path.as_deref(), api.as_ref(), &mcp_reg);
    // One handshake, two checks: `/dev-bench/hello` opens the serial link, so
    // checks 11 and 13 share one answer rather than opening it twice.
    let hello = fetch_dev_bench_hello(&core_probe, authed.as_ref(), config.as_ref()).await;
    let check11 = check_schema_versions(authed.as_ref(), &hello, api.as_ref());
    let check12 = check_dev_bench(&core_probe, authed.as_ref(), config.as_ref()).await;
    let check13 = check_firmware_version(&hello, &saved);
    let check14 = check_flash_backend(core.as_ref(), core_class);
    // Hashing the located binary is paid only where it can change check 15's
    // verdict: `core_version` already matching is the one case decision 34
    // named as blind, and the case decision 56 closes. A version mismatch
    // already gets its own Warn with nothing a hash would add, so that path
    // skips the disk read + SHA-256 of a whole install-sized binary.
    let located_sha256 = authed.as_ref().and_then(|a| {
        let served = a.core_version.as_deref()?;
        let local = core_version_output.as_deref().and_then(crate::manifest::version_from_output)?;
        if served != local {
            return None;
        }
        core.as_ref().and_then(|c| hash_located_core(&c.path))
    });
    let check15 = check_core_build(authed.as_ref(), core_version_output.as_deref(), located_sha256.as_deref());
    // Check 3's winner is the honest source for *which machine* holds Core's
    // data directory; with no winner, this host's own shape is the stated
    // assumption rather than a silent one.
    let check16 = check_growth(
        core_probe.winner_class,
        if under_wsl2 { TopologyClass::WslHost } else { TopologyClass::Local },
        projects,
    );

    // Decision 22(a), amended 2026-09-06. The subprocess is spent exactly
    // where it can change the verdict — which, unlike this comment's first
    // version, includes a winner that answered at loopback.
    let recorded_class = saved.topology.as_deref().and_then(setup::topology_class_from_str);
    let registered_bind = if bind_registration_can_change_the_verdict(
        recorded_class,
        core_probe.winner_base_url.as_deref(),
    ) {
        locate::windows_core_service_bind_address()
    } else {
        None
    };
    let check17 = judge_bind_address(&BindEvidence {
        recorded: recorded_class,
        reached: core_probe
            .winner_class
            .zip(core_probe.winner_base_url.as_deref()),
        registered: registered_bind.as_deref(),
        // `setup`'s own inference, not a copy of it — and fed `setup`'s own
        // inputs, which sharing the function alone did not give it. The fix
        // line names one exact command, bare `embarch setup`, so the only
        // honest prediction is the one that command will make: `None` for
        // the host, because a bare run passes no `--host`, and the same
        // `core` this run already located. Doctor's `host` above is
        // `config.core.host` or `saved.host`; `setup` reads neither, and
        // `saved.host` is sticky across a reclassification, so passing it
        // here made the fix line name `remote` for a command that would
        // infer `wsl-host` (decision 22(a)).
        setup_would_infer: setup::infer_class(None, core.as_ref()),
        service_stopped: locate::windows_core_service_state()
            .map(|st| st == locate::WindowsServiceState::Installed),
    });

    // Decision 57: is the installed embarch-api (and this binary) the HEAD of
    // the checkout it was built in.
    let check18 = check_build_freshness(api.as_ref());

    let check19 = check_log_tail(&core_probe, &check3, &check4, config.as_ref()).await;

    let check20 = check_container_statement(
        recorded_grant(),
        &match api.as_ref() {
            Some(a) => crate::container_statement::read_with(&a.path),
            None => crate::container_statement::Stated::Unreadable("embarch-api was not found".to_string()),
        },
    );

    let mut checks = vec![
        check1, check2, check3, check4, check5, check6, check7, check8, check9, check10, check11, check12,
        check13, check14, check15, check16, check17, check18, check19, check20,
    ];
    if matches!(crate::wsl_keepalive::Site::detect(), crate::wsl_keepalive::Site::Wsl(_)) {
        checks.push(check_wsl_keepalive(&crate::wsl_keepalive::Real));
    }
    checks.extend(check_agent_layer(&saved.agent_logins, api.as_ref()));

    let any_fail = checks.iter().any(|c| c.status == Status::Fail);

    if json {
        println!("{}", render_json(&checks, any_fail));
    } else {
        render_human(&checks);
    }

    if any_fail {
        1
    } else {
        0
    }
}

const CHECK_20_NUMBER: u8 = 20;
const CHECK_21_NUMBER: u8 = 21;
const CHECK_22_NUMBER: u8 = 22;

fn check_agent_layer(records: &[crate::agent_layer::AgentLogin], api: Option<&Located>) -> Vec<Check> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
    let plugins_dir = crate::install::canonical_bin_dir().ok().and_then(|b| b.parent().map(|r| r.join("plugins")));
    crate::agent_check::verdicts(records, home.as_deref(), api.map(|a| a.path.as_path()), plugins_dir.as_deref())
        .into_iter()
        .map(agent_verdict_to_check)
        .collect()
}

fn agent_verdict_to_check(v: crate::agent_check::Verdict) -> Check {
    let status = match v.level {
        crate::agent_check::Level::Pass => Status::Pass,
        crate::agent_check::Level::Warn => Status::Warn,
        crate::agent_check::Level::Fail => Status::Fail,
    };
    let mut c = with_code(check(CHECK_22_NUMBER, crate::agent_check::NAME, status, v.detail), v.code);
    c.fix = v.fix;
    c.login = v.login;
    c
}

fn check_wsl_keepalive(host: &dyn crate::wsl_keepalive::Host) -> Check {
    let (status, code, detail, fix) = crate::wsl_keepalive::judge(crate::wsl_keepalive::presence(host));
    let c = with_code(check(CHECK_21_NUMBER, crate::wsl_keepalive::CHECK_NAME, status, detail), code);
    match fix {
        Some(f) => with_fix(c, f),
        None => c,
    }
}

fn recorded_grant() -> bool {
    setup::data_dir_for(TopologyClass::Local)
        .and_then(|d| crate::install_core::read_record(&d).ok().flatten())
        .is_some_and(|r| r.agent_in_container)
}

fn check_container_statement(grant: bool, stated: &crate::container_statement::Stated) -> Check {
    let (status, code, detail, fix) = crate::container_statement::judge(grant, stated);
    let c = with_code(check(CHECK_20_NUMBER, crate::container_statement::CHECK_NAME, status, detail), code);
    match fix {
        Some(f) => with_fix(c, f),
        None => c,
    }
}

// ---- check 19: the tail of Core's log ----------------------------------------

const CHECK_19_NAME: &str = "tail of Core's log";
const LOG_TAIL_LINES: usize = 10;
const LOG_TAIL_JOINER: &str = " | ";

enum LogTailAttempt {
    Skipped(&'static str),
    Ok200(String),
    OtherStatus(u16, String),
    RequestFailed(String),
}

fn judge_log_tail(attempt: LogTailAttempt) -> Check {
    match attempt {
        LogTailAttempt::Skipped(why) => check(19, CHECK_19_NAME, Status::Warn, format!("skipped — {why}")),
        LogTailAttempt::Ok200(body) => {
            let lines: Option<Vec<String>> = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("lines").and_then(|l| l.as_array().cloned()))
                .map(|a| a.iter().filter_map(|l| l.as_str().map(one_line)).collect());
            match lines {
                None => check(
                    19,
                    CHECK_19_NAME,
                    Status::Warn,
                    "Core answered /logs/recent with a body that has no `lines` list",
                ),
                Some(lines) if lines.is_empty() => {
                    check(19, CHECK_19_NAME, Status::Pass, "Core's log has no lines yet")
                }
                Some(lines) => check(
                    19,
                    CHECK_19_NAME,
                    Status::Pass,
                    format!("last {} line(s): {}", lines.len(), lines.join(LOG_TAIL_JOINER)),
                ),
            }
        }
        LogTailAttempt::OtherStatus(status, body) => check(
            19,
            CHECK_19_NAME,
            Status::Warn,
            format!("Core answered /logs/recent with HTTP {status}: {}", one_line(&body)),
        ),
        LogTailAttempt::RequestFailed(e) => check(19, CHECK_19_NAME, Status::Warn, e),
    }
}

async fn check_log_tail(
    probe: &CoreProbe,
    check3: &Check,
    check4: &Check,
    config: Option<&Config>,
) -> Check {
    if check3.status != Status::Pass {
        return judge_log_tail(LogTailAttempt::Skipped("Core isn't reachable (see check 3)"));
    }
    if check4.status != Status::Pass {
        return judge_log_tail(LogTailAttempt::Skipped("the token check didn't pass (see check 4)"));
    }
    let Some(base_url) = &probe.winner_base_url else {
        return judge_log_tail(LogTailAttempt::Skipped("Core isn't reachable (see check 3)"));
    };
    let (token_cfg, token_env) = config
        .map(|c| (c.core.token.clone(), c.core.token_env.clone()))
        .unwrap_or((None, None));
    let token = match embarch_core_client::token_discovery::resolve_token(token_cfg, token_env) {
        Ok(t) => t,
        Err(_) => return judge_log_tail(LogTailAttempt::Skipped("the token check didn't pass (see check 4)")),
    };
    let path = format!("/logs/recent?tail={LOG_TAIL_LINES}");
    match authed_get(base_url, &path, &token, DEVICE_SCAN_GET_TIMEOUT).await {
        Ok((200, body)) => judge_log_tail(LogTailAttempt::Ok200(body)),
        Ok((status, body)) => judge_log_tail(LogTailAttempt::OtherStatus(status, body)),
        Err(e) => judge_log_tail(LogTailAttempt::RequestFailed(e)),
    }
}

// ---- check 18: an installed binary against the checkout it was built in ----

/// What one binary says about the commit it was built from (decision 57).
struct BuildIdentity {
    commit: String,
    dirty: bool,
    source_dir: PathBuf,
}

/// Where a binary's commit stands in the checkout it was built in.
enum Standing {
    /// The checkout's `HEAD` is the binary's commit.
    Current,
    /// `HEAD` contains the commit, `by` commits later.
    Behind { by: u32, head: String },
    /// `HEAD` does not contain the commit: another branch, a rewritten
    /// history, or a checkout reset behind the build.
    NotInCheckout { head: String },
    /// The source directory is not a git checkout on this machine — a
    /// release install, built elsewhere. Nothing to compare.
    NoCheckout,
}

/// One binary's row in check 18.
enum Freshness {
    /// Not located; check 1 already says so.
    NotLocated,
    /// Located, but it names no commit: it predates the stamp, or it was
    /// built outside a checkout. The string says which.
    NoIdentity(String),
    Known(BuildIdentity, Standing),
}

fn short_sha(commit: &str) -> &str {
    commit.get(..8).unwrap_or(commit)
}

/// One binary's sentence, and the code its state carries when it warns.
fn freshness_line(name: &str, f: &Freshness) -> (String, Option<&'static str>) {
    match f {
        Freshness::NotLocated => (format!("{name} not located (see check 1)"), None),
        Freshness::NoIdentity(why) => (format!("{name} names no build commit ({why})"), Some("no-build-identity")),
        Freshness::Known(id, standing) => {
            let built = if id.dirty {
                format!("{}, built with uncommitted changes", short_sha(&id.commit))
            } else {
                short_sha(&id.commit).to_string()
            };
            let dir = id.source_dir.display();
            match standing {
                Standing::Current => (format!("{name} is its checkout's HEAD ({built}, {dir})"), None),
                Standing::Behind { by, head } => (
                    format!(
                        "{name} is {by} commit{} behind its checkout (built {built}, HEAD {}, {dir})",
                        if *by == 1 { "" } else { "s" },
                        short_sha(head)
                    ),
                    Some("behind-checkout"),
                ),
                Standing::NotInCheckout { head } => (
                    format!(
                        "{name}'s commit {built} is not in the history of its checkout's HEAD {} ({dir})",
                        short_sha(head)
                    ),
                    Some("not-in-checkout"),
                ),
                Standing::NoCheckout => (
                    format!("{name} was built from {dir}, which is not a git checkout on this machine ({built})"),
                    None,
                ),
            }
        }
    }
}

/// The order a reader acts on: a binary behind its checkout first.
fn freshness_rank(code: Option<&'static str>) -> u8 {
    match code {
        Some("behind-checkout") => 3,
        Some("not-in-checkout") => 2,
        Some("no-build-identity") => 1,
        _ => 0,
    }
}

/// Check 18 (decision 57). Warns when an installed binary is not the `HEAD`
/// of the checkout it was built in; never fails, because a stale binary still
/// runs and the fix is a rebuild, not a broken machine.
fn judge_build_freshness(rows: &[(&str, Freshness)]) -> Check {
    const NAME: &str = "binaries match their checkouts";
    let mut lines = Vec::new();
    let mut code: Option<&'static str> = None;
    for (name, f) in rows {
        let (line, c) = freshness_line(name, f);
        lines.push(line);
        if freshness_rank(c) > freshness_rank(code) {
            code = c;
        }
    }
    let detail = lines.join("; ");
    match code {
        None => check(18, NAME, Status::Pass, detail),
        Some(c) => with_fix(
            with_code(check(18, NAME, Status::Warn, detail), c),
            "rebuild the binary from its checkout and install it again; an MCP client keeps running the \
             binary it spawned until it reconnects (`/mcp` in Claude Code)",
        ),
    }
}

/// Where `commit` stands in the git checkout at `dir`.
fn standing_in(dir: &Path, commit: &str) -> Standing {
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .arg("--no-optional-locks")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    let Some(head) = git(&["rev-parse", "HEAD"]) else {
        return Standing::NoCheckout;
    };
    if head == commit {
        return Standing::Current;
    }
    if git(&["merge-base", "--is-ancestor", commit, "HEAD"]).is_some() {
        let by = git(&["rev-list", "--count", &format!("{commit}..HEAD")])
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        return Standing::Behind { by, head };
    }
    Standing::NotInCheckout { head }
}

/// Read `commit`, `dirty` and `source_dir` out of what
/// `embarch-api --json versions` printed (`embarch-api` decision 93). Split
/// from the spawn so every shape is testable with no binary on disk, as
/// check 11's reader is.
fn api_build_from_output(ok: bool, stdout: &str) -> Result<BuildIdentity, String> {
    if !ok {
        return Err("`embarch-api --json versions` did not answer, see check 11".to_string());
    }
    let v = serde_json::from_str::<serde_json::Value>(stdout.trim())
        .map_err(|e| format!("`embarch-api --json versions` printed no JSON object: {}", one_line(&e.to_string())))?;
    let Some(commit) = v.get("commit").and_then(|c| c.as_str()) else {
        return Err("it predates embarch-api decision 93".to_string());
    };
    if commit == "unknown" {
        return Err("built outside a git checkout".to_string());
    }
    Ok(BuildIdentity {
        commit: commit.to_string(),
        dirty: v.get("dirty").and_then(|d| d.as_bool()).unwrap_or(false),
        source_dir: PathBuf::from(v.get("source_dir").and_then(|s| s.as_str()).unwrap_or_default()),
    })
}

fn freshness_of(identity: Result<BuildIdentity, String>) -> Freshness {
    match identity {
        Err(why) => Freshness::NoIdentity(why),
        Ok(id) => {
            let standing = standing_in(&id.source_dir, &id.commit);
            Freshness::Known(id, standing)
        }
    }
}

/// This binary's own stamp, from `build.rs`.
fn this_binary_build() -> Result<BuildIdentity, String> {
    let commit = env!("EMBARCH_BUILD_COMMIT");
    if commit == "unknown" {
        return Err("built outside a git checkout".to_string());
    }
    Ok(BuildIdentity {
        commit: commit.to_string(),
        dirty: env!("EMBARCH_BUILD_DIRTY") == "1",
        source_dir: PathBuf::from(env!("EMBARCH_BUILD_SOURCE")),
    })
}

/// Check 18 over the located `embarch-api` and this binary. `embarch-core`
/// is not compared: its `--version` names the commit for a person, nothing
/// machine-readable carries it, and on `wsl-host` it is built from a copy
/// that is not a checkout (decision 57).
fn check_build_freshness(api: Option<&Located>) -> Check {
    let api_row = match api {
        None => Freshness::NotLocated,
        Some(a) => freshness_of(match Command::new(&a.path).args(["--json", "versions"]).output() {
            Ok(o) => api_build_from_output(o.status.success(), &String::from_utf8_lossy(&o.stdout)),
            Err(e) => Err(format!("couldn't run `{} --json versions`: {}", a.path.display(), one_line(&e.to_string()))),
        }),
    };
    judge_build_freshness(&[("embarch-api", api_row), ("embarch", freshness_of(this_binary_build()))])
}

// ---- check 14: the flashing backend each chip family resolves to ------------

/// Asks the located `embarch-core` which program it would flash with
/// (`embarch-core` decision 36).
///
/// **Why this is a `doctor` check and not left to the moment of a flash.**
/// Core refuses to flash an nRF54L part with probe-rs — that family stores
/// code in RRAM, which probe-rs does not model — so it needs a vendor tool
/// (`nrfutil`, `jlink`, `nrfjprog`) that cannot be bundled for licensing
/// reasons and therefore might simply be absent. Discovering that at the
/// moment someone flashes is the worst time; discovering it in `doctor` is
/// the point of `doctor`.
///
/// **It deliberately runs the *located* core binary rather than reasoning
/// here**, which on this suite's own bench means running a Windows `.exe`
/// from WSL2. That is the correct answer rather than an accident: the tool has
/// to exist on the machine running Core, not the machine running `doctor`, and
/// invoking Core's own binary is the only thing that answers the question
/// about the right machine. A second implementation of the search here would
/// be a mirror that drifts — the same mistake `doctor`'s check 8 was
/// refactored out of.
fn check_flash_backend(core: Option<&Located>, class: TopologyClass) -> Check {
    const NAME: &str = "flashing backend available for every chip family";
    let Some(core) = core else {
        // Decision 38: "see check 1" made this check unreadable on the one
        // topology it most needed to answer for — check 1 was itself wrong
        // there, and a reader who followed the pointer learned nothing about
        // flashing. It says what is missing and what would supply it.
        //
        // All three arms below are reachable only when *this run's own*
        // class has no locatable core — i.e. before `setup` has finished for
        // that class, which is the state `doctor` exists to diagnose rather
        // than one anybody runs it a second time from. None is a verdict
        // about flashing; each phrases the same "could not ask Core" for its
        // class, and the wording differs because what a reader should check
        // next differs by class (decision 31, task 032).
        let detail = match class {
            TopologyClass::Remote => {
                "skipped — Core runs on another machine, and only its own binary can say \
                 which flashing program it would resolve there"
            }
            TopologyClass::WslHost => {
                "skipped — no embarch-core binary this host can run: nothing is registered \
                 as the Windows service (`sc.exe qc com.embarch.core`), no copy sits in a \
                 conventional Windows location, and EMBARCH_CORE_EXE is unset"
            }
            TopologyClass::Local => {
                "skipped — no embarch-core binary on this machine to ask; `embarch setup` installs one"
            }
        };
        return with_code(check(14, NAME, Status::Warn, detail), "core-not-located");
    };

    let output = match Command::new(&core.path).arg("flash-backend").output() {
        Ok(o) => o,
        Err(e) => {
            return with_code(
                check(
                    14,
                    NAME,
                    Status::Warn,
                    format!("couldn't run `{} flash-backend`: {e}", core.path.display()),
                ),
                "core-unrunnable",
            )
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut unavailable: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let mut parts = line.split('\t');
        let (Some(chip), Some(backend)) = (parts.next(), parts.next()) else { continue };
        if backend == "UNAVAILABLE" {
            unavailable.push(chip.to_string());
        } else {
            rows.push((chip.to_string(), backend.to_string()));
        }
    }

    if rows.is_empty() && unavailable.is_empty() {
        // An older Core predating the subcommand answers with a clap error.
        return with_code(
            check(
                14,
                NAME,
                Status::Warn,
                "this embarch-core has no `flash-backend` subcommand — it predates embarch-core decision 36 and \
                 will flash every target with probe-rs, including Nordic RRAM parts",
            ),
            "no-flash-backend-subcommand",
        );
    }

    let summary = rows
        .iter()
        .map(|(c, b)| format!("{c}={b}"))
        .collect::<Vec<_>>()
        .join(", ");

    if unavailable.is_empty() {
        return with_code(check(14, NAME, Status::Pass, summary), "every-family-covered");
    }

    with_code(with_fix(
        check(
            14,
            NAME,
            Status::Fail,
            format!("no backend for {}{}{summary}", unavailable.join(", "), if summary.is_empty() { "" } else { " — resolved: " }),
        ),
        // Core's own error already names the tools, the URLs and the override
        // variables; pointing at it beats paraphrasing it into a second place
        // that can go stale.
        format!(
            "install a vendor flashing tool on the machine running embarch-core, then re-run. \
             `{} flash-backend` prints exactly which tools it looked for and where.",
            core.path.display()
        ),
    ), "family-uncovered")
}

fn render_human(checks: &[Check]) {
    for c in checks {
        println!("[{:>2}] {} {} — {}", c.n, c.status.label(), c.name, c.detail);
        if let Some(fix) = &c.fix {
            println!("       fix: {fix}");
        }
    }
}

fn render_json(checks: &[Check], any_fail: bool) -> String {
    let checks_json: Vec<_> = checks
        .iter()
        .map(|c| {
            serde_json::json!({
                "n": c.n,
                "name": c.name,
                "status": c.status.as_str(),
                "detail": c.detail,
                "fix": c.fix,
                "code": c.code,
                "path": c.path,
                "login": c.login,
            })
        })
        .collect();
    serde_json::json!({
        "schema_version": crate::JSON_SCHEMA_VERSION,
        "success": !any_fail,
        "checks": checks_json,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins `doctor --json`'s top-level keys and version, so a dropped key or a
    /// shape change without a `JSON_SCHEMA_VERSION` bump fails here.
    #[test]
    fn check_19_passes_and_renders_each_line_on_one_line() {
        let c = judge_log_tail(LogTailAttempt::Ok200(
            r#"{"lines":["a\nb","\u001b[31mred\u001b[0m"]}"#.to_string(),
        ));
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("a b | red"), "{}", c.detail);
        assert!(!c.detail.contains('\n'));
    }

    #[test]
    fn check_19_skips_saying_why_and_never_fails() {
        for why in ["Core isn't reachable (see check 3)", "the token check didn't pass (see check 4)"] {
            let c = judge_log_tail(LogTailAttempt::Skipped(why));
            assert_eq!(c.status, Status::Warn);
            assert!(c.detail.starts_with("skipped — ") && c.detail.contains(why));
        }
    }

    #[test]
    fn check_19_never_fails_on_a_bad_answer() {
        for a in [
            LogTailAttempt::Ok200("not json".to_string()),
            LogTailAttempt::OtherStatus(500, "boom".to_string()),
            LogTailAttempt::RequestFailed("timed out".to_string()),
        ] {
            assert_eq!(judge_log_tail(a).status, Status::Warn);
        }
        assert_eq!(judge_log_tail(LogTailAttempt::Ok200(r#"{"lines":[]}"#.to_string())).status, Status::Pass);
    }

    #[test]
    fn doctor_json_top_level_keys_and_version_are_pinned() {
        let v: serde_json::Value = serde_json::from_str(&render_json(&[], false)).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["checks", "schema_version", "success"]);
        assert_eq!(v["schema_version"], 2);
        assert_eq!(crate::JSON_SCHEMA_VERSION, 2, "bump the pinned shape tests with the constant");
    }

    #[test]
    fn every_check_object_carries_a_login_key() {
        let c = agent_verdict_to_check(crate::agent_check::no_login_recorded());
        let v: serde_json::Value = serde_json::from_str(&render_json(&[c, check(1, "x", Status::Pass, "y")], false)).unwrap();
        assert_eq!(v["checks"][0]["n"], 22);
        assert_eq!(v["checks"][0]["code"], "no-login-recorded");
        assert!(v["checks"][0]["fix"].as_str().unwrap().starts_with("embarch setup --agent-layer-only"));
        assert_eq!(v["checks"][0]["login"], serde_json::Value::Null);
        assert!(v["checks"][1].as_object().unwrap().contains_key("login"));
    }

    /// The four-file split (`embarch.md` §6) deleted `design.md` and every
    /// `milestone-*.md`; a string naming one — in code *or* in a comment,
    /// since a stale comment misroutes a reader exactly as well as a stale
    /// `Check.detail` misroutes an operator — routes at a `git show`-only
    /// file (task 025). This walks every `.rs` file **directly in `src/`**,
    /// not just this one, and does not skip comments.
    ///
    /// `src/` is flat today (12 files, no subdirectories), so "directly in"
    /// and "under" are the same set — but `read_dir` does not recurse, so the
    /// first module moved into a subdirectory would leave this guard silently
    /// enforcing less than it says. That is the exact shape of the defect
    /// this test was widened to fix, so it is stated rather than assumed.
    ///
    /// Two exemptions, both by construction rather than by pattern:
    /// - this file (`doctor.rs`) is skipped by path, because it necessarily
    ///   contains the forbidden strings right here in its own test;
    /// - a line naming `LEGACY_MARKER` (`install.rs`) is skipped by that
    ///   identifier, because that constant's value must stay byte-for-byte
    ///   equal to a marker line real installs already have in their rc
    ///   files, `design.md` and all — see `install.rs` for why.
    ///
    /// Nothing else is exempt: inserting a forbidden string into a
    /// production line of any other tracked source file must fail this
    /// test.
    #[test]
    fn no_check_text_names_a_document_the_four_file_split_deleted() {
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let this_file = Path::new(file!()).file_name().unwrap().to_str().unwrap().to_string();
        for entry in std::fs::read_dir(&src_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let file_name = path.file_name().unwrap().to_str().unwrap().to_string();
            if file_name == this_file {
                // Self-exempt by path: this very test necessarily contains
                // the strings it forbids everywhere else.
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            // Test code legitimately exercises these strings (e.g.
            // `install.rs`'s legacy-marker regression test); only the
            // production half of each file is in scope.
            let production = source.split("#[cfg(test)]\nmod tests {").next().unwrap();
            for (i, line) in production.lines().enumerate() {
                if line.contains("LEGACY_MARKER") {
                    // Named exemption: `install.rs`'s LEGACY_MARKER must
                    // keep the exact old marker text, `design.md` and all.
                    continue;
                }
                let lower = line.to_ascii_lowercase();
                assert!(
                    !lower.contains("design.md") && !lower.contains("milestone"),
                    "{}:{}: line names a deleted doc: {line:?}",
                    file_name,
                    i + 1
                );
            }
        }
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tempdir() -> TempDir {
        let mut base = std::env::temp_dir();
        base.push(format!(
            "embarch-umbrella-doctor-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        TempDir(base)
    }

    /// 50 attempts 20 ms apart: a ~1 s ceiling on `past_text_file_busy`.
    const TEXT_FILE_BUSY_TRIES: u32 = 50;

    /// A file this test module wrote itself, and then spawns, loses its own
    /// `exec` to `ETXTBSY` about one `cargo test` in twenty (task
    /// `umbrella/019`; seen on both spawn tests below). `std::fs::write`
    /// closes its descriptor before we return, but the suite is
    /// multithreaded: a `fork` in another test thread copies the descriptor
    /// table while that write is still open, and Linux refuses to `exec` a
    /// file any process holds open for writing until that copy is gone.
    ///
    /// Nothing on this side closes that window — the descriptor belongs to a
    /// process we did not start and cannot wait on — so the spawn is retried
    /// while its verdict is "Text file busy". The copy dies at the other
    /// child's own `exec`, microseconds later, so a retry beats it where
    /// writing more carefully only narrows it.
    ///
    /// **What the bound costs.** After `TEXT_FILE_BUSY_TRIES` the last
    /// verdict is returned unchanged, so a *genuine* `ETXTBSY` — a binary
    /// truly held open for writing — still fails the assertion, with the same
    /// message, up to a second later. It is never masked into a pass and
    /// never turned into a hang.
    fn past_text_file_busy<T>(mut spawn: impl FnMut() -> T, verdict: impl Fn(&T) -> Option<&str>) -> T {
        for _ in 1..TEXT_FILE_BUSY_TRIES {
            let out = spawn();
            if !verdict(&out).is_some_and(|why| why.contains("Text file busy")) {
                return out;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        spawn()
    }

    /// The bound, asserted rather than only described: a busy that clears is
    /// retried past, and one that never clears is still returned — the same
    /// verdict, later, never a pass and never a hang.
    #[test]
    fn a_text_file_busy_spawn_is_retried_until_it_clears_and_no_further() {
        fn err(r: &Result<u32, String>) -> Option<&str> {
            r.as_ref().err().map(String::as_str)
        }

        let tries = std::cell::Cell::new(0u32);
        let cleared = past_text_file_busy(
            || {
                tries.set(tries.get() + 1);
                if tries.get() < 3 {
                    Err("couldn't start `x`: Text file busy (os error 26)".to_string())
                } else {
                    Ok(17)
                }
            },
            err,
        );
        assert_eq!(cleared, Ok(17));
        assert_eq!(tries.get(), 3);

        let tries = std::cell::Cell::new(0u32);
        let stuck = past_text_file_busy(
            || {
                tries.set(tries.get() + 1);
                Err::<u32, String>("couldn't start `x`: Text file busy (os error 26)".to_string())
            },
            err,
        );
        assert!(stuck.unwrap_err().contains("Text file busy"));
        assert_eq!(tries.get(), TEXT_FILE_BUSY_TRIES);

        // Any other failure is not retried at all.
        let tries = std::cell::Cell::new(0u32);
        let denied = past_text_file_busy(
            || {
                tries.set(tries.get() + 1);
                Err::<u32, String>("couldn't start `x`: Permission denied".to_string())
            },
            err,
        );
        assert!(denied.is_err());
        assert_eq!(tries.get(), 1);
    }

    // ---- check 2: service installed and running -----------------------------

    fn a_reached_probe(class: TopologyClass) -> CoreProbe {
        CoreProbe {
            winner_base_url: Some("http://127.0.0.1:4884".to_string()),
            winner_class: Some(class),
            attempts: Vec::new(),
        }
    }

    fn nothing_answered_probe() -> CoreProbe {
        CoreProbe {
            winner_base_url: None,
            winner_class: None,
            attempts: Vec::new(),
        }
    }

    #[test]
    fn check_2_passes_whenever_something_answered_whatever_class_it_is() {
        let core = a_located("/usr/local/bin/embarch-core", false);
        for class in [TopologyClass::Local, TopologyClass::WslHost, TopologyClass::Remote] {
            let c = check_service(&a_reached_probe(class), None, None, Some(&core));
            assert_eq!(c.status, Status::Pass);
        }
    }

    #[test]
    fn check_2_names_config_host_as_the_remote_evidence() {
        let c = check_service(&nothing_answered_probe(), Some("bench.local"), None, None);
        assert_eq!(c.status, Status::Fail);
        assert!(
            c.detail.contains("inferred `remote` from `config.core.host` of `bench.local`"),
            "{}",
            c.detail
        );
        assert!(c.fix.as_deref().unwrap().contains("that machine's step"));
    }

    /// The bug this task exists for: a `saved.host` left over from an
    /// earlier `setup`, with no `config.core.host` to explain it, used to
    /// render the same bare "not reachable" a genuinely down Core would. The
    /// detail now says which input it read and where it came from — without
    /// changing the verdict or the fix line, which `saved.host` still drives
    /// exactly as before.
    #[test]
    fn check_2_names_a_sticky_saved_host_as_the_remote_evidence() {
        let c = check_service(&nothing_answered_probe(), None, Some("bench.local"), None);
        assert_eq!(c.status, Status::Fail);
        assert!(
            c.detail.contains(
                "inferred `remote` from a saved `--host` of `bench.local`, recorded by an \
                 earlier `setup`"
            ),
            "{}",
            c.detail
        );
        // Unchanged: the fix line still names "another machine", the same
        // sentence check 2 has always printed for `remote`.
        assert!(c.fix.as_deref().unwrap().contains("that machine's step"));
    }

    /// `config.core.host` wins the naming when both are present — it is what
    /// `infer_class` itself reads first (`host = config_host.or(saved_host)`).
    #[test]
    fn check_2_prefers_config_host_over_a_saved_host_when_both_are_set() {
        let c = check_service(
            &nothing_answered_probe(),
            Some("current.local"),
            Some("stale.local"),
            None,
        );
        assert!(c.detail.contains("`config.core.host` of `current.local`"));
        assert!(!c.detail.contains("stale.local"));
    }

    #[test]
    fn check_2_fails_wsl_host_with_no_host_override_and_a_windows_binary() {
        let win_core = a_located("/mnt/c/Program Files/embarch/embarch-core.exe", true);
        let c = check_service(&nothing_answered_probe(), None, None, Some(&win_core));
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("inferred `wsl-host`"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("elevated Windows"));
    }

    #[test]
    fn check_2_fails_local_with_no_host_override_and_a_local_binary() {
        let core = a_located("/usr/local/bin/embarch-core", false);
        let c = check_service(&nothing_answered_probe(), None, None, Some(&core));
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("inferred `local`"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("sudo"));
    }

    #[test]
    fn check_2_fails_no_binary_found_regardless_of_the_class_it_inferred() {
        let c = check_service(&nothing_answered_probe(), None, None, None);
        assert_eq!(c.status, Status::Fail);
        // No host and no binary infers `local` (setup::infer_class's default),
        // and the detail still says so — it is the fix line, not the
        // detail, that special-cases "no binary located".
        assert!(c.detail.contains("inferred `local`"), "{}", c.detail);
        assert_eq!(
            c.fix.as_deref(),
            Some("embarch-core not found — run `embarch setup` first.")
        );
    }

    // ---- check 5: attached-but-not-permitted (decision 18) -----------------

    fn usb_device(root: &Path, name: &str, vid: &str, product: Option<&str>) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        // The kernel writes a trailing newline; parsing has to survive it.
        std::fs::write(dir.join("idVendor"), format!("{vid}\n")).unwrap();
        if let Some(p) = product {
            std::fs::write(dir.join("product"), format!("{p}\n")).unwrap();
        }
    }

    fn status_host_version(body: &str) -> Option<u32> {
        judge_token(TokenAttempt::Ok200(body.to_string())).1.unwrap().host_type_schema_version
    }

    #[test]
    fn status_schema_version_reads_new_key_old_key_and_prefers_new() {
        assert_eq!(status_host_version(r#"{"probes":[],"study_designer_schema_version":16}"#), Some(16));
        assert_eq!(status_host_version(r#"{"probes":[],"host_type_schema_version":17}"#), Some(17));
        assert_eq!(
            status_host_version(r#"{"probes":[],"host_type_schema_version":17,"study_designer_schema_version":16}"#),
            Some(17)
        );
        assert_eq!(status_host_version(r#"{"probes":[]}"#), None);
    }

    fn no_probes() -> AuthedStatus {
        AuthedStatus {
            probes: Vec::new(),
            host_type_schema_version: None,
            core_version: None,
            binary_sha256: None,
        }
    }

    #[test]
    fn check_5_fails_when_a_probe_is_on_the_bus_and_core_enumerated_none() {
        let dir = tempdir();
        usb_device(dir.path(), "1-2", "1366", Some("J-Link"));
        usb_device(dir.path(), "1-2:1.0", "", None); // an interface, no real idVendor
        let scan = UsbScan::Scanned(scan_usb_debug_probes(dir.path()));
        let c = check_probes(Some(&no_probes()), &scan);
        assert_eq!(c.status, Status::Fail);
        assert_eq!(c.code, Some("probe-not-permitted"));
        assert!(c.detail.contains("J-Link"), "{}", c.detail);
        let fix = c.fix.unwrap();
        assert!(fix.contains("udev"), "{fix}");
        assert!(fix.contains("udevadm"), "{fix}");
    }

    #[test]
    fn check_5_stays_a_warn_when_the_bus_holds_no_probe_vendor() {
        let dir = tempdir();
        usb_device(dir.path(), "1-1", "046d", Some("Webcam")); // Logitech, not a probe
        let scan = UsbScan::Scanned(scan_usb_debug_probes(dir.path()));
        let c = check_probes(Some(&no_probes()), &scan);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("no-probe-found"));
        assert!(c.fix.is_none());
    }

    #[test]
    fn ftdi_is_not_a_probe_vendor_because_every_serial_cable_shares_it() {
        let dir = tempdir();
        usb_device(dir.path(), "1-1", "0403", Some("FT232R USB UART"));
        assert!(scan_usb_debug_probes(dir.path()).is_empty());
    }

    #[test]
    fn a_missing_sysfs_tree_reads_as_an_empty_bus_not_an_error() {
        let dir = tempdir();
        assert!(scan_usb_debug_probes(&dir.path().join("no-such-thing")).is_empty());
    }

    #[test]
    fn the_usb_scan_only_runs_on_linux_with_core_on_this_machine() {
        // The one assertion that has to hold on all three hosts: macOS and
        // Windows never scan, so decision 18 leaves them exactly as they were.
        // Not under WSL2, so `class == Local` is unambiguous on its own.
        let local = usb_scan_for(Some(TopologyClass::Local), None, false);
        if cfg!(target_os = "linux") {
            assert!(matches!(local, UsbScan::Scanned(_)));
        } else {
            assert_eq!(local, UsbScan::NotLinux);
        }
        for elsewhere in [TopologyClass::WslHost, TopologyClass::Remote] {
            let expected =
                if cfg!(target_os = "linux") { UsbScan::CoreElsewhere } else { UsbScan::NotLinux };
            assert_eq!(usb_scan_for(Some(elsewhere), None, false), expected);
        }
    }

    #[test]
    fn under_wsl2_a_local_winner_alone_does_not_scan_decision_30() {
        // Mirrored networking makes a Windows-hosted Core answer at loopback
        // exactly like a guest-hosted one (decision 30) — `winner_class ==
        // Local` cannot tell them apart, and no `embarch-core` binary was
        // located either, which `core_belongs_to` already reads as "assume
        // the Windows host" for the same reason. Scanning this bus would be
        // a confident verdict about the wrong machine.
        let scan = usb_scan_for(Some(TopologyClass::Local), None, true);
        if cfg!(target_os = "linux") {
            assert_eq!(scan, UsbScan::CoreElsewhere);
        } else {
            assert_eq!(scan, UsbScan::NotLinux);
        }
    }

    #[test]
    fn under_wsl2_a_native_linux_located_core_does_scan() {
        // A genuinely located native Linux `embarch-core` (not reached
        // through WSL2 interop) is real evidence Core is on this machine,
        // even under WSL2 — e.g. a guest-local install with a probe passed
        // in via usbipd.
        let native = a_located("/usr/local/bin/embarch-core", false);
        let scan = usb_scan_for(Some(TopologyClass::Local), Some(&native), true);
        if cfg!(target_os = "linux") {
            assert!(matches!(scan, UsbScan::Scanned(_)));
        } else {
            assert_eq!(scan, UsbScan::NotLinux);
        }
    }

    #[test]
    fn under_wsl2_a_windows_exe_located_core_does_not_scan() {
        // The located binary is real, but it is the Windows service's exe
        // reached through interop — the same ambiguity as no binary at all,
        // not evidence Core enumerates on this Linux guest's own bus.
        let windows = a_located("/mnt/c/Program Files/embarch/embarch-core.exe", true);
        let scan = usb_scan_for(Some(TopologyClass::Local), Some(&windows), true);
        if cfg!(target_os = "linux") {
            assert_eq!(scan, UsbScan::CoreElsewhere);
        } else {
            assert_eq!(scan, UsbScan::NotLinux);
        }
    }

    #[test]
    fn check_5_on_a_non_linux_host_keeps_the_original_warn_wording() {
        let c = check_probes(Some(&no_probes()), &UsbScan::NotLinux);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("no-probe-unchecked"));
        assert_eq!(c.detail, "no probes reported — fine if none is plugged in right now");
        assert!(c.fix.is_none());
    }

    #[test]
    fn check_5_says_so_when_core_enumerates_on_another_machine() {
        let c = check_probes(Some(&no_probes()), &UsbScan::CoreElsewhere);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("no-probe-unchecked"));
        assert!(c.detail.contains("another machine"), "{}", c.detail);
    }

    #[test]
    // Named for what it pins: the *verdict*, not the syscall. `usb_scan_for`
    // runs in the driver before the probe count is ever consulted, so the
    // sysfs read does happen when Core reports probes — decision 18's "after
    // zero probes are reported" describes the verdict only.
    fn check_5_verdict_ignores_the_usb_scan_when_core_reports_a_probe() {
        let authed = AuthedStatus {
            probes: vec![serde_json::json!({"identifier": "whatever"})],
            host_type_schema_version: None,
            core_version: None,
            binary_sha256: None,
        };
        let dir = tempdir();
        usb_device(dir.path(), "1-2", "1366", Some("J-Link"));
        let scan = UsbScan::Scanned(scan_usb_debug_probes(dir.path()));
        let c = check_probes(Some(&authed), &scan);
        assert_eq!(c.status, Status::Pass);
        assert_eq!(c.code, Some("probes-present"));
    }

    #[test]
    fn check_5_skips_distinguishably_when_there_is_no_authenticated_status() {
        let c = check_probes(None, &UsbScan::CoreElsewhere);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("no-status"));
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git").args(args).current_dir(dir).status().unwrap();
        assert!(status.success(), "git {args:?} failed in {}", dir.display());
    }

    fn init_repo(dir: &Path) {
        git(dir, &["init", "-q"]);
        git(dir, &["config", "user.email", "test@example.com"]);
        git(dir, &["config", "user.name", "test"]);
        std::fs::write(dir.join("f.txt"), "1").unwrap();
        git(dir, &["add", "f.txt"]);
        git(dir, &["commit", "-q", "-m", "first"]);
    }

    #[test]
    fn dev_bench_repo_path_env_override_beats_saved_state() {
        let saved = state::State { dev_bench_repo_path: Some(PathBuf::from("/saved/path")), ..Default::default() };
        assert_eq!(
            dev_bench_repo_path_from(Some("/env/path"), &saved),
            Some(PathBuf::from("/env/path"))
        );
    }

    #[test]
    fn dev_bench_repo_path_falls_back_to_saved_state_with_no_override() {
        let saved = state::State { dev_bench_repo_path: Some(PathBuf::from("/saved/path")), ..Default::default() };
        assert_eq!(dev_bench_repo_path_from(None, &saved), Some(PathBuf::from("/saved/path")));
    }

    #[test]
    fn dev_bench_repo_path_is_none_when_neither_is_set() {
        assert_eq!(dev_bench_repo_path_from(None, &state::State::default()), None);
    }

    #[test]
    fn git_describe_matches_the_same_invocation_dev_bench_builds_with() {
        let dir = tempdir();
        init_repo(dir.path());
        let described = git_describe(dir.path()).unwrap();
        // No tag exists, so `--always` falls back to the abbreviated commit
        // hash — exactly what embarch-dev-bench/app/CMakeLists.txt embeds as
        // APP_FIRMWARE_VERSION for an untagged checkout.
        assert!(!described.is_empty());
        assert!(!described.contains("dirty"));
    }

    #[test]
    fn git_describe_flags_an_uncommitted_change_as_dirty() {
        let dir = tempdir();
        init_repo(dir.path());
        std::fs::write(dir.path().join("f.txt"), "2").unwrap();
        let described = git_describe(dir.path()).unwrap();
        assert!(described.ends_with("-dirty"));
    }

    #[test]
    fn git_describe_errors_outside_a_git_checkout() {
        let dir = tempdir();
        assert!(git_describe(dir.path()).is_err());
    }

    #[test]
    fn git_object_known_is_true_for_the_repos_own_head() {
        let dir = tempdir();
        init_repo(dir.path());
        let head = git_describe(dir.path()).unwrap();
        assert!(git_object_known(dir.path(), &head));
    }

    #[test]
    fn git_object_known_is_false_for_a_hash_no_history_rewrite_left_behind() {
        let dir = tempdir();
        init_repo(dir.path());
        // Same shape `--abbrev=8` produces, but not a commit this repo has —
        // umbrella/037's exact finding: a firmware_version whose history was
        // rewritten out from under the checkout it was built from.
        assert!(!git_object_known(dir.path(), "49958d34"));
    }

    #[test]
    fn git_object_known_strips_the_dirty_suffix_and_the_tag_prefix() {
        let dir = tempdir();
        init_repo(dir.path());
        let head = git_describe(dir.path()).unwrap();
        assert!(git_object_known(dir.path(), &format!("{head}-dirty")));
        // A lightweight tag doesn't change `git describe`'s output (no
        // `--tags` flag, matching `git_describe`'s own invocation), so make
        // it annotated to actually exercise the `<tag>-<n>-g<hash>` form.
        git(dir.path(), &["tag", "-a", "v1.0", "-m", "v1.0"]);
        std::fs::write(dir.path().join("f.txt"), "2").unwrap();
        git(dir.path(), &["add", "f.txt"]);
        git(dir.path(), &["commit", "-q", "-m", "second"]);
        let described = git_describe(dir.path()).unwrap();
        assert!(described.starts_with("v1.0-1-g"), "{described}");
        assert!(git_object_known(dir.path(), &described));
    }

    #[test]
    fn check_13_fails_with_a_fix_when_no_checkout_is_configured() {
        let ack = HelloAck {
            schema_version: Some(15),
            compatible: Some(true),
            dev_bench_version: Some("abc12345".to_string()),
            raw: "{}".to_string(),
        };
        let c = check_firmware_version(&HelloOutcome::Answered(ack), &state::State::default());
        assert_eq!(c.status, Status::Fail);
        assert_eq!(c.code, Some("not-configured"));
        assert!(c.fix.unwrap().contains("setup --dev-bench-repo"));
    }

    #[test]
    fn check_13_distinguishes_stale_from_unresolvable() {
        let dir = tempdir();
        init_repo(dir.path());
        let head = git_describe(dir.path()).unwrap();
        let saved = state::State { dev_bench_repo_path: Some(dir.path().to_path_buf()), ..Default::default() };

        // Matches: pass.
        let matching = check_firmware_version(
            &HelloOutcome::Answered(HelloAck {
                schema_version: Some(15),
                compatible: Some(true),
                dev_bench_version: Some(head.clone()),
                raw: "{}".to_string(),
            }),
            &saved,
        );
        assert_eq!(matching.status, Status::Pass);
        assert_eq!(matching.code, Some("match"));

        // An older commit still in this history: an ordinary stale mismatch.
        let first_commit = head.clone();
        std::fs::write(dir.path().join("f.txt"), "2").unwrap();
        git(dir.path(), &["add", "f.txt"]);
        git(dir.path(), &["commit", "-q", "-m", "second"]);
        let stale = check_firmware_version(
            &HelloOutcome::Answered(HelloAck {
                schema_version: Some(15),
                compatible: Some(true),
                dev_bench_version: Some(first_commit),
                raw: "{}".to_string(),
            }),
            &saved,
        );
        assert_eq!(stale.status, Status::Fail);
        assert_eq!(stale.code, Some("stale"));
        assert!(stale.fix.unwrap().contains("rebuild and reflash"));

        // A hash this history never contained at all: an unresolvable id,
        // reported as such rather than as an ordinary mismatch.
        let unresolvable = check_firmware_version(
            &HelloOutcome::Answered(HelloAck {
                schema_version: Some(15),
                compatible: Some(true),
                dev_bench_version: Some("49958d34".to_string()),
                raw: "{}".to_string(),
            }),
            &saved,
        );
        assert_eq!(unresolvable.status, Status::Fail);
        assert_eq!(unresolvable.code, Some("unresolvable"));
        assert!(unresolvable.detail.contains("not a commit"));
    }

    /// `embarch-core` decision 108 serves the bench's build as
    /// `dev_bench_version`. That key is the one read; the old
    /// `firmware_version` is never taken in its place, because on a `Study`
    /// that name is the DUT's.
    #[test]
    fn check_13_reads_dev_bench_version_and_never_falls_back_to_firmware_version() {
        let renamed = parse_hello_ack(
            r#"{"schema_version":15,"compatible":true,"dev_bench_version":"g1a2b3c4"}"#.to_string(),
        );
        assert_eq!(renamed.dev_bench_version.as_deref(), Some("g1a2b3c4"));

        let older_core = parse_hello_ack(
            r#"{"schema_version":15,"compatible":true,"firmware_version":"g1a2b3c4"}"#.to_string(),
        );
        assert_eq!(older_core.schema_version, Some(15));
        assert_eq!(older_core.compatible, Some(true));
        assert_eq!(older_core.dev_bench_version, None);
    }

    /// A Core older than decision 108 leaves check 13 nothing to compare: a
    /// warn that names the cause and the fix, never a pass and never a stale
    /// verdict against a value it did not read.
    #[test]
    fn check_13_warns_naming_the_rename_when_core_sends_no_dev_bench_version() {
        let dir = tempdir();
        init_repo(dir.path());
        let saved = state::State { dev_bench_repo_path: Some(dir.path().to_path_buf()), ..Default::default() };
        let older_core = parse_hello_ack(
            r#"{"schema_version":15,"compatible":true,"firmware_version":"g1a2b3c4"}"#.to_string(),
        );

        let c = check_firmware_version(&HelloOutcome::Answered(older_core), &saved);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, None);
        assert!(c.detail.contains("no dev_bench_version"), "{}", c.detail);
        assert!(c.detail.contains("embarch-core decision 108"), "{}", c.detail);
        assert!(c.fix.unwrap().contains("deploy-core"));
    }

    #[test]
    fn check_13_verdicts_built_from_dev_bench_version_never_name_firmware_version() {
        let dir = tempdir();
        init_repo(dir.path());
        let head = git_describe(dir.path()).unwrap();
        let saved = state::State { dev_bench_repo_path: Some(dir.path().to_path_buf()), ..Default::default() };
        let hello = |v: &str| {
            HelloOutcome::Answered(HelloAck {
                schema_version: Some(15),
                compatible: Some(true),
                dev_bench_version: Some(v.to_string()),
                raw: "{}".to_string(),
            })
        };
        let mut details = vec![check_firmware_version(&hello(&head), &saved).detail];
        details.push(check_firmware_version(&hello("49958d34"), &saved).detail);
        std::fs::write(dir.path().join("f.txt"), "2").unwrap();
        git(dir.path(), &["add", "f.txt"]);
        git(dir.path(), &["commit", "-q", "-m", "second"]);
        details.push(check_firmware_version(&hello(&head), &saved).detail);
        std::fs::write(dir.path().join("f.txt"), "dirty").unwrap();
        let dirty_head = git_describe(dir.path()).unwrap();
        let clean = dirty_head.strip_suffix("-dirty").unwrap().to_string();
        details.push(check_firmware_version(&hello(&clean), &saved).detail);
        for detail in details {
            assert!(detail.contains("dev_bench_version"), "{detail}");
            assert!(!detail.contains("firmware_version"), "{detail}");
        }
    }

    #[test]
    fn check_13_a_busy_bench_is_a_warn_naming_the_holder_not_a_failure() {
        for (status, body) in [
            (503u16, "hw_lock held by POST /flash; GET /dev-bench/hello refused after waiting 500ms"),
            (409, "dev-bench link is busy: POST /study is holding it"),
        ] {
            let c = check_firmware_version(
                &HelloOutcome::Busy { status, body: body.to_string() },
                &state::State::default(),
            );
            assert_eq!(c.status, Status::Warn);
            assert_eq!(c.code, Some("busy"));
            assert!(c.detail.contains("busy") && c.detail.contains(body), "{}", c.detail);
            assert!(c.detail.contains(&format!("HTTP {status}")), "{}", c.detail);
        }
        // 502 and the like stay the generic skip, not "busy".
        let c = check_firmware_version(
            &HelloOutcome::Unavailable("HTTP 502: x".to_string()),
            &state::State::default(),
        );
        assert_eq!(c.code, None);
    }

    #[test]
    fn check_13_a_dirty_checkout_against_a_clean_bench_is_not_stale() {
        let dir = tempdir();
        init_repo(dir.path());
        let head = git_describe(dir.path()).unwrap();
        let saved = state::State { dev_bench_repo_path: Some(dir.path().to_path_buf()), ..Default::default() };
        let hello = |v: &str| {
            HelloOutcome::Answered(HelloAck {
                schema_version: Some(15),
                compatible: Some(true),
                dev_bench_version: Some(v.to_string()),
                raw: "{}".to_string(),
            })
        };
        std::fs::write(dir.path().join("f.txt"), "dirty").unwrap();
        assert!(git_describe(dir.path()).unwrap().ends_with("-dirty"));

        let c = check_firmware_version(&hello(&head), &saved);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("dirty-checkout"));
        assert!(c.detail.contains("matches HEAD"), "{}", c.detail);
        assert!(c.fix.unwrap().contains("commit or stash"));

        // Dirty against dirty on the same commit passes, and proves no more.
        let c = check_firmware_version(&hello(&format!("{head}-dirty")), &saved);
        assert_eq!(c.status, Status::Pass);
        assert_eq!(c.code, Some("match"));

        // Following the fix clears it.
        git(dir.path(), &["checkout", "--", "f.txt"]);
        let c = check_firmware_version(&hello(&head), &saved);
        assert_eq!(c.code, Some("match"));
    }

    #[test]
    fn check_2_fix_lines_carry_the_bind_setup_passes_for_the_class() {
        let win_core = a_located("/mnt/c/Program Files/embarch/embarch-core.exe", true);
        let c = check_service(&nothing_answered_probe(), None, None, Some(&win_core));
        let bind = embarch_topology::software::recommended_bind_address(TopologyClass::WslHost);
        assert!(c.fix.unwrap().contains(&format!("install --service --bind {bind}")));
        let c = check_service(&nothing_answered_probe(), Some("bench.local"), None, None);
        let bind = embarch_topology::software::recommended_bind_address(TopologyClass::Remote);
        assert!(c.fix.unwrap().contains(&format!("install --service --bind {bind}")));
    }

    // The three UNC round-trip tests that lived here went with check 9's
    // `artifact_path_for_core` half (suite task 038). They pinned
    // `unc_to_wsl_path`/`init::wsl_unc_path`, and both functions are gone —
    // nothing in this crate computes or reads a Windows-visible form of a
    // WSL2 path any more, because `embarch-api` uploads the bytes instead
    // (`embarch-api` decision 15, `decisions/core-link.md`).

    #[test]
    fn resolve_program_finds_an_absolute_path() {
        // /bin/sh (or its equivalent) exists on every unix test runner this
        // crate builds on.
        let sh = if cfg!(unix) { "/bin/sh" } else { "C:\\Windows\\System32\\cmd.exe" };
        assert_eq!(resolve_program(sh, Path::new("/")), Some(PathBuf::from(sh)));
    }

    #[test]
    fn resolve_program_reports_missing_absolute_path() {
        assert_eq!(resolve_program("/no/such/binary-xyz", Path::new("/")), None);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_program_searches_path_for_a_bare_name() {
        // `sh` is on PATH in any environment this test runs in.
        assert!(resolve_program("sh", Path::new("/")).is_some());
    }

    #[test]
    fn chip_placeholder_is_caught() {
        let projects = vec![sample_project("fw", "CHANGE-ME")];
        let c = check_chip(&projects, None, None);
        assert_eq!(c.status, Status::Fail);
        assert!(c.fix.is_some());
    }

    #[test]
    fn a_real_chip_passes() {
        let projects = vec![sample_project("fw", "nRF54L15_M33")];
        let c = check_chip(&projects, None, None);
        assert_eq!(c.status, Status::Pass);
    }

    // ---- check 6: decoding embarch-api's own `list-projects` verdict --------

    #[test]
    fn embarch_api_accepting_the_config_is_ok() {
        let out = r#"{"success": true, "projects": ["fw"]}"#;
        assert_eq!(api_config_verdict_from_output(Some(0), out), LoaderVerdict::Ok);
    }

    #[test]
    fn embarch_api_refusing_the_config_carries_its_own_reason() {
        let out = r#"{"success": false, "error": "project 'fw' has no chip"}"#;
        assert_eq!(
            api_config_verdict_from_output(Some(1), out),
            LoaderVerdict::Rejected("project 'fw' has no chip".to_string())
        );
    }

    #[test]
    fn a_clap_rejection_of_list_projects_is_unanswerable_not_a_verdict() {
        assert!(matches!(
            api_config_verdict_from_output(Some(2), ""),
            LoaderVerdict::Unanswerable(_)
        ));
    }

    #[test]
    fn non_json_stdout_from_list_projects_is_unanswerable() {
        assert!(matches!(
            api_config_verdict_from_output(Some(0), "not json\n"),
            LoaderVerdict::Unanswerable(_)
        ));
    }

    #[test]
    fn a_json_object_without_success_from_list_projects_is_unanswerable() {
        assert!(matches!(
            api_config_verdict_from_output(Some(0), r#"{"projects": []}"#),
            LoaderVerdict::Unanswerable(_)
        ));
    }

    /// `check_config` with no located `embarch-api`: falls back to the
    /// permissive local mirror, never claiming an authoritative Pass/Fail —
    /// the config still parses under this mirror, so the fallback is a
    /// Warn, not a Pass.
    #[test]
    fn no_located_api_falls_back_to_a_warn_not_a_pass() {
        let cfg = tempdir();
        let path = cfg.path().join("embarch.toml");
        std::fs::write(
            &path,
            "[core]\nbase_url = \"auto\"\n\n[[projects]]\nname = \"fw\"\n\
             source_path = \"/repo\"\nbuild_command = [\"west\", \"build\"]\n\
             artifact_path = \"build/zephyr/zephyr.hex\"\nchip = \"CHANGE-ME\"\n\
             flash_format = \"hex\"\n",
        )
        .unwrap();
        let (check, config) = check_config(Some(&path), None);
        assert_eq!(check.status, Status::Warn);
        assert!(config.is_some());
    }

    /// A retired key (`embarch-api` decision 53) is refused by this mirror
    /// too, so the fallback path (no `embarch-api` located) still catches it
    /// rather than reporting a clean parse.
    #[test]
    fn a_retired_targets_key_fails_the_local_mirror_too() {
        let cfg = tempdir();
        let path = cfg.path().join("embarch.toml");
        std::fs::write(
            &path,
            "[core]\nbase_url = \"auto\"\n\n[[projects]]\nname = \"fw\"\n\
             source_path = \"/repo\"\nbuild_command = [\"west\", \"build\"]\n\
             artifact_path = \"build/zephyr/zephyr.hex\"\nchip = \"CHANGE-ME\"\n\
             flash_format = \"hex\"\n\n[[projects.targets]]\nboard = \"x\"\n",
        )
        .unwrap();
        let (check, config) = check_config(Some(&path), None);
        assert_eq!(check.status, Status::Fail);
        assert!(config.is_none());
    }

    // ---- check 8: decoding embarch-api's own listing (decision 17's
    // amendment) -------------------------------------------------------------

    #[test]
    fn a_target_list_is_counted_from_its_array() {
        let out = r#"{"success": true, "targets": [{"board": "a"}, {"board": "b"}],
                      "snippets_by_app": {}, "default_snippets": []}"#;
        assert_eq!(api_targets_from_output(Some(0), out), TargetAnswer::Count(2));
    }

    /// The state the check exists to catch, and the one the old local
    /// scanner could not reach: a structurally Zephyr-shaped repo whose
    /// declared targets are not actually backed by files. It counted the
    /// declared default revision as backed unconditionally, so it returned
    /// zero only for an empty `boards/` or `app/`.
    #[test]
    fn an_empty_target_list_is_a_real_zero() {
        assert_eq!(
            api_targets_from_output(Some(0), r#"{"success": true, "targets": []}"#),
            TargetAnswer::Count(0)
        );
    }

    /// A failed `list-targets` still prints its object on stdout and exits
    /// 1, so a non-zero exit is an answer, not a lost one.
    #[test]
    fn a_refused_listing_carries_embarch_apis_own_reason() {
        let out = r#"{"success": false, "error": "no board.yml under boards/"}"#;
        assert_eq!(
            api_targets_from_output(Some(1), out),
            TargetAnswer::Rejected("no board.yml under boards/".to_string())
        );
    }

    #[test]
    fn a_clap_rejection_is_unanswerable_not_a_verdict() {
        assert!(matches!(
            api_targets_from_output(Some(2), ""),
            TargetAnswer::Unanswerable(_)
        ));
    }

    #[test]
    fn non_json_stdout_is_unanswerable() {
        assert!(matches!(
            api_targets_from_output(Some(0), "3 targets\n"),
            TargetAnswer::Unanswerable(_)
        ));
    }

    /// An object with neither `success: false` nor a `targets` array is a
    /// contract this binary does not recognise — a warn naming that, never
    /// a silent pass.
    #[test]
    fn a_json_object_without_targets_is_unanswerable() {
        assert!(matches!(
            api_targets_from_output(Some(0), r#"{"success": true, "projects": []}"#),
            TargetAnswer::Unanswerable(_)
        ));
    }

    /// A zephyr-west project with nothing to ask warns; it must not pass on
    /// the strength of having asked nobody, and must not fail as though the
    /// repo were the problem.
    #[test]
    fn a_zephyr_west_project_warns_when_embarch_api_is_not_located() {
        let mut p = sample_project("fw", "nRF54L15_M33");
        p.discovery = embarch_firmware_build::config::Discovery::ZephyrWest;
        p.chip = None;
        let c = check_chip(&[p], None, None);
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("embarch-api not located"));
    }

    // ---- check 11: the comparison, with every number injected ---------------
    //
    // decision 33: this is the boundary the check exists at, and it is
    // reachable with no Core, no bench and no network — which is the whole
    // reason the numbers are threaded in as a struct rather than fetched
    // inside the check.

    /// The common case: `embarch` and the located `embarch-api` agree, so the
    /// fourth number (decision 36) is quiet and the matrix under test is the
    /// Core-versus-api one.
    fn versions<'a>(
        core_host: Result<u32, &'a str>,
        api_host: u32,
        bench_wire: Result<(u32, Option<bool>), &'a str>,
    ) -> SchemaVersions<'a> {
        SchemaVersions {
            core_host,
            api_host: Ok(api_host),
            umbrella_host: api_host,
            bench_wire,
        }
    }

    #[test]
    fn matching_host_versions_and_an_accepted_bench_pass() {
        let c = judge_schema_versions(&versions(Ok(17), 17, Ok((15, Some(true)))));
        assert_eq!(c.status, Status::Pass);
        // Every number is in the message, never a hardcoded string.
        assert!(c.detail.contains("v17"), "{}", c.detail);
        assert!(c.detail.contains("v15"), "{}", c.detail);
        assert!(c.fix.is_none());
    }

    #[test]
    fn a_host_version_disagreement_fails_and_names_both_numbers() {
        let c = judge_schema_versions(&versions(Ok(16), 17, Ok((15, Some(true)))));
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("v16") && c.detail.contains("v17"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("deploy-core"));
    }

    #[test]
    fn a_bench_core_refuses_fails_even_when_the_host_pair_agrees() {
        // The 2026-08-26 state: Core and api fine, bench flashed past Core.
        let c = judge_schema_versions(&versions(Ok(17), 17, Ok((14, Some(false)))));
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("v14"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("reflash"));
    }

    #[test]
    fn a_host_disagreement_still_fails_when_the_bench_number_is_missing() {
        // A Warn from the missing bench number must not mask a Fail.
        let c = judge_schema_versions(&versions(Ok(16), 17, Err("no dev-bench plugged in")));
        assert_eq!(c.status, Status::Fail);
    }

    #[test]
    fn an_unavailable_core_version_is_a_skip_that_says_why_not_a_pass() {
        let c = judge_schema_versions(&versions(
            Err("Core isn't reachable (see check 3)"),
            17,
            Err("no dev-bench plugged in"),
        ));
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("Core isn't reachable"), "{}", c.detail);
        // The number that *is* available is still reported.
        assert!(c.detail.contains("v17"), "{}", c.detail);
        // And never the reason that stopped being true.
        assert!(!c.detail.contains("not available yet"), "{}", c.detail);
    }

    #[test]
    fn a_missing_bench_number_is_a_skip_that_says_why_not_a_pass() {
        let c = judge_schema_versions(&versions(Ok(17), 17, Err("no dev-bench plugged in")));
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("no dev-bench plugged in"), "{}", c.detail);
    }

    #[test]
    fn a_bench_number_with_no_verdict_to_judge_it_by_is_a_warn() {
        let c = judge_schema_versions(&versions(Ok(17), 17, Ok((15, None))));
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("no `compatible` verdict"), "{}", c.detail);
    }

    // ---- check 11: where the host number comes from (decisions 35, 36) ------

    #[test]
    fn an_embarch_api_that_cannot_be_asked_is_a_skip_naming_why_never_a_silent_fallback() {
        // The whole point of decision 35: the numbers Core and *this* binary
        // hold agree here, so a fallback to the local constant would report a
        // clean Pass. It must not — nobody asked the binary that submits the
        // study.
        let c = judge_schema_versions(&SchemaVersions {
            core_host: Ok(17),
            api_host: Err("embarch-api not located (see check 1)".to_string()),
            umbrella_host: 17,
            bench_wire: Ok((15, Some(true))),
        });
        assert_eq!(c.status, Status::Warn, "{}", c.detail);
        assert!(c.detail.contains("embarch-api not located"), "{}", c.detail);
        // The number that *was* obtained is still printed, and the local
        // constant is labelled as context rather than as the comparison.
        assert!(c.detail.contains("v17"), "{}", c.detail);
        assert!(c.detail.contains("context only"), "{}", c.detail);
    }

    #[test]
    fn could_not_ask_and_they_disagree_are_different_verdicts() {
        let unasked = judge_schema_versions(&SchemaVersions {
            core_host: Ok(16),
            api_host: Err("embarch-api not located (see check 1)".to_string()),
            umbrella_host: 17,
            bench_wire: Err("no dev-bench plugged in"),
        });
        let disagree = judge_schema_versions(&versions(Ok(16), 17, Err("no dev-bench plugged in")));
        assert_eq!(unasked.status, Status::Warn);
        assert_eq!(disagree.status, Status::Fail);
    }

    #[test]
    fn an_embarch_disagreeing_with_the_api_it_located_warns_without_failing() {
        // Decision 36: a real mixed install, and the study hop is still fine —
        // embarch submits nothing, so this cannot be a Fail.
        let c = judge_schema_versions(&SchemaVersions {
            core_host: Ok(17),
            api_host: Ok(17),
            umbrella_host: 16,
            bench_wire: Ok((15, Some(true))),
        });
        assert_eq!(c.status, Status::Warn, "{}", c.detail);
        assert!(c.detail.contains("mixed install"), "{}", c.detail);
        assert!(c.detail.contains("v16") && c.detail.contains("v17"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("one suite archive"), "{:?}", c.fix);
    }

    #[test]
    fn a_core_api_disagreement_outranks_a_mixed_install_warning() {
        let c = judge_schema_versions(&SchemaVersions {
            core_host: Ok(15),
            api_host: Ok(17),
            umbrella_host: 16,
            bench_wire: Ok((15, Some(true))),
        });
        assert_eq!(c.status, Status::Fail);
        // Both fix lines survive: the blocking one and the mixed-install one.
        let fix = c.fix.as_deref().unwrap();
        assert!(fix.contains("deploy-core") && fix.contains("one suite archive"), "{fix}");
    }

    #[test]
    fn a_versions_object_yields_the_api_binarys_compiled_number() {
        let stdout = r#"{ "schema_version": 1, "success": true, "api_version": "0.1.0",
                          "host_type_schema_version": 17 }"#;
        assert_eq!(api_host_from_output(Some(0), true, stdout), Ok(17));
    }

    #[test]
    fn an_embarch_api_too_old_for_versions_says_what_it_predates() {
        // clap exits 2 on an unknown subcommand, printing its usage error to
        // stderr and nothing to stdout.
        let e = api_host_from_output(Some(2), false, "").unwrap_err();
        assert!(e.contains("no `versions` subcommand"), "{e}");
        assert!(e.contains("decision 52"), "{e}");
    }

    #[test]
    fn a_non_zero_exit_that_is_not_clap_is_reported_as_itself() {
        let e = api_host_from_output(Some(101), false, "").unwrap_err();
        assert!(e.contains("101"), "{e}");
    }

    #[test]
    fn an_answer_without_the_field_is_an_error_not_a_zero() {
        let e = api_host_from_output(Some(0), true, r#"{"success": true, "api_version": "0.1.0"}"#)
            .unwrap_err();
        assert!(e.contains("host_type_schema_version"), "{e}");
    }

    #[test]
    fn output_that_is_not_json_at_all_is_an_error() {
        let e = api_host_from_output(Some(0), true, "embarch-api 0.1.0").unwrap_err();
        assert!(e.contains("no JSON object"), "{e}");
    }

    fn a_located(path: &str, windows: bool) -> Located {
        Located {
            path: PathBuf::from(path),
            found_by: if windows {
                locate::FoundBy::WindowsServiceRegistration
            } else {
                locate::FoundBy::Path
            },
            windows_exe_from_wsl2: windows,
        }
    }

    /// The whole of task `umbrella/010`: on `wsl-host` there is no Linux
    /// `embarch-core` to sit beside `embarch`, `setup` already treats its
    /// absence as correct, and check 1 was calling the same machine broken.
    #[test]
    fn check_1_is_not_a_failure_where_no_local_core_belongs() {
        let api = a_located("/home/u/.local/share/embarch/bin/embarch-api", false);
        for class in [TopologyClass::WslHost, TopologyClass::Remote] {
            let c = check_binaries(None, Some(&api), None, None, class);
            assert_eq!(c.status, Status::Warn, "{class:?}");
            assert_eq!(c.code, Some("core-not-local"), "{class:?}");
            assert!(c.detail.contains(class.as_str()), "{}", c.detail);
        }
    }

    /// The half that must not soften: `local` is the topology where a missing
    /// Core really is a broken install, and `embarch-api` always runs on this
    /// side of the boundary whatever the class.
    #[test]
    fn check_1_still_fails_where_a_binary_really_is_missing() {
        let api = a_located("/usr/local/bin/embarch-api", false);
        let core = a_located("/mnt/c/x/embarch-core.exe", true);
        let local = check_binaries(None, Some(&api), None, None, TopologyClass::Local);
        assert_eq!(local.status, Status::Fail);
        assert_eq!(local.code, Some("not-found"));
        // No `embarch-api`, on the very topology that excuses a missing Core.
        let no_api = check_binaries(Some(&core), None, None, None, TopologyClass::WslHost);
        assert_eq!(no_api.status, Status::Fail);
        assert_eq!(no_api.code, Some("not-found"));
    }

    /// Decision 42: a `PATH` hit is the ordinary case and says nothing extra,
    /// while the two sources it added both change what checks 8, 10 and 11 are
    /// statements *about* — so check 1 names them.
    #[test]
    fn check_1_names_a_non_obvious_api_provenance_and_stays_quiet_about_path() {
        let core = a_located("/usr/local/bin/embarch-core", false);

        let on_path = a_located("/usr/local/bin/embarch-api", false);
        let quiet = check_binaries(Some(&core), Some(&on_path), None, None, TopologyClass::Local);
        assert!(!quiet.detail.contains("Located via"), "{}", quiet.detail);

        let mut installed = a_located("/home/u/.local/share/embarch/bin/embarch-api", false);
        installed.found_by = locate::FoundBy::CanonicalInstall;
        let noted = check_binaries(Some(&core), Some(&installed), None, None, TopologyClass::Local);
        assert!(noted.detail.contains("non-interactive shell"), "{}", noted.detail);

        let mut registered = a_located("/repo/target/debug/embarch-api", false);
        registered.found_by = locate::FoundBy::AgentCliRegistration;
        let reg = check_binaries(Some(&core), Some(&registered), None, None, TopologyClass::Local);
        assert!(reg.detail.contains("an agent actually runs"), "{}", reg.detail);
    }

    /// The registration is read once and used twice, so `locate_api`'s
    /// candidate and check 10's spawn target cannot be different files.
    #[test]
    fn only_a_registration_naming_a_command_offers_locate_a_path() {
        let reg = McpRegistration::Registered {
            name: "embarch-api".to_string(),
            scope: "local",
            command: "/repo/target/debug/embarch-api".to_string(),
            args: vec![],
            env: vec![],
        };
        assert_eq!(registered_api_command(&reg), Some(PathBuf::from("/repo/target/debug/embarch-api")));
        for other in [
            McpRegistration::NotRegistered { looked_in: "/x".to_string() },
            McpRegistration::NoCli { why: "no config".to_string() },
            McpRegistration::UnreadableEntry { name: "n".to_string(), why: "w".to_string() },
        ] {
            assert_eq!(registered_api_command(&other), None);
        }
    }

    /// Only ever asked when nothing was located, so the WSL2 arm wins over a
    /// `local` winner: decision 30's ambiguity means loopback answering under
    /// WSL2 does not place Core in the guest.
    #[test]
    fn where_core_belongs_prefers_a_declared_host_then_the_wsl2_boundary() {
        assert_eq!(core_belongs_to(Some(TopologyClass::Local), Some("bench.local"), false), TopologyClass::Remote);
        assert_eq!(core_belongs_to(None, Some("bench.local"), true), TopologyClass::Remote);
        assert_eq!(core_belongs_to(Some(TopologyClass::Remote), None, true), TopologyClass::Remote);
        assert_eq!(core_belongs_to(Some(TopologyClass::Local), None, true), TopologyClass::WslHost);
        assert_eq!(core_belongs_to(None, None, true), TopologyClass::WslHost);
        assert_eq!(core_belongs_to(Some(TopologyClass::Local), None, false), TopologyClass::Local);
        assert_eq!(core_belongs_to(None, None, false), TopologyClass::Local);
    }

    /// Check 14's skip used to be "see check 1", which on `wsl-host` pointed
    /// at a check that was itself wrong. Each class now names what is missing.
    #[test]
    fn check_14_says_why_it_cannot_run_without_pointing_at_check_1() {
        for class in [TopologyClass::Local, TopologyClass::WslHost, TopologyClass::Remote] {
            let c = check_flash_backend(None, class);
            assert_eq!(c.status, Status::Warn, "{class:?}");
            assert_eq!(c.code, Some("core-not-located"), "{class:?}");
            assert!(!c.detail.contains("check 1"), "{}", c.detail);
        }
        assert!(check_flash_backend(None, TopologyClass::WslHost).detail.contains("sc.exe qc"));
        // Deliberately a fragment that **spans the literal's line break**.
        // `contains("another machine")` was what this line asserted while the
        // arm shipped eighteen stray spaces at the wrap (task `umbrella/024`):
        // a fragment wholly on one side of a break cannot see the defect.
        assert!(check_flash_backend(None, TopologyClass::Remote)
            .detail
            .contains("its own binary can say which flashing program"));
    }

    #[test]
    fn a_missing_embarch_api_binary_is_a_reason_not_a_panic() {
        let located = Located {
            path: PathBuf::from("/no/such/embarch-api-xyz"),
            found_by: locate::FoundBy::EnvVar,
            windows_exe_from_wsl2: false,
        };
        let e = api_host_schema_version(Some(&located)).unwrap_err();
        assert!(e.contains("couldn't run"), "{e}");
        assert!(api_host_schema_version(None).unwrap_err().contains("check 1"));
    }

    /// The three failing shapes against a real spawn, not just a parse: an
    /// `embarch-api` that answers, one too old to know the subcommand, and one
    /// this user cannot execute. Unix-only because it fabricates the binaries
    /// as shell scripts and uses unix permission bits.
    #[cfg(unix)]
    #[test]
    fn a_located_binary_is_actually_spawned_and_its_failures_are_reported() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir();
        let fake = |name: &str, body: &str, mode: u32| {
            let p = dir.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            Located { path: p, found_by: locate::FoundBy::EnvVar, windows_exe_from_wsl2: false }
        };
        // Spawned through `past_text_file_busy`: these fakes are written by
        // this thread and exec'd immediately, which is exactly the shape that
        // loses to another thread's inherited write descriptor.
        let versions = |l: &Located| {
            past_text_file_busy(
                || api_host_schema_version(Some(l)),
                |r| r.as_ref().err().map(String::as_str),
            )
        };

        let answers = fake(
            "answers",
            r#"echo '{"schema_version":1,"success":true,"api_version":"0.1.0","host_type_schema_version":17}'"#,
            0o755,
        );
        assert_eq!(versions(&answers), Ok(17));

        let too_old = fake("too-old", "echo \"error: unrecognized subcommand\" >&2; exit 2", 0o755);
        let e = versions(&too_old).unwrap_err();
        assert!(e.contains("no `versions` subcommand"), "{e}");

        // No execute bit for anyone, which `execve` refuses even for root —
        // so this stays deterministic wherever the suite runs.
        let unreadable = fake("unreadable", "echo nope", 0o644);
        let e = versions(&unreadable).unwrap_err();
        assert!(e.contains("couldn't run"), "{e}");
    }

    // ---- check 10: registered is not the same as working ---------------------

    /// The real shape, read off this machine on 2026-09-05 (Claude Code
    /// 2.1.261) and reduced to what the lookup needs: `command` and `args`
    /// already structured, under an absolute working directory, filed under a
    /// name that is *not* `MCP_SERVER_NAME`. Fabricated here rather than read
    /// from `$HOME` — these tests run on machines with no `.claude.json`.
    fn sample_config() -> serde_json::Value {
        serde_json::json!({
            "projects": {
                "/repo": {
                    "mcpServers": {
                        "bench": {
                            "command": "/home/u/.local/bin/embarch-api",
                            "args": ["--config", "/repo/embarch/embarch.toml"],
                        }
                    }
                }
            }
        })
    }

    /// The second of the three things `open.md` recorded as wrong: `doctor`
    /// reported *not registered* beside a server the same session was using,
    /// because it looked up one name and the working registration carries
    /// another (decision 40).
    #[test]
    fn a_registration_under_another_name_is_found_by_the_binary_it_names() {
        match find_registration(&sample_config(), Path::new("/repo")) {
            McpRegistration::Registered { name, scope, command, args, env } => {
                assert_eq!(name, "bench");
                assert_eq!(scope, "local");
                assert_eq!(command, "/home/u/.local/bin/embarch-api");
                assert_eq!(args, vec!["--config".to_string(), "/repo/embarch/embarch.toml".to_string()]);
                assert!(env.is_empty());
            }
            other => panic!("expected Registered, got {other:?}"),
        }
    }

    /// A `.exe` suffix and a Windows path still name the same binary, and the
    /// canonical name outranks a match on the command.
    #[test]
    fn the_login_folders_file_is_read_before_the_home_one() {
        let dir = std::env::temp_dir().join(format!("umbrella-check10-{}", std::process::id()));
        let login = dir.join("login-a");
        std::fs::create_dir_all(&login).unwrap();
        std::fs::write(
            login.join(".claude.json"),
            r#"{"mcpServers": {"embarch-api": {"command": "/b/embarch-api"}}}"#,
        )
        .unwrap();
        std::fs::write(dir.join(".claude.json"), r#"{"mcpServers": {}}"#).unwrap();
        let paths = crate::claude_cli::config_json_candidates(Some(login.as_os_str()), Some(dir.as_os_str()));
        match mcp_registration_in(&paths, Path::new("/repo")) {
            McpRegistration::Registered { name, scope, .. } => assert_eq!((name.as_str(), scope), ("embarch-api", "user")),
            other => panic!("expected Registered, got {other:?}"),
        }
        std::fs::remove_file(login.join(".claude.json")).unwrap();
        assert!(matches!(mcp_registration_in(&paths, Path::new("/repo")), McpRegistration::NotRegistered { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_old_init_name_is_still_found() {
        let config = serde_json::json!({ "projects": { "/r": { "mcpServers": { "embarch": { "command": "/b/other-name" } } } } });
        assert!(matches!(find_registration(&config, Path::new("/r")), McpRegistration::Registered { name, .. } if name == "embarch"));
    }

    #[test]
    fn a_user_registration_without_config_outside_a_repo_is_a_warn_not_a_failed_handshake() {
        let reg = McpRegistration::Registered {
            name: MCP_SERVER_NAME.to_string(),
            scope: "user",
            command: "/no/such/embarch-api".to_string(),
            args: Vec::new(),
            env: Vec::new(),
        };
        let c = check_mcp(None, None, &reg);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("no-repo-here"));
    }

    #[test]
    fn the_canonical_name_wins_over_a_command_match() {
        let config = serde_json::json!({
            "projects": {
                "C:\\repo": {
                    "mcpServers": {
                        "embarch": { "command": "C:\\bin\\embarch-api.exe" },
                        "embarch-api": { "command": "C:\\bin\\embarch-api.exe", "args": ["--config", "c.toml"] },
                    }
                }
            }
        });
        match find_registration(&config, Path::new("C:\\repo")) {
            McpRegistration::Registered { name, args, .. } => {
                assert_eq!(name, MCP_SERVER_NAME);
                assert_eq!(args, vec!["--config".to_string(), "c.toml".to_string()]);
            }
            other => panic!("expected Registered, got {other:?}"),
        }
    }

    /// Local scope is keyed by directory, so a registration made in another
    /// repo is not this one's — the same answer the agent CLI would give.
    #[test]
    fn a_registration_for_another_directory_is_not_this_directorys() {
        match find_registration(&sample_config(), Path::new("/somewhere/else")) {
            McpRegistration::NotRegistered { looked_in } => assert_eq!(looked_in, "/somewhere/else"),
            other => panic!("expected NotRegistered, got {other:?}"),
        }
        // And an empty config is the same answer, not a crash.
        assert!(matches!(
            find_registration(&serde_json::json!({}), Path::new("/repo")),
            McpRegistration::NotRegistered { .. }
        ));
    }

    #[test]
    fn user_scope_is_searched_when_this_directory_has_nothing() {
        let config = serde_json::json!({
            "projects": { "/repo": { "mcpServers": {} } },
            "mcpServers": { "embarch": { "command": "/bin/embarch-api", "env": { "RUST_LOG": "warn" } } },
        });
        match find_registration(&config, Path::new("/repo")) {
            McpRegistration::Registered { scope, env, .. } => {
                assert_eq!(scope, "user");
                assert_eq!(env, vec![("RUST_LOG".to_string(), "warn".to_string())]);
            }
            other => panic!("expected Registered, got {other:?}"),
        }
    }

    /// An entry with nothing to spawn stays its own warn rather than becoming
    /// "well, it's registered" — including a remote transport, which is
    /// readable but unspawnable and deliberately shares the code.
    #[test]
    fn an_entry_with_no_command_is_unreadable_not_a_command() {
        let config = serde_json::json!({
            "projects": { "/repo": { "mcpServers": { "embarch": { "type": "http", "url": "http://x" } } } }
        });
        match find_registration(&config, Path::new("/repo")) {
            McpRegistration::UnreadableEntry { name, why } => {
                assert_eq!(name, "embarch");
                assert!(why.contains("http"), "{why}");
            }
            other => panic!("expected UnreadableEntry, got {other:?}"),
        }

        let empty = serde_json::json!({
            "projects": { "/repo": { "mcpServers": { "embarch": { "command": "" } } } }
        });
        assert!(matches!(
            find_registration(&empty, Path::new("/repo")),
            McpRegistration::UnreadableEntry { .. }
        ));
    }

    fn registered() -> McpRegistration {
        McpRegistration::Registered {
            name: MCP_SERVER_NAME.to_string(),
            scope: "local",
            command: "/bin/embarch-api".to_string(),
            args: vec!["--config".to_string(), "/repo/embarch.toml".to_string()],
            env: Vec::new(),
        }
    }

    /// The regression this check was rebuilt for (decision 23): a registration
    /// entry that exists while the command behind it does not start must read
    /// Fail. The old check reported exactly this state as Pass.
    #[test]
    fn a_registered_but_unstartable_command_fails_rather_than_passing() {
        let c = judge_mcp(
            &registered(),
            Some(&HandshakeOutcome::Failed("couldn't start `/bin/embarch-api`: No such file".to_string())),
            "claude mcp add embarch -- ...",
        );
        assert_eq!(c.status, Status::Fail);
        assert_eq!(c.code, Some("handshake-failed"));
        // The fix must not be "re-register it" — the registration is fine.
        let fix = c.fix.unwrap();
        assert!(fix.contains("re-adding it fixes"), "{fix}");
    }

    #[test]
    fn the_three_handshake_outcomes_stay_distinct_in_json() {
        let codes = [
            HandshakeOutcome::Answered("embarch-api".to_string()),
            HandshakeOutcome::Failed("boom".to_string()),
            HandshakeOutcome::TimedOut,
        ]
        .iter()
        .map(|o| {
            let c = judge_mcp(&registered(), Some(o), "fix");
            let rendered = render_json(std::slice::from_ref(&c), c.status == Status::Fail);
            let v: serde_json::Value = serde_json::from_str(&rendered).unwrap();
            v["checks"][0]["code"].as_str().unwrap().to_string()
        })
        .collect::<Vec<_>>();

        assert_eq!(codes, vec!["handshake-ok", "handshake-failed", "handshake-timeout"]);
    }

    #[test]
    fn an_answered_handshake_is_the_only_pass() {
        assert_eq!(
            judge_mcp(&registered(), Some(&HandshakeOutcome::Answered("x".into())), "fix").status,
            Status::Pass
        );
        assert_eq!(judge_mcp(&registered(), Some(&HandshakeOutcome::TimedOut), "fix").status, Status::Fail);
        assert_eq!(judge_mcp(&McpRegistration::NotRegistered { looked_in: "/repo".to_string() }, None, "fix").status, Status::Fail);
        // Neither of the two "can't tell" states may invent a verdict.
        assert_eq!(judge_mcp(&McpRegistration::NoCli { why: "nowhere to look".to_string() }, None, "fix").status, Status::Warn);
        let unreadable = judge_mcp(&McpRegistration::UnreadableEntry { name: "embarch".to_string(), why: "the entry names no command".to_string() }, None, "fix");
        assert_eq!(unreadable.status, Status::Warn);
        assert_eq!(unreadable.code, Some("unreadable-entry"));
    }

    /// The handshake against a real spawn, in the three shapes decision 23
    /// names. Unix-only for the same reason the check-11 spawn test is: it
    /// fabricates the servers as shell scripts.
    #[cfg(unix)]
    #[test]
    fn a_real_spawn_separates_answering_broken_and_hanging() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir();
        let fake = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p.to_string_lossy().into_owned()
        };
        // Every spawn below goes through `past_text_file_busy`: the fakes are
        // written by this thread and exec'd at once, the shape that loses to
        // another thread's inherited write descriptor.
        let handshake = |command: &str, env: &[(String, String)], timeout: Duration| {
            past_text_file_busy(
                || mcp_initialize(command, &[], env, timeout),
                |o| match o {
                    HandshakeOutcome::Failed(why) => Some(why.as_str()),
                    _ => None,
                },
            )
        };

        // Answers the request it is actually sent, after a line of noise that
        // a real server's logging would produce.
        let answers = fake(
            "answers",
            "echo 'starting up' >&2\n\
             read line\n\
             echo '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\
             \"capabilities\":{},\"serverInfo\":{\"name\":\"embarch-api\",\"version\":\"0.1.0\"}}}'",
        );
        assert_eq!(
            handshake(&answers, &[], Duration::from_secs(10)),
            HandshakeOutcome::Answered("embarch-api".to_string())
        );

        // Registered but broken — the state the old check called Pass. It
        // never reads stdin, so the `initialize` write races its exit and
        // usually loses with EPIPE: the assertions below are what pin the
        // verdict to its exit and its stderr rather than to who won.
        let broken = fake("broken", "echo 'error: --config: no such file' >&2; exit 1");
        match handshake(&broken, &[], Duration::from_secs(10)) {
            HandshakeOutcome::Failed(why) => {
                assert!(why.contains("exited without"), "{why}");
                assert!(why.contains("no such file"), "stderr should be reported: {why}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }

        // A command that is not there at all.
        match handshake(&dir.path().join("absent").to_string_lossy(), &[], Duration::from_secs(10)) {
            HandshakeOutcome::Failed(why) => assert!(why.contains("couldn't start"), "{why}"),
            other => panic!("expected Failed, got {other:?}"),
        }

        // Starts, reads, and never answers. Distinct from Failed.
        let hangs = fake("hangs", "read line\nsleep 30");
        assert_eq!(
            handshake(&hangs, &[], Duration::from_millis(400)),
            HandshakeOutcome::TimedOut
        );

        // Answers something that is not a response to our request: skipped,
        // then EOF, so it is a failure rather than a false pass.
        let wrong_id = fake(
            "wrong-id",
            "read line\necho '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}'",
        );
        match handshake(&wrong_id, &[], Duration::from_secs(10)) {
            HandshakeOutcome::Failed(why) => assert!(why.contains("without answering"), "{why}"),
            other => panic!("expected Failed, got {other:?}"),
        }

        // The registered entry's own `env` reaches the spawn — the half of
        // decision 23's environment gap that decision 40 closed. A server that
        // only answers when its variable is set proves it arrived.
        let needs_env = fake(
            "needs-env",
            "read line\necho \"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"result\\\":\
             {\\\"serverInfo\\\":{\\\"name\\\":\\\"$EMBARCH_DOCTOR_TEST\\\"}}}\"",
        );
        assert_eq!(
            handshake(
                &needs_env,
                &[("EMBARCH_DOCTOR_TEST".to_string(), "from-the-entry".to_string())],
                Duration::from_secs(10),
            ),
            HandshakeOutcome::Answered("from-the-entry".to_string())
        );

        // A JSON-RPC error for our id is a failure that quotes it.
        let errors = fake(
            "errors",
            "read line\necho '{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601,\"message\":\"nope\"}}'",
        );
        match handshake(&errors, &[], Duration::from_secs(10)) {
            HandshakeOutcome::Failed(why) => assert!(why.contains("nope"), "{why}"),
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    // ---- check 15: core_version, a different question ------------------------

    #[test]
    fn a_running_core_matching_the_located_binary_passes() {
        let c = judge_core_build(Some("0.1.0"), Some("embarch-core 0.1.0"), None, None);
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("0.1.0"));
    }

    #[test]
    fn a_stale_cross_version_deploy_warns_and_names_both_builds() {
        let c = judge_core_build(Some("0.1.0"), Some("embarch-core 0.2.0"), None, None);
        // Warn, never fail — embarch-core decision 13, and decision 24 here.
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("0.1.0") && c.detail.contains("0.2.0"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("deploy-core"));
    }

    #[test]
    fn a_cross_version_mismatch_warns_the_same_way_even_with_hashes_present() {
        // Decision 56: a hash on both sides only ever matters once the
        // versions already agree — a cross-version mismatch keeps its
        // existing verdict and message, hashes or not.
        let c = judge_core_build(Some("0.1.0"), Some("embarch-core 0.2.0"), Some("aa"), Some("bb"));
        assert_eq!(c.status, Status::Warn);
        assert!(!c.detail.contains("binary_sha256"), "{}", c.detail);
    }

    #[test]
    fn a_same_version_stale_deploy_is_invisible_with_no_hash_on_either_side() {
        // The honest limit, asserted rather than only documented: identical
        // crate versions read as a match however different the binaries are,
        // when neither side has a binary_sha256 to compare.
        let c = judge_core_build(Some("0.1.0"), Some("embarch-core 0.1.0"), None, None);
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("same-version stale deploy is invisible"), "{}", c.detail);
    }

    #[test]
    fn matching_hashes_on_a_matching_version_close_the_blind_spot() {
        // Decision 56's positive case: both sides serve binary_sha256 and
        // agree, so the check states a real, measured match rather than the
        // version-only shrug.
        let hash = "e".repeat(64);
        let c = judge_core_build(Some("0.1.0"), Some("embarch-core 0.1.0"), Some(&hash), Some(&hash));
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("binary_sha256"), "{}", c.detail);
        assert!(!c.detail.contains("invisible"), "{}", c.detail);
    }

    #[test]
    fn mismatched_hashes_on_a_matching_version_warn_as_a_same_version_stale_deploy() {
        // The case decision 34 called unmeasurable and decision 56 measures:
        // same core_version, disagreeing bytes.
        let c = judge_core_build(
            Some("0.1.0"),
            Some("embarch-core 0.1.0"),
            Some(&"a".repeat(64)),
            Some(&"b".repeat(64)),
        );
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("same-version stale deploy"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("deploy-core"));
    }

    #[test]
    fn a_missing_local_hash_falls_back_to_the_version_only_verdict() {
        // The located binary's own read failed (or was never attempted) —
        // still a Pass, still naming the version-only limit, not a new warn.
        let c = judge_core_build(Some("0.1.0"), Some("embarch-core 0.1.0"), Some(&"a".repeat(64)), None);
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("same-version stale deploy is invisible"), "{}", c.detail);
    }

    #[test]
    fn a_missing_served_hash_falls_back_to_the_version_only_verdict() {
        // A Core predating embarch-core decision 68 serves no binary_sha256
        // at all — same fallback as a failed local read.
        let c = judge_core_build(Some("0.1.0"), Some("embarch-core 0.1.0"), None, Some(&"a".repeat(64)));
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("same-version stale deploy is invisible"), "{}", c.detail);
    }

    #[test]
    fn a_core_predating_core_version_is_a_skip_that_says_what_it_predates() {
        let c = judge_core_build(None, Some("embarch-core 0.1.0"), None, None);
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("decision 13"), "{}", c.detail);
    }

    #[test]
    fn nothing_local_to_compare_against_is_a_skip_naming_check_1() {
        let c = judge_core_build(Some("0.1.0"), None, None, None);
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("check 1"), "{}", c.detail);
    }

    #[test]
    fn check_15_skips_when_there_is_no_authenticated_status() {
        let c = check_core_build(None, Some("embarch-core 0.1.0"), None);
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.starts_with("skipped —"), "{}", c.detail);
    }

    fn project_from_toml(body: &str) -> ProjectConfig {
        toml::from_str(body).unwrap()
    }

    fn sample_project(name: &str, chip: &str) -> ProjectConfig {
        project_from_toml(&format!(
            "name = {name:?}\nsource_path = \"/repo\"\nbuild_command = [\"west\", \"build\"]\nartifact_path = \"build/zephyr/zephyr.hex\"\nchip = {chip:?}\nflash_format = \"hex\"\n"
        ))
    }

    // ---- check 16 -----------------------------------------------------------
    //
    // Every one of these runs against a temp directory. None of them resolves
    // a real Core data directory, and nothing in check 16 deletes anything —
    // `--prune` is deliberately not built (decision 26's amendment).

    fn zephyr_west_project(name: &str, source: &Path, build_dir_root: Option<&str>) -> ProjectConfig {
        let root = build_dir_root.map(|r| format!("build_dir_root = {r:?}\n")).unwrap_or_default();
        project_from_toml(&format!(
            "name = {name:?}\nsource_path = {:?}\ndiscovery = \"zephyr-west\"\nwest_binary = \"west\"\nflash_format = \"hex\"\n{root}",
            source.to_str().unwrap()
        ))
    }

    #[test]
    fn check_16_counts_result_entries_and_their_bytes() {
        let dir = tempdir();
        let results = dir.path().join("study_results");
        for id in ["a", "b"] {
            let streams = results.join(id).join("streams");
            std::fs::create_dir_all(&streams).unwrap();
            std::fs::write(results.join(id).join("events.json"), vec![b'x'; 100]).unwrap();
            std::fs::write(streams.join("tap.bin"), vec![b'y'; 900]).unwrap();
        }
        let c = judge_growth(Some(&results), "", &[]);
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("2 entries"), "{}", c.detail);
        assert!(c.detail.contains("2.0 KiB"), "{}", c.detail);
        // Core owns the retention, and the reader is told which knob bounds
        // it — and that it bounds the count, not the bytes just reported.
        assert!(c.detail.contains("EMBARCH_STUDY_RESULTS_KEEP"), "{}", c.detail);
    }

    #[test]
    fn check_16_reports_a_machine_that_has_never_run_a_study() {
        let dir = tempdir();
        let c = judge_growth(Some(&dir.path().join("study_results")), "", &[]);
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("nothing yet"), "{}", c.detail);
    }

    #[test]
    fn check_16_names_the_results_directory_it_resolved_in_detail_and_in_json() {
        let dir = tempdir();
        let results = dir.path().join("study_results");
        std::fs::create_dir_all(results.join("s1")).unwrap();
        let c = judge_growth(Some(&results), "", &[]);
        let shown = results.display().to_string();
        // Both halves, because the human line and the machine field are read
        // by different readers and only one of them can parse a sentence.
        assert!(c.detail.contains(&shown), "{}", c.detail);
        assert_eq!(c.path.as_deref(), Some(shown.as_str()));
        let v: serde_json::Value =
            serde_json::from_str(&render_json(std::slice::from_ref(&c), false)).unwrap();
        assert_eq!(v["checks"][0]["path"], serde_json::json!(shown));
    }

    #[test]
    fn check_16_carries_the_path_even_when_no_study_has_ever_run() {
        let dir = tempdir();
        let results = dir.path().join("study_results");
        let c = judge_growth(Some(&results), "", &[]);
        assert_eq!(c.path.as_deref(), Some(results.display().to_string().as_str()));
    }

    #[test]
    fn check_16_has_no_path_when_no_data_directory_resolves() {
        let c = judge_growth(None, "study_results/ is on the remote Core's machine", &[]);
        assert_eq!(c.path, None);
        let v: serde_json::Value =
            serde_json::from_str(&render_json(std::slice::from_ref(&c), false)).unwrap();
        // Present-and-null, never absent — decision 37's rule, and the same
        // one applies to `path`.
        assert!(v["checks"][0].get("path").is_some());
        assert!(v["checks"][0]["path"].is_null());
    }

    #[test]
    fn check_16_measures_a_relocated_program_data_through_the_resolver() {
        let dir = tempdir();
        let relocated = dir.path().join("D").join("ProgramData").join("embarch");
        std::fs::create_dir_all(relocated.join("study_results").join("s1")).unwrap();
        let resolver = |_: TopologyClass| Ok(Some(relocated.clone()));
        let c = check_growth_via(Some(TopologyClass::WslHost), TopologyClass::Local, &[], &resolver);
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("1 entry"), "{}", c.detail);
        assert!(c.detail.contains("D/ProgramData/embarch/study_results"), "{}", c.detail);
    }

    #[test]
    fn check_16_reports_a_resolver_error_rather_than_nothing_yet() {
        let resolver = |_: TopologyClass| Err(anyhow::anyhow!("neither cmd.exe nor powershell.exe returned a usable %ProgramData% value"));
        let c = check_growth_via(Some(TopologyClass::WslHost), TopologyClass::Local, &[], &resolver);
        assert!(c.detail.contains("could not be resolved"), "{}", c.detail);
        assert!(c.detail.contains("%ProgramData%"), "{}", c.detail);
        assert!(!c.detail.contains("nothing yet"), "{}", c.detail);
    }

    #[test]
    fn check_16_counts_build_directories_per_zephyr_west_project() {
        let dir = tempdir();
        let root = dir.path().join("embarch").join("build");
        for target in ["ref_board-default-none-widget", "ref_board-os_5led-evt1-widget"] {
            std::fs::create_dir_all(root.join(target)).unwrap();
        }
        // A stray file beside them is not a build directory.
        std::fs::write(root.join("notes.txt"), "x").unwrap();
        let project = zephyr_west_project("fw", dir.path(), Some("embarch/build"));
        let c = judge_growth(None, "", std::slice::from_ref(&project));
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("fw: 2 build directories"), "{}", c.detail);
        assert!(c.detail.contains("nothing prunes these"), "{}", c.detail);
    }

    #[test]
    fn check_16_resolves_a_relative_build_dir_root_under_source_path() {
        let dir = tempdir();
        std::fs::create_dir_all(dir.path().join("embarch/build/a")).unwrap();
        let project = zephyr_west_project("fw", dir.path(), Some("embarch/build"));
        assert_eq!(
            config::resolved_build_dir_root(&project),
            Some(dir.path().join("embarch").join("build"))
        );
        let c = judge_growth(None, "", std::slice::from_ref(&project));
        assert!(c.detail.contains("fw: 1 build directory"), "{}", c.detail);
    }

    #[test]
    fn check_16_says_a_static_project_has_one_build_directory_by_construction() {
        let c = judge_growth(None, "", &[sample_project("legacy", "nRF54L15")]);
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("by construction"), "{}", c.detail);
    }

    #[test]
    fn check_16_never_fails_the_run_even_with_nothing_to_measure() {
        let c = judge_growth(None, "study_results/ is on the remote Core's machine", &[]);
        assert_eq!(c.status, Status::Warn);
        assert_ne!(c.status, Status::Fail);
        assert!(c.detail.contains("remote Core"), "{}", c.detail);
    }

    #[test]
    fn check_16_names_the_assumption_when_check_3_found_no_winner() {
        let dir = tempdir();
        let results = dir.path().join("study_results");
        std::fs::create_dir_all(results.join("s1")).unwrap();
        let c = judge_growth(Some(&results), "assuming a wsl-host Core — check 3 found no winner to ask", &[]);
        assert_eq!(c.status, Status::Pass);
        assert!(c.detail.contains("check 3 found no winner"), "{}", c.detail);
    }

    #[test]
    fn a_remote_core_has_no_local_data_directory_to_measure() {
        // The reason check 16 asks `setup::data_dir_for` rather than
        // `embarch_core_client::token_discovery`: a Remote Core's results are on another machine, and a
        // local directory that happens to exist would be the wrong answer
        // reported confidently.
        assert_eq!(setup::data_dir_for(TopologyClass::Remote), None);
    }

    #[test]
    fn dir_bytes_does_not_follow_a_symlink_out_of_the_tree() {
        let dir = tempdir();
        let inner = dir.path().join("study_results").join("s1");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("events.json"), vec![b'x'; 10]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), inner.join("loop")).unwrap();
        let usage = measure_results(&dir.path().join("study_results")).unwrap();
        assert_eq!(usage.entries, 1);
        assert_eq!(usage.bytes, 10);
    }

    #[test]
    fn human_bytes_reads_as_a_size_and_not_a_float_at_zero() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1024 * 1024 * 3 / 2), "1.5 MiB");
    }

    // ---- check 17: bind address versus topology (decision 22(a)) -----------

    /// The default `setup_would_infer` is `WslHost` — the class a guest-side
    /// re-run infers on the topology every one of these cases is about, so
    /// the `bound-narrow` fix keeps its `setup` half unless a test says
    /// otherwise.
    fn bind_evidence<'a>(
        recorded: Option<TopologyClass>,
        reached: Option<(TopologyClass, &'a str)>,
        registered: Option<&'a str>,
    ) -> BindEvidence<'a> {
        BindEvidence {
            recorded,
            reached,
            registered,
            setup_would_infer: TopologyClass::WslHost,
            service_stopped: Some(false),
        }
    }

    /// **The check's reason for existing, and the state that must be a Fail
    /// and not a Warn.** A `wsl-host` machine needs Core bound `0.0.0.0`;
    /// this one is registered `--bind 127.0.0.1`, which is exactly
    /// "reachable from this interface but not the one WSL2 can actually
    /// use". A Warn here would sit in a list of warns nobody reads while
    /// every flash from the guest fails.
    #[test]
    fn check_17_fails_when_the_registered_bind_is_narrower_than_the_topology_needs() {
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::WslHost),
            Some((TopologyClass::Local, "http://127.0.0.1:4884")),
            Some("127.0.0.1"),
        ));
        assert_eq!(c.n, 17);
        assert_eq!(c.status, Status::Fail);
        assert_eq!(c.code, Some("bind-too-narrow"));
        assert!(c.detail.contains("wsl-host"), "{}", c.detail);
        assert!(c.detail.contains("0.0.0.0"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("--bind 0.0.0.0"));
    }

    /// Every arm's fix line names a command that works on a registered
    /// service: Core 106's in-place rewrite, with the older-Core fallback.
    #[test]
    fn check_17s_fix_lines_say_what_install_does_over_a_registered_service() {
        for reached in [None, Some((TopologyClass::Local, "http://127.0.0.1:4884"))] {
            let c = judge_bind_address(&bind_evidence(
                Some(TopologyClass::WslHost),
                reached,
                Some("127.0.0.1"),
            ));
            let fix = c.fix.as_deref().unwrap();
            assert!(fix.contains("--bind 0.0.0.0"), "{fix}");
            assert!(fix.contains("rewrites the registered service in place"), "{fix}");
            assert!(fix.contains("1073"), "{fix}");
        }
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::WslHost),
            Some((TopologyClass::Local, "http://127.0.0.1:4884")),
            None,
        ));
        assert!(c.fix.as_deref().unwrap().contains("rewrites the registered service in place"));
    }

    /// `bound-narrow` must not say "not a stopped service" of a service it
    /// saw stopped (measured 2026-10-29), nor of one it could not read.
    #[test]
    fn check_17s_bound_narrow_says_stopped_when_the_registration_reads_stopped() {
        let mk = |service_stopped| {
            judge_bind_address(&BindEvidence {
                recorded: Some(TopologyClass::WslHost),
                reached: None,
                registered: Some("127.0.0.1"),
                setup_would_infer: TopologyClass::WslHost,
                service_stopped,
            })
        };
        let stopped = mk(Some(true));
        assert_eq!(stopped.code, Some("bound-narrow"));
        assert!(stopped.detail.contains("stopped and bound narrow"), "{}", stopped.detail);
        assert!(!stopped.detail.contains("not a stopped service"), "{}", stopped.detail);
        assert!(mk(Some(false)).detail.contains("not a stopped service"));
        let unknown = mk(None);
        assert!(!unknown.detail.contains("not a stopped service"), "{}", unknown.detail);
    }

    /// **The defect this arm shipped with.** Its fix offered `embarch setup`
    /// as an alternative — but a candidate answering is precisely what
    /// `setup` calls `already_running`, so it installs nothing and then
    /// rewrites the recorded class to the winner's, after which this check
    /// Passes `bind-matches` with the bind untouched. A fix line that can
    /// green its own check, and destroy the only independent evidence doing
    /// it, is worse than no fix line.
    #[test]
    fn check_17s_too_narrow_fix_does_not_offer_the_command_that_would_green_it() {
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::WslHost),
            Some((TopologyClass::Local, "http://127.0.0.1:4884")),
            Some("localhost"),
        ));
        let fix = c.fix.as_deref().unwrap();
        assert!(fix.contains("Do not re-run `embarch setup`"), "{fix}");
        // And the detail must not claim the other candidates were tried.
        assert!(!c.detail.contains("only,"), "{}", c.detail);
    }

    /// The same loopback hit with a **wide** registration is the passing
    /// state, and the detail has to say why the hit itself proved nothing:
    /// loopback is the first candidate and every bind answers there.
    #[test]
    fn check_17_passes_on_a_loopback_hit_when_the_registration_is_wide() {
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::WslHost),
            Some((TopologyClass::Local, "http://127.0.0.1:4884")),
            Some("0.0.0.0"),
        ));
        assert_eq!(c.status, Status::Pass);
        assert_eq!(c.code, Some("bind-matches-registered"));
        assert!(c.detail.contains("says nothing"), "{}", c.detail);
    }

    /// **The arm that used to Fail on evidence that cannot discriminate.**
    /// A loopback hit and no registration to read is not a narrow bind; it
    /// is not knowing. It warns, says it never tried the route that matters,
    /// and its fix asks from the side that matters rather than asserting.
    #[test]
    fn check_17_warns_rather_than_failing_when_only_a_loopback_hit_is_available() {
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::WslHost),
            Some((TopologyClass::Local, "http://127.0.0.1:4884")),
            None,
        ));
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("bind-unproven"));
        assert!(c.detail.contains("does not discriminate"), "{}", c.detail);
        assert!(!c.detail.contains("only,"), "{}", c.detail);
        let fix = c.fix.as_deref().unwrap();
        assert!(fix.contains("in the WSL2 guest"), "{fix}");
        assert!(!fix.contains("embarch setup"), "{fix}");
    }

    /// The registration is read where — and only where — it can move the
    /// verdict. A gateway winner has already proved the bind covers the
    /// route that matters, and a `local` machine needs exactly the loopback
    /// the hit demonstrates; neither is worth an `sc.exe`.
    #[test]
    fn check_17_reads_the_service_registration_exactly_where_it_can_change_the_answer() {
        // Nothing answered: the only evidence there is.
        assert!(bind_registration_can_change_the_verdict(Some(TopologyClass::WslHost), None));
        assert!(bind_registration_can_change_the_verdict(None, None));
        // Loopback winner on a machine needing a wide bind: the hit alone
        // cannot tell `bind-too-narrow` from a Core bound `0.0.0.0`.
        assert!(bind_registration_can_change_the_verdict(
            Some(TopologyClass::WslHost),
            Some("http://127.0.0.1:4884")
        ));
        // Reached over the gateway — the wide bind is already proved.
        assert!(!bind_registration_can_change_the_verdict(
            Some(TopologyClass::WslHost),
            Some("http://172.24.16.1:4884")
        ));
        // A `local` machine needs loopback and got it.
        assert!(!bind_registration_can_change_the_verdict(
            Some(TopologyClass::Local),
            Some("http://127.0.0.1:4884")
        ));
        // Nothing recorded: the check warns `no-recorded-class` regardless.
        assert!(!bind_registration_can_change_the_verdict(
            None,
            Some("http://127.0.0.1:4884")
        ));
        // `remote` needs `0.0.0.0` like `wsl-host` does, and is *not* one of
        // the two states the registration can move: it describes this host's
        // service, and the Core being judged is another machine's. Neither
        // the nothing-answered case nor the loopback-winner one spends it.
        assert!(!bind_registration_can_change_the_verdict(
            Some(TopologyClass::Remote),
            None
        ));
        assert!(!bind_registration_can_change_the_verdict(
            Some(TopologyClass::Remote),
            Some("http://127.0.0.1:4884")
        ));
    }

    /// **Decision 31's shape, one peripheral over.** On a machine set up as
    /// `remote` the local `sc.exe qc` line says nothing about the Core being
    /// judged, so neither Fail arm may fire off it. Both the nothing-answered
    /// and the loopback-winner states resolve to one Warn that names whose
    /// question it is — and a registration handed in anyway is ignored, which
    /// is what makes this a guard rather than a saving.
    #[test]
    fn check_17_refuses_to_judge_a_remote_cores_bind_by_this_machines_registration() {
        for reached in [None, Some((TopologyClass::Local, "http://127.0.0.1:4884"))] {
            let c = judge_bind_address(&bind_evidence(
                Some(TopologyClass::Remote),
                reached,
                Some("127.0.0.1"),
            ));
            assert_eq!(c.status, Status::Warn, "{}", c.detail);
            assert_eq!(c.code, Some("bind-elsewhere"));
            assert!(c.detail.contains("another computer"), "{}", c.detail);
            // A wrapped literal that lost a `\` reads as a run of spaces in
            // the rendered report and nothing else notices.
            assert!(!c.detail.contains("  "), "{}", c.detail);
            assert!(!c.fix.as_deref().unwrap().contains("  "), "{:?}", c.fix);
        }
    }


    /// The second Fail path, and the one the decision's "rather than
    /// reporting bare unreachability" is about: nothing answered anywhere,
    /// and the service's own registration says why.
    #[test]
    fn check_17_fails_when_nothing_answered_and_the_service_is_registered_narrow() {
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::WslHost),
            None,
            Some("127.0.0.1"),
        ));
        assert_eq!(c.status, Status::Fail);
        assert_eq!(c.code, Some("bound-narrow"));
        assert!(c.detail.contains("not a stopped service"), "{}", c.detail);
        // Decision 71: `setup` registers nothing and widens nothing, so no
        // arm offers it as the remedy any more.
        let fix = c.fix.as_deref().unwrap();
        assert!(fix.contains("install --service --bind 0.0.0.0"), "{fix}");
        assert!(fix.contains("registers nothing and widens nothing"), "{fix}");
    }

    /// **The same hole `018` closed one arm over.** `bound-narrow`'s fix
    /// offers `embarch setup` as an alternative, which is right from the WSL2
    /// guest and wrong run natively on the Windows side of the same machine:
    /// there `infer_class` sees no `windows_exe_from_wsl2` and returns
    /// `local`, so `setup` installs `--bind 127.0.0.1` again and writes
    /// `topology: "local"` — after which check 17 Passes `bind-matches` with
    /// the bind untouched. A fix line that can green its own check is worse
    /// than none, so this side gets the reinstall and a reason.
    #[test]
    fn check_17s_bound_narrow_fix_withdraws_setup_where_setup_would_infer_local() {
        let c = judge_bind_address(&BindEvidence {
            recorded: Some(TopologyClass::WslHost),
            reached: None,
            registered: Some("127.0.0.1"),
            setup_would_infer: TopologyClass::Local,
            service_stopped: Some(false),
        });
        assert_eq!(c.status, Status::Fail);
        assert_eq!(c.code, Some("bound-narrow"));
        let fix = c.fix.as_deref().unwrap();
        assert!(fix.contains("Do not re-run `embarch setup` from here"), "{fix}");
        assert!(fix.contains("local"), "{fix}");
        assert!(fix.contains("127.0.0.1"), "{fix}");
        assert!(fix.contains("--bind 0.0.0.0"), "{fix}");
    }

    /// **And the same hole one path further over — the one `020` left as an
    /// absence in these tests.** The withdrawal above used to be keyed on
    /// `recommended_bind_address(setup_would_infer) == needed`, which is
    /// `0.0.0.0` for `remote` as well as for `wsl-host`, so a `remote`
    /// inference kept the `setup` offer. But `setup` inferring `remote`
    /// installs *nothing* — umbrella does no remote orchestration (decision
    /// 8) — so that is the one class where the offer cannot
    /// possibly widen the bind, and it must be withdrawn for a different
    /// reason than `local`'s: not "it reinstalls narrow" but "it reinstalls
    /// nothing".
    #[test]
    fn check_17s_bound_narrow_fix_withdraws_setup_where_setup_would_infer_remote() {
        let c = judge_bind_address(&BindEvidence {
            recorded: Some(TopologyClass::WslHost),
            reached: None,
            registered: Some("127.0.0.1"),
            setup_would_infer: TopologyClass::Remote,
            service_stopped: Some(false),
        });
        assert_eq!(c.status, Status::Fail);
        assert_eq!(c.code, Some("bound-narrow"));
        let fix = c.fix.as_deref().unwrap();
        assert!(fix.contains("Do not re-run `embarch setup` from here"), "{fix}");
        assert!(fix.contains("remote"), "{fix}");
        assert!(fix.contains("registers nothing at all"), "{fix}");
        assert!(fix.contains("--bind 0.0.0.0"), "{fix}");
        // The `local` arm's reason would be a false statement here.
        assert!(!fix.contains("installs the narrow bind again"), "{fix}");
    }

    /// **What the fix line is actually predicting, pinned at the input.**
    /// It names one exact command — bare `embarch setup`, run here — so the
    /// only honest value for `setup_would_infer` is what *that* invocation
    /// concludes: `infer_class(None, core)`, the host argument absent
    /// because a bare run passes no `--host`. The driver used to hand it
    /// doctor's own `host`, which is `config.core.host` or a `saved.host`
    /// that survives a later reclassification, and the two therefore
    /// disagreed in exactly the state check 17 fires in.
    ///
    /// The consequence worth writing down: with the host fixed at `None`,
    /// `remote` is not reachable from the driver at all. The `remote` arm
    /// above is a guard against a future call site, not a live branch — so
    /// this test is what says which, rather than leaving the reader to
    /// re-derive it from `infer_class`.
    #[test]
    fn a_bare_setup_run_never_infers_remote_whatever_this_machine_has_saved() {
        let windows_core = crate::locate::Located {
            path: std::path::PathBuf::from("/mnt/c/Program Files/embarch/embarch-core.exe"),
            found_by: crate::locate::FoundBy::WindowsConventionalDir,
            windows_exe_from_wsl2: true,
        };
        assert_eq!(setup::infer_class(None, Some(&windows_core)), TopologyClass::WslHost);
        assert_eq!(setup::infer_class(None, None), TopologyClass::Local);
        // The input the driver used to pass, and the class it produced for a
        // command that would not have inferred it.
        assert_eq!(
            setup::infer_class(Some("bench.local"), Some(&windows_core)),
            TopologyClass::Remote
        );
    }

    /// The same unreachability with a *wide* registration is a useful
    /// negative, not a second Fail — checks 2 and 3 own it, and saying so is
    /// what keeps this check from being a duplicate red.
    #[test]
    fn check_17_says_the_bind_is_not_the_cause_when_the_registration_is_wide() {
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::WslHost),
            None,
            Some("0.0.0.0"),
        ));
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("bind-not-the-cause"));
        assert!(c.detail.contains("checks 2 and 3"), "{}", c.detail);
    }

    #[test]
    fn check_17_warns_rather_than_repeating_check_3_when_there_is_no_address_at_all() {
        let c = judge_bind_address(&bind_evidence(Some(TopologyClass::WslHost), None, None));
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("no-address"));
    }

    /// A `wsl-host` machine reached over its gateway, and a `local` one
    /// reached at loopback, are both the agreeing case.
    #[test]
    fn check_17_passes_when_the_address_reached_is_what_the_recorded_class_needs() {
        let wsl = judge_bind_address(&bind_evidence(
            Some(TopologyClass::WslHost),
            Some((TopologyClass::WslHost, "http://172.24.16.1:4884")),
            None,
        ));
        assert_eq!(wsl.status, Status::Pass);
        assert_eq!(wsl.code, Some("bind-matches"));

        let local = judge_bind_address(&bind_evidence(
            Some(TopologyClass::Local),
            Some((TopologyClass::Local, "http://127.0.0.1:4884")),
            None,
        ));
        assert_eq!(local.status, Status::Pass);
    }

    /// The other direction of disagreement, and deliberately **not** a Fail:
    /// Core bound wider than a `local` machine needs still answers
    /// everything that asks. Failing here would put a red on a machine with
    /// nothing wrong, which is decision 22(a)'s recorded carve-out.
    #[test]
    fn check_17_only_warns_when_core_is_bound_wider_than_the_topology_needs() {
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::Local),
            Some((TopologyClass::WslHost, "http://172.24.16.1:4884")),
            None,
        ));
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("bind-wider-than-needed"));
        assert!(c.detail.contains("exposure, not breakage"), "{}", c.detail);
    }

    /// With no class recorded there is no independent statement of what this
    /// machine is supposed to be, and comparing check 3's winner against
    /// itself would pass unconditionally.
    #[test]
    fn check_17_skips_distinguishably_when_setup_recorded_no_class() {
        let c = judge_bind_address(&bind_evidence(
            None,
            Some((TopologyClass::Local, "http://127.0.0.1:4884")),
            Some("127.0.0.1"),
        ));
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("no-recorded-class"));
        assert!(c.fix.unwrap().contains("embarch setup"));
    }

    /// A `remote` Core is reached at the host the operator named, whose class
    /// recommends the same wide bind — so it agrees, and this check never
    /// tells someone to reinstall a service on a machine they are not on.
    /// **The `bind-elsewhere` guard must not cost this Pass:** the winner is
    /// evidence about the right machine, which is the whole difference.
    #[test]
    fn check_17_passes_for_a_remote_core_reached_at_its_named_host() {
        let c = judge_bind_address(&bind_evidence(
            Some(TopologyClass::Remote),
            Some((TopologyClass::Remote, "http://build-box.local:4884")),
            None,
        ));
        assert_eq!(c.status, Status::Pass);
        assert_eq!(c.code, Some("bind-matches"));
    }

    #[test]
    fn a_loopback_candidate_url_is_recognised_through_its_scheme_and_port() {
        assert!(is_loopback_bind_url("http://127.0.0.1:4884"));
        assert!(is_loopback_bind_url("http://localhost:4884"));
        assert!(is_loopback_bind_url("http://[::1]:4884"));
        assert!(!is_loopback_bind_url("http://172.24.16.1:4884"));
        assert!(!is_loopback_bind_url("http://0.0.0.0:4884"));
    }

    // ---- every check's rendered text, held to one shape ---------------------

    /// Every verdict this module's **pure** judges can be made to produce
    /// without a network, a Core or a bench.
    ///
    /// **What this corpus is for.** A long message here is written as a
    /// `\`-continued literal, which drops the newline *and* the next line's
    /// indentation. Wrap the same literal without the `\` and Rust keeps
    /// both: the indentation lands in the rendered sentence as a run of
    /// spaces, and every `contains` assertion on a fragment either side of
    /// the break still passes. That is exactly how check 14's two skip arms
    /// each shipped eighteen stray spaces, and how the second survived the
    /// first's fix (`81e20f4`, then task `umbrella/024`) — the test that
    /// existed asserted `detail.contains("another machine")`, a fragment
    /// before the break. So the guard is on the rendered text of *every*
    /// verdict, not on the arm that was caught.
    ///
    /// **Checks 4 and 12 go through [`judge_token`]/[`judge_dev_bench`], not
    /// [`check_token`]/[`check_dev_bench`].** Both checks' `async` half only
    /// gathers — a winner, a token, one HTTP response — and hands what it
    /// gathered to a synchronous judge, the same split [`judge_growth`]
    /// below uses. Every arm each judge can produce is in this corpus.
    ///
    /// **Check 16 goes through [`judge_growth`], not [`check_growth`].** The
    /// wrapper resolves a real data directory, which every test in this
    /// module is forbidden to do (decision 39; see check 16's test header),
    /// so the three notes the wrapper composes are passed in here instead.
    fn pure_verdicts() -> Vec<Check> {
        let mut out: Vec<Check> = Vec::new();

        let core = a_located("/usr/local/bin/embarch-core", false);
        let win_core = a_located("/mnt/c/Program Files/embarch/embarch-core.exe", true);
        let api = a_located("/usr/local/bin/embarch-api", false);
        let classes = [TopologyClass::Local, TopologyClass::WslHost, TopologyClass::Remote];

        // ---- check 1 --------------------------------------------------------
        for class in classes {
            for c in [None, Some(&core), Some(&win_core)] {
                for a in [None, Some(&api)] {
                    out.push(check_binaries(c, a, None, None, class));
                    out.push(check_binaries(
                        c,
                        a,
                        Some("embarch-core 0.1.0"),
                        Some("embarch-api 0.1.0"),
                        class,
                    ));
                }
            }
        }
        // Every provenance note decision 42 added, and the ones it stays quiet
        // about — each is its own sentence appended to the same detail.
        for found_by in [
            locate::FoundBy::EnvVar,
            locate::FoundBy::SavedState,
            locate::FoundBy::Path,
            locate::FoundBy::WindowsConventionalDir,
            locate::FoundBy::WindowsServiceRegistration,
            locate::FoundBy::AgentCliRegistration,
            locate::FoundBy::CanonicalInstall,
            locate::FoundBy::JustInstalled,
            locate::FoundBy::PendingInstall,
        ] {
            let mut a = a_located("/repo/target/debug/embarch-api", false);
            a.found_by = found_by;
            out.push(check_binaries(Some(&core), Some(&a), None, None, TopologyClass::Local));
        }

        // ---- checks 2 and 3 -------------------------------------------------
        let attempts: Vec<topology::Attempt> =
            topology::candidates(true, Some("172.24.16.1"), Some("bench.local"), 4884)
                .into_iter()
                .enumerate()
                .map(|(i, candidate)| topology::Attempt {
                    candidate,
                    outcome: if i == 0 {
                        ProbeOutcome::NotCore { status: 404 }
                    } else {
                        ProbeOutcome::Unreachable
                    },
                })
                .collect();
        let nothing_answered = CoreProbe {
            winner_base_url: None,
            winner_class: None,
            attempts,
        };
        out.push(check_reachable(&nothing_answered));
        for config_host in [None, Some("bench.local")] {
            for saved_host in [None, Some("stale.local")] {
                for c in [None, Some(&core), Some(&win_core)] {
                    out.push(check_service(&nothing_answered, config_host, saved_host, c));
                }
            }
        }
        for class in classes {
            let reached = CoreProbe {
                winner_base_url: Some("http://127.0.0.1:4884".to_string()),
                winner_class: Some(class),
                attempts: Vec::new(),
            };
            out.push(check_reachable(&reached));
            out.push(check_service(&reached, None, None, Some(&core)));
        }

        // ---- check 4 --------------------------------------------------------
        out.push(judge_token(TokenAttempt::Unreachable).0);
        out.push(judge_token(TokenAttempt::TokenError("no token configured and EMBARCH_CORE_TOKEN is unset".to_string())).0);
        out.push(judge_token(TokenAttempt::Ok200(r#"{"probes":[],"study_designer_schema_version":17,"core_version":"0.1.0"}"#.to_string())).0);
        out.push(judge_token(TokenAttempt::Ok200("not json".to_string())).0);
        out.push(judge_token(TokenAttempt::Unauthorized).0);
        out.push(judge_token(TokenAttempt::OtherStatus(500, "internal error".to_string())).0);
        out.push(judge_token(TokenAttempt::RequestFailed("request to http://127.0.0.1:4884/status timed out".to_string())).0);

        // ---- check 12 -------------------------------------------------------
        out.push(judge_dev_bench(DevBenchAttempt::Unreachable));
        out.push(judge_dev_bench(DevBenchAttempt::NoAuthedStatus));
        out.push(judge_dev_bench(DevBenchAttempt::TokenError));
        out.push(judge_dev_bench(DevBenchAttempt::Ok200(r#"{"port":"COM17"}"#.to_string())));
        out.push(judge_dev_bench(DevBenchAttempt::NotFound404));
        out.push(judge_dev_bench(DevBenchAttempt::OtherStatus(500, "internal error".to_string())));
        out.push(judge_dev_bench(DevBenchAttempt::RequestFailed(
            "request to http://127.0.0.1:4884/dev-bench/port timed out".to_string(),
        )));

        // ---- check 5 --------------------------------------------------------
        let usb = tempdir();
        usb_device(usb.path(), "1-2", "1366", Some("J-Link"));
        usb_device(usb.path(), "1-3", "0d28", None);
        let none_authed = no_probes();
        let one_probe = AuthedStatus {
            probes: vec![serde_json::json!({"id": "probe-1", "kind": "jlink"})],
            host_type_schema_version: Some(17),
            core_version: Some("0.1.0".to_string()),
            binary_sha256: None,
        };
        for scan in [
            UsbScan::NotLinux,
            UsbScan::CoreElsewhere,
            UsbScan::Scanned(Vec::new()),
            UsbScan::Scanned(scan_usb_debug_probes(usb.path())),
        ] {
            for authed in [None, Some(&none_authed), Some(&one_probe)] {
                out.push(check_probes(authed, &scan));
            }
        }

        // ---- check 6 --------------------------------------------------------
        let cfg = tempdir();
        let malformed = cfg.path().join("embarch.toml");
        std::fs::write(&malformed, "this is not toml =\n").unwrap();
        out.push(check_config(None, None).0);
        out.push(check_config(Some(&malformed), None).0);
        out.push(check_config(Some(&cfg.path().join("absent.toml")), None).0);

        // ---- checks 7, 8 and 9 ----------------------------------------------
        let projects = [
            sample_project("firmware-a", "nRF54L15"),
            sample_project("firmware-b", "not-a-chip"),
        ];
        out.push(check_build_commands(&[]));
        out.push(check_build_commands(&projects));
        out.push(check_chip(&[], None, None));
        out.push(check_chip(&projects, None, None));
        out.push(check_artifact_paths(&[]));
        out.push(check_artifact_paths(&projects));

        // ---- check 10 -------------------------------------------------------
        let regs = [
            registered(),
            McpRegistration::NotRegistered { looked_in: "/repo".to_string() },
            McpRegistration::NoCli { why: "no agent CLI config on this machine".to_string() },
            McpRegistration::UnreadableEntry {
                name: "embarch".to_string(),
                why: "the entry names no command".to_string(),
            },
        ];
        let handshakes = [
            HandshakeOutcome::Answered("embarch-api".to_string()),
            HandshakeOutcome::Failed("couldn't start `/bin/embarch-api`: No such file".to_string()),
            HandshakeOutcome::TimedOut,
        ];
        for reg in &regs {
            out.push(judge_mcp(reg, None, "claude mcp add embarch -- /bin/embarch-api"));
            for h in &handshakes {
                out.push(judge_mcp(reg, Some(h), "claude mcp add embarch -- /bin/embarch-api"));
            }
        }

        // ---- check 11 -------------------------------------------------------
        for core_host in [Ok(17), Ok(16), Err("Core isn't reachable (see check 3)")] {
            for bench_wire in [
                Ok((15, Some(true))),
                Ok((15, Some(false))),
                Ok((14, None)),
                Err("no dev-bench plugged in"),
            ] {
                out.push(judge_schema_versions(&versions(core_host, 17, bench_wire)));
            }
        }
        out.push(judge_schema_versions(&SchemaVersions {
            core_host: Ok(17),
            api_host: Err("couldn't run `/usr/local/bin/embarch-api`".to_string()),
            umbrella_host: 17,
            bench_wire: Ok((15, Some(true))),
        }));
        out.push(judge_schema_versions(&SchemaVersions {
            core_host: Ok(17),
            api_host: Ok(16),
            umbrella_host: 17,
            bench_wire: Err("no dev-bench plugged in"),
        }));

        // ---- check 13 -------------------------------------------------------
        let saved = state::State::default();
        out.push(check_firmware_version(&HelloOutcome::NoBench, &saved));
        out.push(check_firmware_version(
            &HelloOutcome::Unavailable("Core isn't reachable (see check 3)".to_string()),
            &saved,
        ));
        out.push(check_firmware_version(
            &HelloOutcome::Answered(HelloAck {
                schema_version: Some(15),
                compatible: Some(true),
                dev_bench_version: Some("v7".to_string()),
                raw: "{}".to_string(),
            }),
            &saved,
        ));

        // ---- check 14 -------------------------------------------------------
        let unrunnable = a_located("/no/such/embarch-core-xyz", false);
        for class in classes {
            out.push(check_flash_backend(None, class));
            out.push(check_flash_backend(Some(&unrunnable), class));
        }

        // ---- check 15 -------------------------------------------------------
        for served in [None, Some("0.1.0")] {
            for located in [
                None,
                Some("embarch-core 0.1.0"),
                Some("embarch-core 0.2.0"),
                Some("not a version line"),
            ] {
                out.push(judge_core_build(served, located, None, None));
            }
        }
        // Decision 56's hash arms, reachable only once the versions agree.
        let hash_a = "a".repeat(64);
        let hash_b = "b".repeat(64);
        for (served_sha256, located_sha256) in [
            (None, None),
            (Some(hash_a.as_str()), None),
            (None, Some(hash_a.as_str())),
            (Some(hash_a.as_str()), Some(hash_a.as_str())),
            (Some(hash_a.as_str()), Some(hash_b.as_str())),
        ] {
            out.push(judge_core_build(
                Some("0.1.0"),
                Some("embarch-core 0.1.0"),
                served_sha256,
                located_sha256,
            ));
        }

        // ---- check 16 -------------------------------------------------------
        let results = tempdir();
        let empty_dir = results.path().join("study_results");
        std::fs::create_dir_all(&empty_dir).unwrap();
        for _class in classes {
            out.push(judge_growth(None, "", &projects));
            out.push(judge_growth(Some(&empty_dir), "", &[]));
            out.push(judge_growth(Some(&results.path().join("never-created")), "", &[]));
        }
        // The three notes `check_growth` composes, which it cannot be asked
        // for here without resolving a real data directory.
        out.push(judge_growth(
            None,
            "study_results/ is on the remote Core's machine and can't be measured from here",
            &[],
        ));
        for class in classes {
            out.push(judge_growth(
                None,
                &format!("no data directory resolves for a {} Core here", class.as_str()),
                &[],
            ));
            out.push(judge_growth(
                Some(&empty_dir),
                &format!("assuming a {} Core — check 3 found no winner to ask", class.as_str()),
                &projects,
            ));
        }

        // ---- check 17 -------------------------------------------------------
        for recorded in [None, Some(TopologyClass::Local), Some(TopologyClass::WslHost), Some(TopologyClass::Remote)] {
            for reached in [
                None,
                Some((TopologyClass::Local, "http://127.0.0.1:4884")),
                Some((TopologyClass::WslHost, "http://172.24.16.1:4884")),
                Some((TopologyClass::Remote, "http://build-box.local:4884")),
            ] {
                for registered_bind in [None, Some("127.0.0.1"), Some("0.0.0.0"), Some("bench.local")] {
                    for setup_would_infer in classes {
                        out.push(judge_bind_address(&BindEvidence {
                            recorded,
                            reached,
                            registered: registered_bind,
                            setup_would_infer,
                            service_stopped: None,
                        }));
                    }
                }
            }
        }

        // ---- check 18 -------------------------------------------------------
        for row in freshness_fixtures() {
            out.push(judge_build_freshness(&[("embarch-api", row), ("embarch", Freshness::NotLocated)]));
        }

        out
    }

    fn an_identity(dirty: bool) -> BuildIdentity {
        BuildIdentity {
            commit: "744b94be2b96780f3e6539ba5ccc7e4cca34b960".to_string(),
            dirty,
            source_dir: PathBuf::from("/home/u/embarch-api"),
        }
    }

    /// Every arm of check 18's row, for the pure-verdict corpus.
    fn freshness_fixtures() -> Vec<Freshness> {
        let head = "9d27e12a0000000000000000000000000000000a".to_string();
        let mut rows = vec![Freshness::NotLocated, Freshness::NoIdentity("it predates embarch-api decision 93".into())];
        for dirty in [false, true] {
            rows.push(Freshness::Known(an_identity(dirty), Standing::Current));
            rows.push(Freshness::Known(an_identity(dirty), Standing::Behind { by: 1, head: head.clone() }));
            rows.push(Freshness::Known(an_identity(dirty), Standing::Behind { by: 12, head: head.clone() }));
            rows.push(Freshness::Known(an_identity(dirty), Standing::NotInCheckout { head: head.clone() }));
            rows.push(Freshness::Known(an_identity(dirty), Standing::NoCheckout));
        }
        rows
    }

    #[test]
    fn check_18_passes_a_binary_that_is_its_checkouts_head() {
        let c = judge_build_freshness(&[
            ("embarch-api", Freshness::Known(an_identity(false), Standing::Current)),
            ("embarch", Freshness::Known(an_identity(true), Standing::NoCheckout)),
        ]);
        assert_eq!(c.status, Status::Pass);
        assert_eq!(c.code, None);
        assert!(c.detail.contains("embarch-api is its checkout's HEAD (744b94be,"), "{}", c.detail);
        assert!(c.detail.contains("not a git checkout on this machine"), "{}", c.detail);
    }

    #[test]
    fn check_18_warns_behind_with_the_count_and_the_reconnect() {
        let head = "9d27e12a0000000000000000000000000000000a".to_string();
        let c = judge_build_freshness(&[
            ("embarch-api", Freshness::Known(an_identity(false), Standing::Behind { by: 3, head })),
            ("embarch", Freshness::NoIdentity("built outside a git checkout".into())),
        ]);
        assert_eq!(c.status, Status::Warn);
        // Behind outranks a missing identity in the same run.
        assert_eq!(c.code, Some("behind-checkout"));
        assert!(c.detail.contains("3 commits behind its checkout (built 744b94be, HEAD 9d27e12a"), "{}", c.detail);
        assert!(c.fix.as_deref().unwrap().contains("until it reconnects"));
    }

    #[test]
    fn check_18_names_a_commit_its_checkout_does_not_contain() {
        let c = judge_build_freshness(&[(
            "embarch-api",
            Freshness::Known(an_identity(true), Standing::NotInCheckout { head: "abcdef0123".into() }),
        )]);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.code, Some("not-in-checkout"));
        assert!(c.detail.contains("built with uncommitted changes"), "{}", c.detail);
    }

    #[test]
    fn api_build_reader_takes_each_shape_versions_can_print() {
        let current = r#"{"success":true,"api_version":"0.1.0","commit":"744b94be2b96","dirty":true,"source_dir":"/x"}"#;
        let id = api_build_from_output(true, current).unwrap();
        assert_eq!((id.commit.as_str(), id.dirty, id.source_dir), ("744b94be2b96", true, PathBuf::from("/x")));

        let old = r#"{"success":true,"api_version":"0.1.0","host_type_schema_version":20}"#;
        assert_eq!(api_build_from_output(true, old).err().unwrap(), "it predates embarch-api decision 93");
        let unknown = r#"{"commit":"unknown","dirty":false,"source_dir":"/x"}"#;
        assert_eq!(api_build_from_output(true, unknown).err().unwrap(), "built outside a git checkout");
        assert!(api_build_from_output(true, "not json").is_err());
        assert!(api_build_from_output(false, current).is_err());
    }

    /// `standing_in` against a real throwaway repository: current, behind by
    /// two, a commit the history does not hold, and a directory with no git.
    #[test]
    fn standing_in_reads_a_real_checkout() {
        let dir = std::env::temp_dir().join(format!("embarch-doctor-standing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let o = Command::new("git").arg("-C").arg(&dir).args(args).output().unwrap();
            assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        let commit = |msg: &str| {
            git(&["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", msg]);
            git(&["rev-parse", "HEAD"])
        };
        let first = commit("one");
        assert!(matches!(standing_in(&dir, &first), Standing::Current));
        commit("two");
        let third = commit("three");
        match standing_in(&dir, &first) {
            Standing::Behind { by, head } => assert_eq!((by, head), (2, third)),
            _ => panic!("expected Behind"),
        }
        assert!(matches!(
            standing_in(&dir, "0123456789abcdef0123456789abcdef01234567"),
            Standing::NotInCheckout { .. }
        ));
        std::fs::remove_dir_all(&dir).unwrap();

        let plain = std::env::temp_dir().join(format!("embarch-doctor-nogit-{}", std::process::id()));
        std::fs::create_dir_all(&plain).unwrap();
        // A temp directory can sit inside a repository on a dev machine; only
        // assert the no-checkout arm where git agrees there is none.
        let inside = Command::new("git").arg("-C").arg(&plain).args(["rev-parse", "HEAD"]).output().unwrap();
        if !inside.status.success() {
            assert!(matches!(standing_in(&plain, &first), Standing::NoCheckout));
        }
        std::fs::remove_dir_all(&plain).unwrap();
    }

    /// **No rendered verdict contains a run of two or more spaces**, in
    /// `detail` or in `fix`, for any check with a pure judge.
    ///
    /// A failure here is almost always a long literal wrapped without its
    /// trailing `\` — see [`pure_verdicts`] for why that is invisible to an
    /// ordinary `contains` assertion, and why this is a whole-module guard
    /// rather than one more assertion on the arm that was caught.
    #[test]
    fn no_check_renders_a_run_of_two_or_more_spaces() {
        let verdicts = pure_verdicts();

        // The corpus itself, asserted: an emptied or shrunken one would pass
        // the guard below while guarding nothing.
        let mut covered: Vec<u8> = verdicts.iter().map(|c| c.n).collect();
        covered.sort_unstable();
        covered.dedup();
        assert_eq!(covered, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]);

        let mut offenders: Vec<String> = Vec::new();
        let mut verbatim: Vec<u8> = Vec::new();
        for c in &verdicts {
            for (field, text) in [("detail", Some(&c.detail)), ("fix", c.fix.as_ref())] {
                let Some(text) = text else { continue };
                // Nothing in this module *authors* a multi-line message, so a
                // newline marks text rendered verbatim from somewhere else —
                // check 6's `{e:#}` of a `toml` parse error, whose caret
                // diagram is made of the very runs this test forbids. Its
                // layout is not ours to police, and the defect being guarded
                // against never produces a newline: the missing `\` swallows
                // one and leaves indentation behind.
                if text.contains('\n') {
                    verbatim.push(c.n);
                    continue;
                }
                if text.contains("  ") {
                    offenders.push(format!("check {} {field}: {text:?}", c.n));
                }
            }
        }
        // The exemption, pinned so it cannot quietly widen to cover a real
        // offender. This is a statement about the *fixtures*, not the
        // program: the trigger above is a literal `'\n'`, so what this
        // actually exempts is "checks whose fixture corpus contains a
        // newline" — check 6's caret diagram is the only one that does.
        // Foreign text with a multi-space run and no newline is an offender
        // today and this assertion cannot see it; that gap is closed at the
        // interpolation point instead (decision 43, `tasks/umbrella/031`),
        // not by widening this exemption.
        verbatim.sort_unstable();
        verbatim.dedup();
        assert_eq!(verbatim, vec![6]);
        offenders.sort();
        offenders.dedup();
        assert!(
            offenders.is_empty(),
            "a wrapped literal leaked its indentation into rendered text \
             (a long string needs a trailing `\\`):\n{}",
            offenders.join("\n")
        );

        // `--json` carries no ANSI escapes from any check (decision 43) —
        // verified across the whole corpus, not argued from one arm.
        let mut escaped: Vec<String> = Vec::new();
        for c in &verdicts {
            for (field, text) in [("detail", Some(&c.detail)), ("fix", c.fix.as_ref())] {
                let Some(text) = text else { continue };
                if text.contains('\u{1b}') {
                    escaped.push(format!("check {} {field}: {text:?}", c.n));
                }
            }
        }
        assert!(escaped.is_empty(), "an ANSI escape reached rendered text:\n{}", escaped.join("\n"));
    }

    /// **The runtime case decision 43 records**: check 1's judge, handed a
    /// version string shaped like the deployed `embarch-core.exe`'s actual
    /// stdout — a `tracing` warning with a newline, a multi-space run from
    /// its own indentation, and ANSI colour codes — still renders one clean
    /// line. `check_binaries` (not [`binary_version`]) is what this test
    /// calls, because that is what the guard above tests and what a fixture
    /// corpus can exercise without a subprocess.
    #[test]
    fn check_1_normalises_a_foreign_version_string() {
        let core = a_located("/usr/local/bin/embarch-core", false);
        let api = a_located("/usr/local/bin/embarch-api", false);
        let dirty = "\u{1b}[2m2026-09-07T00:24:33.426655Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m \
                     \u{1b}[2membarch_core\u{1b}[0m\u{1b}[2m:\u{1b}[0m failed to set up daily-rolling \
                     log file, falling back to stderr\n\nCaused by:\n    0: failed to create log \
                     file: Access is denied. (os error 5)\nembarch-core 0.1.4";
        let c = check_binaries(Some(&core), Some(&api), Some(dirty), Some("embarch-api 0.1.0"), TopologyClass::Local);
        assert!(!c.detail.contains('\n'), "{}", c.detail);
        assert!(!c.detail.contains("  "), "{}", c.detail);
        assert!(!c.detail.contains('\u{1b}'), "{}", c.detail);
        assert!(c.detail.contains("embarch-core 0.1.4"), "{}", c.detail);
    }

    // ---- the two budgets, and saying which failure it was ------------------

    /// A one-shot HTTP server that reads the request, waits `delay`, and only
    /// then answers a minimal `200` — the shape of a Core that is doing real
    /// work before it can reply. `std::net` and a thread, deliberately: this
    /// crate has no HTTP-mock dev-dependency and needs none for a socket that
    /// is merely slow.
    fn slow_http_server(delay: Duration) -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                std::thread::sleep(delay);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = stream.flush();
            }
        });
        (port, handle)
    }

    /// A loopback port with nothing listening: bound to learn a free number,
    /// then dropped, so a connect to it is refused rather than answered.
    fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    /// The whole mechanism behind `tasks/umbrella/030`, host-side: an endpoint
    /// that *does* answer is reported as unavailable when the budget is
    /// shorter than the work, and the same call under a budget sized for the
    /// work succeeds. Nothing here needs a bench — the failure was never about
    /// one.
    #[tokio::test]
    async fn an_endpoint_slower_than_its_budget_fails_and_the_same_one_answers_under_a_wider_budget() {
        let (port, server) = slow_http_server(Duration::from_millis(600));
        let base = format!("http://127.0.0.1:{port}");
        let err = authed_get(&base, "/dev-bench/hello", "t", Duration::from_millis(150))
            .await
            .unwrap_err();
        assert!(err.starts_with(&format!("request to {base}/dev-bench/hello timed out after 150 ms: ")), "{err}");
        // The URL once, not twice: `reqwest`'s own layer is skipped so the
        // cause is what follows the colon.
        assert_eq!(err.matches(&base).count(), 1, "{err}");
        server.join().unwrap();

        let (port, server) = slow_http_server(Duration::from_millis(600));
        let base = format!("http://127.0.0.1:{port}");
        let (status, _) = authed_get(&base, "/dev-bench/hello", "t", Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(status, 200);
        server.join().unwrap();
    }

    /// The other arm: nothing is listening, so no budget would have helped,
    /// and the message must not send the reader after the number.
    #[tokio::test]
    async fn a_refused_connection_says_so_instead_of_naming_the_budget() {
        let base = format!("http://127.0.0.1:{}", closed_port());
        let err = authed_get(&base, "/status", "t", Duration::from_millis(500))
            .await
            .unwrap_err();
        assert!(err.contains("could not connect"), "{err}");
        assert!(!err.contains("timed out"), "{err}");
    }

    /// **Why the fix had to touch the message and not only the constant.**
    /// `reqwest::Error`'s `Display` drops its source, so a timeout and a
    /// refusal render as the same sentence — which is exactly the string
    /// three live `doctor` runs printed, leaving "timed out" and "never
    /// connected" indistinguishable from the output alone. Pinned so a
    /// reqwest that starts distinguishing them is noticed here rather than
    /// leaving a message this module no longer needs to build.
    #[tokio::test]
    async fn reqwests_display_alone_does_not_say_which_failure_it_was() {
        let client = reqwest::Client::new();
        let (port, server) = slow_http_server(Duration::from_millis(600));
        let timed_out = client
            .get(format!("http://127.0.0.1:{port}/dev-bench/hello"))
            .timeout(Duration::from_millis(150))
            .send()
            .await
            .unwrap_err();
        server.join().unwrap();
        let refused = client
            .get(format!("http://127.0.0.1:{}/status", closed_port()))
            .timeout(Duration::from_millis(500))
            .send()
            .await
            .unwrap_err();

        assert!(timed_out.is_timeout(), "{timed_out}");
        assert!(!refused.is_timeout(), "{refused}");
        // Identical apart from the URL each one names — which is the whole
        // finding, and is character-for-character the sentence the live runs
        // printed.
        let sentence = |e: &reqwest::Error| e.to_string().split(" (").next().unwrap().to_string();
        assert_eq!(sentence(&timed_out), "error sending request for url");
        assert_eq!(sentence(&timed_out), sentence(&refused));
        for e in [&timed_out, &refused] {
            let rendered = e.to_string();
            for word in ["timed out", "timeout", "refused", "connect"] {
                assert!(!rendered.contains(word), "{rendered} names {word} without its source");
            }
        }
        // And the source chain does separate them, which is what
        // `describe_request_failure` reads.
        // `tcp connect error`, not the OS's own wording for a refusal, which
        // is not the same sentence on every platform this binary ships to.
        assert!(error_chain(&refused).contains("tcp connect error"), "{}", error_chain(&refused));
    }

    /// The naming rule, without a socket per arm: the budget is named only
    /// where it is the actionable number, and a connect that also ran out the
    /// clock is reported as the timeout it is.
    #[test]
    fn the_failure_verb_names_the_budget_only_when_the_clock_ran_out() {
        let budget = Duration::from_millis(500);
        assert_eq!(request_failure_verb(true, false, budget), "timed out after 500 ms");
        assert_eq!(request_failure_verb(false, true, budget), "could not connect");
        assert_eq!(request_failure_verb(true, true, budget), "timed out after 500 ms");
        assert_eq!(request_failure_verb(false, false, budget), "failed");
    }

    /// Foreign text goes into `detail`, and `detail` is one line with no run
    /// of two spaces (decision 43) — so the flattening happens where the
    /// foreign text is introduced, not in the test that reads it back.
    #[test]
    fn an_error_chain_is_flattened_to_one_line() {
        #[derive(Debug)]
        struct Inner;
        impl std::fmt::Display for Inner {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "os error 10060\n   after  two hops\r")
            }
        }
        impl std::error::Error for Inner {}

        #[derive(Debug)]
        struct Outer(Inner);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "error sending request")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let rendered = error_chain(&Outer(Inner));
        assert_eq!(rendered, "error sending request: os error 10060 after two hops");
        assert!(!rendered.contains("  "));
        assert!(!rendered.contains('\n'));
    }

    /// The two budgets are two, and the wider one is the one the handshake
    /// call gets. A constant is cheap to widen and cheap to collapse back
    /// into one by accident; this is the statement that they are sized for
    /// different work (decision 44).
    #[test]
    fn the_handshake_budget_is_its_own_and_is_wider_than_a_device_scan() {
        assert!(LINK_HANDSHAKE_GET_TIMEOUT > DEVICE_SCAN_GET_TIMEOUT);
        assert_eq!(DEVICE_SCAN_GET_TIMEOUT, Duration::from_millis(500));
    }
}
