//! lldapdecl: apply the declared users, groups and memberships to LLDAP in
//! additive mode, prune undeclared attributes when asked, then verify and
//! report drift. A Rust rewrite of the shell program that applied a
//! declaration (bash, jq, jo, curl, and the upstream bootstrap of lldap v0.6.3):
//! same environment contract, same messages, same exit codes.
//!
//!   1. check the declaration (each file an array, no password, plain names);
//!   2. wait for LLDAP (`/health`, up to 30 tries), log in, read the live
//!      avatars of declared users;
//!   3. apply additively (creates what is missing, updates what differs and
//!      nothing else, never deletes a user, a group or a membership; a field
//!      the declaration does not name is never sent);
//!   4. with PRUNE=true, delete undeclared custom attributes and remove
//!      values no longer declared, printing a `PRUNE:` line per action;
//!   5. verify against the live directory (avatars and undeclared fields
//!      must be as before): `APPLY:` problems exit 1,
//!      `DRIFT:` lines exit 3 in DRIFT_MODE=fatal (0 in report).
//!
//! Environment: LLDAP_URL, LLDAP_CA_FILE, LLDAP_ADMIN_PASSWORD and
//! DECLARED_DIR are required (no default names a deployment: unset or empty
//! is exit 1); DRY_RUN (0|1) is required too and has no default (exit 2);
//! LLDAP_ADMIN_USERNAME (default admin), DRIFT_MODE
//! (report|fatal, default report), PRUNE (true|false, default false).
//! The test-only LLDAPDECL_HEALTH_TRIES / LLDAPDECL_HEALTH_DELAY_MS
//! shorten the wait loop; unset means 30 tries every 5 seconds, as the shell.
//!
//! Exit codes: 0 ok (drift allowed in report mode), 1 apply problems, a
//! failed prune/query check or a missing required variable, 2 usage errors
//! (password or avatar source declared, unsafe name, bad DRIFT_MODE/PRUNE/DRY_RUN,
//! unreadable declaration, unusable attribute list), 3 drift in fatal mode,
//! 4 protocol failures (LLDAP unreachable, login impossible) where the shell
//! died inside a curl/jq pipeline.
//!
//! `--version` prints the name and version and needs no variable.
//!
//! `--report FILE` also writes what the run found as a drift report; see `report.rs`. With it
//! the exit codes are 0 applied, 3 drift in fatal mode, 1 failed (also where it is 4 without), 2 bad input, and a
//! report is written with 0 and 3 only.
//!
//! With DRY_RUN=1 nothing is written: what a run would create, change or
//! remove is printed as `WOULD:` lines by name, and the exit code is 3 when
//! there is such a change or drift, 1 when the declaration could not be
//! carried out.
//!
//! Without `--report` no local state is written. The password is held only in memory and sent
//! only in the login body; the token only in an Authorization header.

mod apply;
mod client;
mod declared;
mod dry;
mod prune;
mod report;
mod verify;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine;

/// Exit code for the failures the shell surfaced only through a died
/// pipeline (curl/jq under `set -e` with `pipefail`), measured on the old
/// program against a dead LLDAP: 4.
pub const PROTOCOL_EXIT: u8 = 4;

pub enum RunError {
    Exit(u8, String),
}

struct Config {
    url: String,
    ca_file: String,
    username: String,
    password: String,
    declared_dir: PathBuf,
    drift_mode: String, // "report" | "fatal"
    prune: bool,
    dry_run: bool,
    report: Option<PathBuf>,
}

fn env_or(key: &str, default: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_owned(),
    }
}

/// A required variable: unset or empty is exit 1, like the password.
fn required(key: &str) -> Result<String, RunError> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => Err(RunError::Exit(
            1,
            format!("lldapdecl: {key}: {key} is required"),
        )),
    }
}

/// The arguments: nothing, or `--report FILE`. `--version` is answered before.
fn report_file() -> Result<Option<PathBuf>, RunError> {
    let usage = || RunError::Exit(2, "usage: lldapdecl [--report FILE | --version]".to_owned());
    let mut args = std::env::args_os().skip(1);
    let Some(first) = args.next() else {
        return Ok(None);
    };
    match (first.to_str(), args.next(), args.next()) {
        (Some("--report"), Some(file), None) if !file.is_empty() => Ok(Some(PathBuf::from(file))),
        _ => Err(usage()),
    }
}

/// `DRY RUN` or `REAL RUN`, set once DRY_RUN is read: the first and the last line of the output name it.
static KIND: OnceLock<&str> = OnceLock::new();

fn main() -> ExitCode {
    // Answered without any variable set: a job asks this first, to refuse a version that does not know DRY_RUN
    // (one that does not know `--version` either ends here with 1 and does nothing, as long as it is given no environment).
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|a| a == "--version") && args.next().is_none() {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let result = report_file().and_then(|report| {
        let reporting = report.is_some();
        run(report).map_err(|RunError::Exit(code, msg)| {
            // a run with a report has one code for "failed"
            let code = if reporting && code == PROTOCOL_EXIT {
                1
            } else {
                code
            };
            RunError::Exit(code, msg)
        })
    });
    let code = match result {
        Ok(code) => code,
        Err(RunError::Exit(code, msg)) => {
            eprintln!("{msg}");
            code
        }
    };
    if let Some(kind) = KIND.get() {
        println!("{kind} ended with exit {code}");
    }
    ExitCode::from(code)
}

fn run(report_path: Option<PathBuf>) -> Result<u8, RunError> {
    // The shell read its contract in this order, under `set -u`: an unset or
    // empty LLDAP_ADMIN_PASSWORD aborts before anything else (exit 1, the
    // shell's own message). The three variables that used to carry a
    // deployment's default (the front, its CA file, the declaration
    // directory) are required in the same place; then DRIFT_MODE and PRUNE
    // are validated (exit 2) before the server is touched.
    let password = required("LLDAP_ADMIN_PASSWORD")?;
    let url = required("LLDAP_URL")?;
    let ca_file = required("LLDAP_CA_FILE")?;
    let declared_dir = required("DECLARED_DIR")?;
    let drift_mode = env_or("DRIFT_MODE", "report");
    if drift_mode != "report" && drift_mode != "fatal" {
        return Err(RunError::Exit(
            2,
            "DRIFT_MODE must be report or fatal".into(),
        ));
    }
    let prune_s = env_or("PRUNE", "false");
    let prune = match prune_s.as_str() {
        "true" => true,
        "false" => false,
        _ => return Err(RunError::Exit(2, "PRUNE must be true or false".into())),
    };
    // No default: a run that writes is asked for by name, so a variable lost or misspelt writes nothing.
    let dry_run = match std::env::var("DRY_RUN").as_deref() {
        Ok("0") => false,
        Ok("1") => true,
        _ => return Err(RunError::Exit(2, "DRY_RUN must be given as 0 or 1".into())),
    };
    let (kind, does) = if dry_run {
        ("DRY RUN", "nothing is written")
    } else {
        ("REAL RUN", "what differs is written")
    };
    KIND.set(kind).ok();
    println!("{kind}: {does}");
    let cfg = Config {
        url,
        ca_file,
        username: env_or("LLDAP_ADMIN_USERNAME", "admin"),
        password,
        declared_dir: PathBuf::from(declared_dir),
        drift_mode,
        prune,
        dry_run,
        report: report_path,
    };

    // 1. the declaration, checked before any server contact (exit 2)
    let decl = declared::load(&cfg.declared_dir).map_err(|m| RunError::Exit(2, m))?;

    // The CA file is read up front: curl refused a missing --cacert in the
    // first health call, before any waiting. An empty file is accepted (it
    // simply trusts nothing, which only matters over HTTPS).
    let ca_pem = std::fs::read(&cfg.ca_file)
        .map_err(|e| RunError::Exit(PROTOCOL_EXIT, format!("{}: {}", cfg.ca_file, e)))?;
    let agent =
        client::Client::agent_with_roots(&ca_pem).map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))?;
    let mut client = client::Client::with_agent(&cfg.url, agent);

    // 2. wait for LLDAP, then log in
    wait_for_lldap(&client);
    client
        .login(&cfg.username, &cfg.password)
        .map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))?;

    // The live avatars of declared users, read before the apply: the verify wants each one as it was.
    let avatars_before = read_avatars(&client, &decl)?;

    // Everything is read before anything is written: what cannot be read stops the run here. The findings are
    // what the apply is about to create or change (the report names them).
    let findings = verify::compare(&client, &decl, &avatars_before, &Default::default())?;
    if cfg.dry_run {
        return dry_run_of(&client, &cfg, &decl, &findings);
    }
    let mut drift = findings.to_apply();

    // 3. the additive apply
    println!("=== apply (additive: DO_CLEANUP=false) ===");
    apply::apply(&client, &decl, &findings, cfg.prune)?;

    // 4. prune (attributes only), before the verify
    if cfg.prune {
        println!();
        println!("=== prune (attributes only) ===");
        drift.extend(prune::prune(&client, &decl)?);
    }

    // 5. verify against the live directory
    println!();
    println!("=== verify ===");
    let outcome = verify::verify(
        &client,
        &decl,
        &avatars_before,
        findings.undeclared_fields(),
    )?;
    println!(
        "result: apply-problems={} drift={} mode={}",
        outcome.apply_problems, outcome.drift, cfg.drift_mode
    );
    if outcome.apply_problems > 0 {
        return Ok(1);
    }
    let fatal = outcome.drift > 0 && cfg.drift_mode == "fatal";
    let mut code = 0;
    if let Some(path) = &cfg.report {
        drift.extend(outcome.foreign);
        code = report::write(path, &cfg.url, true, drift)?;
    }
    Ok(if fatal { 3 } else { code })
}

/// `DRY_RUN=1`: print the plan and end with 1 when a run could not carry the declaration out, else 3 when it would
/// change something or something is live and not declared, else 0.
fn dry_run_of(
    client: &client::Client,
    cfg: &Config,
    decl: &declared::Declaration,
    findings: &verify::Findings,
) -> Result<u8, RunError> {
    println!("=== dry run: nothing is written ===");
    let mut plan = dry::plan(client, decl, findings, cfg.prune)?;
    for line in plan.problems.iter().chain(&plan.would) {
        println!("{line}");
    }
    let mut foreign = 0;
    for (line, entry) in findings.drift_lines() {
        println!("{line}");
        foreign += 1;
        // what the prune would remove is in the plan already
        if !plan.drift.iter().any(|d| d.object == entry.object) {
            plan.drift.push(entry.clone());
        }
    }
    println!("{}", findings.counts(decl));
    println!(
        "result: dry run, {} change(s) planned, apply-problems={} drift={foreign} mode={}",
        plan.would.len(),
        plan.problems.len(),
        cfg.drift_mode
    );
    if !plan.problems.is_empty() {
        return Ok(1);
    }
    let changes = if plan.would.is_empty() && foreign == 0 {
        0
    } else {
        3
    };
    match &cfg.report {
        // the report counts what is live and not declared too
        Some(path) => report::write(path, &cfg.url, false, plan.drift),
        None => Ok(changes),
    }
}

/// The shell's wait loop: 30 tries, "waiting for lldap ..." after each
/// failure (including the last), 5 seconds apart. The test-only env vars
/// shorten it; unset means the shell's values.
fn wait_for_lldap(client: &client::Client) {
    let tries: u32 = std::env::var("LLDAPDECL_HEALTH_TRIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let delay_ms: u64 = std::env::var("LLDAPDECL_HEALTH_DELAY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5000);
    for _ in 0..tries {
        if client.health_ok() {
            return;
        }
        println!("waiting for lldap ...");
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
    }
    // After the loop the shell went on to the login pipeline, which failed
    // (curl -f) and killed the script. The caller sees that as the login
    // error; nothing is printed here beyond the waits.
}

/// `{ users { id avatar } }` filtered to the declared users that carry one:
/// id -> decoded bytes.
fn read_avatars(
    client: &client::Client,
    decl: &declared::Declaration,
) -> Result<BTreeMap<String, Vec<u8>>, RunError> {
    let v = client
        .gql_query("{ users { id avatar } }")
        .map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))?;
    let declared_ids: std::collections::BTreeSet<&str> = decl
        .users
        .iter()
        .filter_map(|u| u.get("id").and_then(|v| v.as_str()))
        .collect();
    let mut out = BTreeMap::new();
    // The shell's `gql ... | jq -c '[.data.users[] | ...]'` died when the answer had no `data.users` list (an answer
    // that carries `errors` and `data: null`): under `pipefail` and `set -e` before the first write, as here. Going on
    // would leave the verify nothing to compare the avatars with.
    let Some(users) = v
        .get("data")
        .and_then(|d| d.get("users"))
        .and_then(|u| u.as_array())
    else {
        return Err(RunError::Exit(
            PROTOCOL_EXIT,
            "the avatar query answered no list of users".into(),
        ));
    };
    for u in users {
        let Some(id) = u.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let avatar = u.get("avatar").and_then(|v| v.as_str()).unwrap_or("");
        if avatar.is_empty() || !declared_ids.contains(id) {
            continue;
        }
        match base64::engine::general_purpose::STANDARD.decode(avatar) {
            Ok(bytes) => {
                out.insert(id.to_owned(), bytes);
            }
            Err(_) => {
                // The shell's `base64 -d` died with exit 1 here.
                return Err(RunError::Exit(
                    1,
                    format!("the avatar of user {id} is not base64"),
                ));
            }
        }
    }
    Ok(out)
}
