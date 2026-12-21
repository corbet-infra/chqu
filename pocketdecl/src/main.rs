//! pocketdecl: apply declared OIDC clients and per-user custom claims to
//! Pocket ID, then verify and report drift. A Rust rewrite of the shell
//! program that applied the declaration (bash + jq + curl): same
//! environment contract, same messages, same exit codes.
//!
//!   1. check the declaration (`oidc-clients.json`, `user-claims.json`);
//!   2. wait for Pocket ID (`/healthz`), read the live state;
//!   3. apply (create/update/groups/delete clients, set claims), or print
//!      the plan with `DRY_RUN=1`;
//!   4. verify: re-plan must be empty, the logo/secret guard unchanged,
//!      drift reported (`DRIFT:` lines; exit 3 in `DRIFT_MODE=fatal`).
//!
//! Environment: `POCKET_ID_API_KEY`, `POCKET_ID_URL` and `DECLARED_DIR`
//! are required (unset or empty is exit 1, checked in that order, before
//! touching files or the network); `DRY_RUN` (`0`|`1`) is required too and
//! has no default (exit 2). `CA_FILE` (empty: system roots) and
//! `DRIFT_MODE` (`report`|`fatal`, default `report`) are optional. The test-only
//! `POCKETDECL_HEALTH_TRIES` / `POCKETDECL_HEALTH_DELAY_MS` /
//! `POCKETDECL_HTTP_TIMEOUT_SECS` shorten the waits; unset means the
//! shell's values (30 tries, 5 s apart, 60 s timeouts).
//!
//! Exit codes: 0 ok (drift allowed in report mode) · 1 apply problems
//! (including a lost logo or secret list) or a missing required variable
//! · 2 usage errors (bad declaration, bad `DRIFT_MODE`/`DRY_RUN`) · 3
//! drift in fatal mode · 4 protocol failures (Pocket ID unreachable, a
//! read failed; an `CA_FILE` that cannot be read).
//!
//! A dry run exits 3 when there is something to change or drift (in either
//! mode), 1 with a problem, else 0. `--version` prints the name and version.
//!
//! `--report FILE` also writes what the run found as a drift report; see `report.rs`. With it
//! the exit codes are 0 equal or applied, 3 differs and not applied (a dry run; drift in fatal mode), 1 failed
//! (also where it is 4 without), 2 bad input, and a report is written with 0 and 3 only.
//!
//! Without `--report` no local state is written. The API key is held only in memory and sent
//! only in the `X-API-KEY` header; claim values are never printed.

mod claims;
mod client;
mod declared;
mod plan;
mod report;
mod state;
mod verify;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{json, Value};

use claims::ClaimOp;
use plan::PlanOp;
use state::LiveState;

/// Exit code for the failures the shell surfaced only through a died
/// pipeline (curl/jq under `set -e` with `pipefail`): 4.
pub const PROTOCOL_EXIT: u8 = 4;

pub enum RunError {
    Exit(u8, String),
}

struct Config {
    url: String,
    api_key: String,
    declared_dir: PathBuf,
    ca_file: String,
    drift_mode: String, // "report" | "fatal"
    dry_run: bool,
    report: Option<PathBuf>,
}

fn env_or(key: &str, default: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_owned(),
    }
}

/// A required variable: unset or empty is exit 1.
fn required(key: &str) -> Result<String, RunError> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => Err(RunError::Exit(
            1,
            format!("pocketdecl: {key}: {key} is required"),
        )),
    }
}

/// The arguments: nothing, or `--report FILE`. `--version` is answered before.
fn report_file() -> Result<Option<PathBuf>, RunError> {
    let usage = || {
        RunError::Exit(
            2,
            "usage: pocketdecl [--report FILE | --version]".to_owned(),
        )
    };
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

/// The dry run's line for a client's allowed groups, by name: it says who gets access.
fn would_set_groups(name: &str, id: &str, user_group_ids: &[Value], live: &LiveState) {
    let mut names: Vec<&str> = live
        .groups
        .iter()
        .filter(|g| g.get("id").is_some_and(|i| user_group_ids.contains(i)))
        .filter_map(|g| g.get("name").and_then(Value::as_str))
        .collect();
    names.sort_unstable();
    let list = if names.is_empty() {
        String::new()
    } else {
        format!(": {}", names.join(", "))
    };
    println!(
        "WOULD: set the allowed groups of client {name} ({id}) to {} group(s){list}",
        user_group_ids.len()
    );
}

fn run(report_path: Option<PathBuf>) -> Result<u8, RunError> {
    // Required variables first, in this order, before touching files or
    // the network (exit 1); then DRIFT_MODE / DRY_RUN (exit 2).
    let api_key = required("POCKET_ID_API_KEY")?;
    let url = required("POCKET_ID_URL")?;
    let declared_dir = required("DECLARED_DIR")?;
    let drift_mode = env_or("DRIFT_MODE", "report");
    if drift_mode != "report" && drift_mode != "fatal" {
        return Err(RunError::Exit(
            2,
            "DRIFT_MODE must be report or fatal".into(),
        ));
    }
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
        api_key,
        declared_dir: PathBuf::from(declared_dir),
        ca_file: env_or("CA_FILE", ""),
        drift_mode,
        dry_run,
        report: report_path,
    };

    // 1. the declaration, checked before any server contact (exit 2)
    let (decl, declc) = declared::load(&cfg.declared_dir).map_err(|m| RunError::Exit(2, m))?;

    // The CA file is read up front when set: an unreadable one fails here
    // (exit 4), before any request, like curl's --cacert error. Empty
    // means the platform verifier (system roots).
    let ca_pem: Option<Vec<u8>> = if cfg.ca_file.is_empty() {
        None
    } else {
        Some(
            std::fs::read(&cfg.ca_file)
                .map_err(|e| RunError::Exit(PROTOCOL_EXIT, format!("{}: {}", cfg.ca_file, e)))?,
        )
    };
    let timeout_secs: u64 = std::env::var("POCKETDECL_HTTP_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    let agent =
        client::Client::agent_with_roots(ca_pem.as_deref(), Duration::from_secs(timeout_secs))
            .map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))?;
    let client = client::Client::new(&cfg.url, &cfg.api_key, agent);

    // 2. wait for Pocket ID
    wait_for_pocket_id(&client);

    // 3. read the live state
    println!("=== read the live state ===");
    let live = fetch(&client, &decl)?;
    println!(
        "declared: {} clients, {} absent; live: {} clients, {} groups",
        decl.clients.len(),
        decl.absent.len(),
        live.clients.len(),
        live.groups.len()
    );
    // A client that is restricted only in Pocket ID would lose its groups to
    // a declaration that names none: stop before anything is written.
    if let Some(id) = plan::unnamed_restriction(&decl, &live) {
        return Err(RunError::Exit(
            2,
            format!("oidc-clients.json: client {id} is restricted in Pocket ID and the declaration does not name allowedUserGroups ([] for no group)"),
        ));
    }
    let guard_before = plan::guard_snapshot(&decl, &live);
    let client_plan = plan::plan_clients(&decl, &live);
    let claim_plan = claims::plan_claims(&declc, &live);
    // For the report: what the plans are about to write.
    let mut drift_entries = report::planned(&client_plan, &claim_plan, &declc.claim, &live);

    // 4. apply
    if cfg.dry_run {
        println!("=== apply (DRY RUN: nothing is written) ===");
    } else {
        println!("=== apply ===");
    }
    if client_plan.is_empty() {
        println!("nothing to do: every declared client already matches");
    }
    let mut n_problems: usize = 0;
    let mut n_writes: usize = 0;
    for op in &client_plan {
        match op {
            PlanOp::Problem { id, name, msg } => {
                println!("APPLY: client {name} ({id}) {msg}");
                n_problems += 1;
            }
            PlanOp::Create {
                id,
                name,
                body,
                user_group_ids,
                restricted,
            } => {
                if cfg.dry_run {
                    println!("WOULD: create client {name} ({id})");
                    if *restricted {
                        would_set_groups(name, id, user_group_ids, &live);
                    }
                    continue;
                }
                match client.post("/oidc/clients", body) {
                    Ok(_) => {
                        println!("created client {name} ({id})");
                        n_writes += 1;
                        if *restricted {
                            let b = json!({"userGroupIds": user_group_ids});
                            match client.put(&format!("/oidc/clients/{id}/allowed-user-groups"), &b)
                            {
                                Ok(_) => {
                                    println!("  allowed groups set ({})", user_group_ids.len());
                                    n_writes += 1;
                                }
                                Err(e) => {
                                    eprintln!("{e}");
                                    n_problems += 1;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        n_problems += 1;
                    }
                }
            }
            PlanOp::Update {
                id,
                name,
                body,
                fields,
            } => {
                if cfg.dry_run {
                    println!("WOULD: update client {name} ({id}): {}", fields.join(", "));
                    continue;
                }
                match client.put(&format!("/oidc/clients/{id}"), body) {
                    Ok(_) => {
                        println!("updated client {name} ({id}): {}", fields.join(", "));
                        n_writes += 1;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        n_problems += 1;
                    }
                }
            }
            PlanOp::Groups {
                id,
                name,
                user_group_ids,
            } => {
                if cfg.dry_run {
                    would_set_groups(name, id, user_group_ids, &live);
                    continue;
                }
                let b = json!({"userGroupIds": user_group_ids});
                match client.put(&format!("/oidc/clients/{id}/allowed-user-groups"), &b) {
                    Ok(_) => {
                        println!(
                            "set the allowed groups of client {name} ({id}) ({})",
                            user_group_ids.len()
                        );
                        n_writes += 1;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        n_problems += 1;
                    }
                }
            }
            PlanOp::Delete { id, name } => {
                if cfg.dry_run {
                    println!("WOULD: delete client {name} ({id}) (declared absent)");
                    continue;
                }
                match client.delete(&format!("/oidc/clients/{id}")) {
                    Ok(_) => {
                        println!("deleted client {name} ({id}) (declared absent)");
                        n_writes += 1;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        n_problems += 1;
                    }
                }
            }
        }
    }

    println!(
        "=== user claims ({}, {} declared) ===",
        declc.claim,
        declc.users.len()
    );
    if claim_plan.is_empty() {
        println!("nothing to do: every declared claim already matches");
    }
    for op in &claim_plan {
        match op {
            ClaimOp::Problem { user, msg } => {
                println!("APPLY: user {user} {msg}");
                n_problems += 1;
            }
            ClaimOp::Set { user, id, body } => {
                if cfg.dry_run {
                    println!("WOULD: set the claim {} of user {user}", declc.claim);
                    continue;
                }
                match client.put(&format!("/custom-claims/user/{id}"), body) {
                    Ok(_) => {
                        println!("set the claim {} of user {user}", declc.claim);
                        n_writes += 1;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        n_problems += 1;
                    }
                }
            }
        }
    }

    if cfg.dry_run {
        // The shell counted lines that are not problems: every planned
        // operation. Problems were counted above, writes were not made.
        // A restricted client that is created has its groups set by a second one.
        let planned = client_plan.iter().filter(|o| !o.is_problem()).count()
            + client_plan
                .iter()
                .filter(|o| {
                    matches!(
                        o,
                        PlanOp::Create {
                            restricted: true,
                            ..
                        }
                    )
                })
                .count()
            + claim_plan.iter().filter(|o| !o.is_problem()).count();
        let drift = verify::drift_lines(&decl, &declc, &live);
        for d in &drift {
            println!("{d}");
        }
        println!(
            "result: dry run, {planned} write operation(s) planned, apply-problems={n_problems} drift={} mode={}",
            drift.len(),
            cfg.drift_mode
        );
        let _ = n_writes;
        if n_problems > 0 {
            return Ok(1);
        }
        let Some(path) = &cfg.report else {
            return Ok(if planned + drift.len() > 0 { 3 } else { 0 });
        };
        drift_entries.extend(verify::foreign(&decl, &declc, &live));
        return report::write(path, &cfg.url, false, drift_entries);
    }

    // 5. verify
    println!();
    println!("=== verify ===");
    let live2 = fetch(&client, &decl)?;
    let findings = verify::verify_findings(&decl, &declc, &live2, &guard_before);
    let n_apply = n_problems + findings.len();
    for f in &findings {
        println!("{f}");
    }
    let drift = verify::drift_lines(&decl, &declc, &live2);
    for d in &drift {
        println!("{d}");
    }
    println!(
        "declared: {} clients; live: {} clients, {} groups, {} users",
        decl.clients.len(),
        live2.clients.len(),
        live2.groups.len(),
        live2.users.len()
    );
    println!(
        "result: apply-problems={} drift={} mode={}",
        n_apply,
        drift.len(),
        cfg.drift_mode
    );
    if n_apply > 0 {
        return Ok(1);
    }
    let fatal = !drift.is_empty() && cfg.drift_mode == "fatal";
    let mut code = 0;
    if let Some(path) = &cfg.report {
        drift_entries.extend(verify::foreign(&decl, &declc, &live2));
        code = report::write(path, &cfg.url, true, drift_entries)?;
    }
    Ok(if fatal { 3 } else { code })
}

fn fetch(client: &client::Client, decl: &declared::Declaration) -> Result<LiveState, RunError> {
    state::fetch_state(client, decl).map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))
}

/// The shell's wait loop: tries, "waiting for Pocket ID ..." after each
/// failure (including the last), delay apart. The test-only env vars
/// shorten it; unset means the shell's values.
fn wait_for_pocket_id(client: &client::Client) {
    let tries: u32 = std::env::var("POCKETDECL_HEALTH_TRIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let delay_ms: u64 = std::env::var("POCKETDECL_HEALTH_DELAY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5000);
    for _ in 0..tries {
        if client.health_ok() {
            return;
        }
        println!("waiting for Pocket ID ...");
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
    }
    // After the loop the shell went on to fetch_state, which failed and
    // killed the script (exit 4). The caller sees that as the fetch error.
}
