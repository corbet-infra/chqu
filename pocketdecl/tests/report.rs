//! `--report FILE`: the drift report of a run against the fake Pocket ID, and its exit codes.

#[path = "fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pocketdecl-report-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("tmpdir");
    std::fs::write(
        d.join("oidc-clients.json"),
        json!({"clients": [{"id": "new", "name": "New App", "callbackURLs": ["https://new.example.org/cb"]}],
               "absent": [{"id": "old", "name": "Old App"}], "localUsers": []})
        .to_string(),
    )
    .expect("clients");
    std::fs::write(
        d.join("user-claims.json"),
        json!({"claim": "mailbox", "users": {"anna": "anna@example.org"}}).to_string(),
    )
    .expect("claims");
    d
}

/// One client to delete, one nobody declared, and a user without the claim.
fn live() -> fake::State {
    let mut st = fake::State::empty();
    for (id, name) in [("old", "Old App"), ("rogue", "Rogue App")] {
        st.clients.insert(
            id.into(),
            fake::ClientRow {
                fields: json!({"id": id, "name": name}),
                ..Default::default()
            },
        );
    }
    st.users.push(fake::UserRow {
        id: "u1".into(),
        username: "anna".into(),
        ldap_id: Some("uid=anna".into()),
        first_name: "Anna".into(),
        custom_claims: vec![],
    });
    st
}

fn run(url: &str, dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pocketdecl"));
    cmd.args(args)
        .current_dir(dir)
        .env_clear()
        .env("POCKET_ID_API_KEY", "fake-key")
        .env("DRY_RUN", "0")
        .env("POCKET_ID_URL", url)
        .env("DECLARED_DIR", dir)
        .env("POCKETDECL_HEALTH_TRIES", "2")
        .env("POCKETDECL_HEALTH_DELAY_MS", "10")
        .env("POCKETDECL_HTTP_TIMEOUT_SECS", "10");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run pocketdecl")
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn report(dir: &Path) -> Value {
    let text = std::fs::read_to_string(dir.join("report.json")).expect("a report");
    driftreport::Report::from_json(&text).expect("a valid report");
    assert!(!text.contains("anna@example.org"), "a claim value: {text}");
    serde_json::from_str(&text).expect("json")
}

fn entries(report: &Value) -> Vec<(String, String)> {
    report["drift"]
        .as_array()
        .expect("drift")
        .iter()
        .map(|d| {
            (
                d["action"].as_str().unwrap().to_owned(),
                d["object"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, o)| ((*a).to_owned(), (*o).to_owned()))
        .collect()
}

const FOUND: [(&str, &str); 4] = [
    ("create", "client/new"),
    ("delete", "client/old"),
    ("create", "user/anna/claim/mailbox"),
    ("foreign", "client/rogue"),
];

#[test]
fn a_dry_run_reports_what_differs_and_exits_3() {
    let dir = tmpdir("dry");
    let fake = fake::Fake::start(live());
    let env = [("DRY_RUN", "1")];
    // without a report a dry run exits 3 too: there is something to change
    assert_eq!(run(&fake.url(), &dir, &[], &env).status.code(), Some(3));
    let out = run(&fake.url(), &dir, &["--report", "report.json"], &env);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    let r = report(&dir);
    assert_eq!(r["tool"], "pocketdecl");
    assert_eq!(r["compared"], fake.url().as_str());
    assert_eq!(r["applied"], false);
    assert_eq!(entries(&r), pairs(&FOUND));
    assert!(fake.write_requests().is_empty());
}

#[test]
fn an_applied_run_reports_what_differed_before() {
    let dir = tmpdir("apply");
    let fake = fake::Fake::start(live());
    let out = run(&fake.url(), &dir, &["--report", "report.json"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let r = report(&dir);
    assert_eq!(r["applied"], true);
    assert_eq!(entries(&r), pairs(&FOUND));

    // nothing left to write: only what is not declared stays
    let out = run(&fake.url(), &dir, &["--report", "report.json"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        entries(&report(&dir)),
        pairs(&[("foreign", "client/rogue")])
    );

    let out = run(
        &fake.url(),
        &dir,
        &["--report", "report.json"],
        &[("DRIFT_MODE", "fatal")],
    );
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
}

#[test]
fn a_run_that_fails_writes_no_report() {
    let dir = tmpdir("fails");
    let dead = "http://127.0.0.1:1";
    assert_eq!(run(dead, &dir, &[], &[]).status.code(), Some(4));
    let out = run(dead, &dir, &["--report", "report.json"], &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    // a claim for a user Pocket ID does not have is a problem, in a dry run too
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(
        &fake.url(),
        &dir,
        &["--report", "report.json"],
        &[("DRY_RUN", "1")],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(!dir.join("report.json").exists());
}

#[test]
fn an_argument_it_does_not_know_is_refused_before_any_request() {
    let dir = tmpdir("usage");
    let fake = fake::Fake::start(live());
    for args in [
        &["--reprot", "x"][..],
        &["--report"],
        &["--report", "x", "y"],
    ] {
        let out = run(&fake.url(), &dir, args, &[]);
        assert_eq!(out.status.code(), Some(2), "{args:?} {}", text(&out));
    }
    assert!(fake.requests().is_empty());
}
