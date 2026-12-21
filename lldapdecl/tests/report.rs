//! `--report FILE`: the drift report of a run against the fake LLDAP, and its exit codes.

#[path = "fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("lldapdecl-report-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("tmpdir");
    std::fs::write(d.join("ca.crt"), b"").expect("ca file");
    let write = |name: &str, v: Value| std::fs::write(d.join(name), v.to_string()).expect(name);
    write(
        "users.json",
        json!([{"id":"anna","email":"anna@example.org","displayName":"Anna Example","groups":["commons"],"uidnumber":1000}]),
    );
    write("groups.json", json!([{"name":"commons"}]));
    write(
        "user-schema.json",
        json!([{"name":"uidnumber","attributeType":"INTEGER","isEditable":false,"isList":false,"isVisible":true}]),
    );
    write("group-schema.json", json!([]));
    d
}

fn run(url: &str, dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
    cmd.args(args)
        .current_dir(dir)
        .env("LLDAP_URL", url)
        .env("LLDAP_CA_FILE", dir.join("ca.crt"))
        .env("LLDAP_ADMIN_PASSWORD", "fake-password")
        .env("DECLARED_DIR", dir)
        .env("LLDAPDECL_HEALTH_TRIES", "2")
        .env("LLDAPDECL_HEALTH_DELAY_MS", "10");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run lldapdecl")
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The report, checked against the schema of the library's family.
fn report(dir: &Path) -> Value {
    let text = std::fs::read_to_string(dir.join("report.json")).expect("a report");
    driftreport::Report::from_json(&text).expect("a valid report");
    serde_json::from_str(&text).expect("json")
}

fn entries(report: &Value) -> Vec<(String, String)> {
    report["drift"]
        .as_array()
        .expect("drift")
        .iter()
        .map(|d| {
            assert!(d.get("want").is_none() && d.get("have").is_none(), "{d}");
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

/// A directory with one user and one group nobody declared.
fn with_strangers() -> fake::State {
    let mut st = fake::State::empty();
    st.users.insert("mallory".into(), fake::UserRow::default());
    st
}

#[test]
fn an_applied_run_reports_what_it_created_and_what_is_foreign() {
    let dir = tmpdir("apply");
    let fake = fake::Fake::start(with_strangers());
    let out = run(&fake.url(), &dir, &["--report", "report.json"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let r = report(&dir);
    assert_eq!(r["tool"], "lldapdecl");
    assert_eq!(r["compared"], fake.url().as_str());
    assert_eq!(r["applied"], true);
    assert_eq!(
        entries(&r),
        pairs(&[
            ("create", "user-attribute/uidnumber"),
            ("create", "group/commons"),
            ("create", "user/anna"),
            ("foreign", "user/mallory"),
        ])
    );

    // nothing left to do: only what is not declared stays
    let out = run(&fake.url(), &dir, &["--report", "report.json"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        entries(&report(&dir)),
        pairs(&[("foreign", "user/mallory")])
    );

    // fatal mode keeps its exit code, and the report is there
    std::fs::remove_file(dir.join("report.json")).expect("remove");
    let out = run(
        &fake.url(),
        &dir,
        &["--report", "report.json"],
        &[("DRIFT_MODE", "fatal")],
    );
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    assert_eq!(report(&dir)["drift"].as_array().map(Vec::len), Some(1));
}

#[test]
fn a_pruned_value_is_reported_as_deleted() {
    let dir = tmpdir("prune");
    let fake = fake::Fake::start(fake::State::empty());
    assert_eq!(run(&fake.url(), &dir, &[], &[]).status.code(), Some(0));
    // the attribute leaves the declaration
    std::fs::write(dir.join("user-schema.json"), "[]").expect("schema");
    std::fs::write(
        dir.join("users.json"),
        json!([{"id":"anna","email":"anna@example.org","displayName":"Anna Example","groups":["commons"]}])
            .to_string(),
    )
    .expect("users");
    let out = run(
        &fake.url(),
        &dir,
        &["--report", "report.json"],
        &[("PRUNE", "true")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let found = entries(&report(&dir));
    assert!(
        found.contains(&("delete".into(), "user-attribute/uidnumber".into())),
        "{found:?}"
    );
    assert!(found.iter().all(|(a, _)| a == "delete"), "{found:?}");
}

#[test]
fn a_run_that_fails_writes_no_report() {
    let dir = tmpdir("fails");
    // unreachable: 4 without a report, 1 with one
    let dead = "http://127.0.0.1:1";
    assert_eq!(run(dead, &dir, &[], &[]).status.code(), Some(4));
    let out = run(dead, &dir, &["--report", "report.json"], &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(!dir.join("report.json").exists());
    // the report cannot be written
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake.url(), &dir, &["--report", "no/such/report.json"], &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
}

#[test]
fn an_argument_it_does_not_know_is_refused_before_any_request() {
    let dir = tmpdir("usage");
    let fake = fake::Fake::start(fake::State::empty());
    for args in [
        &["--reprot", "x"][..],
        &["--report"],
        &["--report", ""],
        &["--report", "x", "y"],
    ] {
        let out = run(&fake.url(), &dir, args, &[]);
        assert_eq!(out.status.code(), Some(2), "{args:?} {}", text(&out));
    }
    assert!(fake.requests().is_empty());
}

/// The program's own verify looks at values, so a refused attribute that no one carries passes it; a report must
/// not say "applied" then.
#[test]
fn a_declared_attribute_that_was_not_created_is_no_applied_run() {
    let dir = tmpdir("refused");
    std::fs::write(
        dir.join("group-schema.json"),
        json!([{"name":"colour","attributeType":"STRING","isEditable":false,"isList":false,"isVisible":true}])
            .to_string(),
    )
    .expect("schema");
    let mut st = fake::State::empty();
    st.refuse.push("addGroupAttribute".into());
    let fake = fake::Fake::start(st);
    let out = run(&fake.url(), &dir, &["--report", "report.json"], &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(!dir.join("report.json").exists());
}
