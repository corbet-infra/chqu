//! Behaviour tests of `lldapdecl` against the fake LLDAP, on synthetic
//! declarations only (invented people and groups under example.org). The
//! byte-equal proof against the old shell program is a scratch script, not
//! committed; these tests pin the new tool's own contract: exit codes,
//! verify lines, avatar carry-over, prune, and that an equal directory is
//! left unchanged (the upstream script still sends its unconditional update
//! mutations, so "unchanged" is about the final state, not zero writes).

#[path = "fake.rs"]
mod fake;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::json;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "lldapdecl-test-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&d).expect("tmpdir");
    d
}

fn write_decl(
    dir: &Path,
    users: serde_json::Value,
    groups: serde_json::Value,
    user_schema: serde_json::Value,
    group_schema: serde_json::Value,
) {
    for (name, v) in [
        ("users.json", &users),
        ("groups.json", &groups),
        ("user-schema.json", &user_schema),
        ("group-schema.json", &group_schema),
    ] {
        std::fs::write(dir.join(name), serde_json::to_string(v).unwrap()).unwrap();
    }
}

fn synthetic() -> (
    serde_json::Value,
    serde_json::Value,
    serde_json::Value,
    serde_json::Value,
) {
    (
        json!([
            {"id":"anna","email":"anna+id@example.org","displayName":"Anna Example","firstName":"Anna","lastName":"Example","groups":["app_user","commons"],"uidnumber":1000,"mailalias":["anna@example.org","a+tag@example.org"]},
            {"id":"bert","email":"bert@example.org","displayName":"Bert Example","groups":["app_user"]}
        ]),
        json!([
            {"name":"app_user"},
            {"name":"commons","gidnumber":100}
        ]),
        json!([
            {"name":"uidnumber","attributeType":"INTEGER","isEditable":false,"isList":false,"isVisible":true},
            {"name":"mailalias","attributeType":"STRING","isEditable":false,"isList":true,"isVisible":true}
        ]),
        json!([
            {"name":"gidnumber","attributeType":"INTEGER","isEditable":false,"isList":false,"isVisible":true}
        ]),
    )
}

fn ca_file(dir: &Path) -> PathBuf {
    let p = dir.join("ca.crt");
    std::fs::write(&p, b"").unwrap();
    p
}

fn run(fake: &fake::Fake, decl_dir: &Path, extra: &[(&str, &str)]) -> Output {
    run_url(&fake.url(), decl_dir, extra)
}

fn run_url(url: &str, decl_dir: &Path, extra: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
    cmd.env("LLDAP_URL", url)
        .env("LLDAP_CA_FILE", ca_file(decl_dir))
        .env("LLDAP_ADMIN_USERNAME", "admin")
        .env("LLDAP_ADMIN_PASSWORD", "fake-password")
        .env("DECLARED_DIR", decl_dir)
        .env("LLDAPDECL_HEALTH_TRIES", "3")
        .env("LLDAPDECL_HEALTH_DELAY_MS", "10");
    for (k, v) in extra {
        cmd.env(k, v);
    }
    // The declared password itself must never reach argv; the tests below
    // only ever pass it through the environment.
    cmd.output().expect("run lldapdecl")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn creates_from_empty_then_changes_nothing() {
    let dir = tmpdir("empty");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).contains("result: apply-problems=0 drift=0 mode=report"));
    let st = fake.state_json();
    assert_eq!(st["users"]["anna"]["email"], "anna+id@example.org");
    assert_eq!(
        st["users"]["anna"]["attributes"]["uidnumber"],
        json!(["1000"])
    );
    assert_eq!(
        st["users"]["anna"]["attributes"]["mailalias"],
        json!(["anna@example.org", "a+tag@example.org"])
    );
    assert_eq!(
        st["groups"]["commons"]["attributes"]["gidnumber"],
        json!(["100"])
    );
    let groups: Vec<&str> = st["users"]["anna"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert_eq!(groups, vec!["app_user", "commons"]);

    // Second run on the equal directory: the state must not change. The
    // upstream script (and therefore this port) still sends unconditional
    // update mutations with the same values — measured on the old program;
    // no creates, deletes, membership adds or schema adds may appear.
    let before = fake.requests().len();
    let state_before = fake.state_json();
    let out2 = run(&fake, &dir, &[]);
    assert_eq!(out2.status.code(), Some(0), "{}", stdout(&out2));
    assert_eq!(fake.state_json(), state_before);
    let all = fake.requests();
    let writes: Vec<&str> = all[before..]
        .iter()
        .filter_map(|r| r.body.get("query").and_then(|q| q.as_str()))
        .filter(|q| q.contains("mutation"))
        .collect();
    for q in &writes {
        assert!(
            q.contains("mutation UpdateUser(") || q.contains("mutation UpdateGroup("),
            "second run wrote a non-update mutation: {q}"
        );
    }
}

#[test]
fn avatar_survives_an_update() {
    let dir = tmpdir("avatar");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = fake::State::empty();
    let anna = fake::UserRow {
        email: "anna+id@example.org".into(),
        display_name: "Anna Old".into(),
        avatar: Some(b"fake-jpeg-bytes".to_vec()),
        ..Default::default()
    };
    st.users.insert("anna".into(), anna);
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let end = fake.state_json();
    assert_eq!(
        end["users"]["anna"]["avatar"],
        json!("ZmFrZS1qcGVnLWJ5dGVz")
    );
    assert!(!stdout(&out).contains("lost or changed their avatar"));
}

#[test]
fn big_avatar_goes_through_the_body() {
    // 400 KB of avatar: a command line would refuse it (128 KiB argv limit);
    // the JSON body carries it. The shell's argv guard becomes this test.
    let dir = tmpdir("big");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = fake::State::empty();
    let anna = fake::UserRow {
        email: "anna+id@example.org".into(),
        avatar: Some((0..400_000u32).map(|i| (i % 251) as u8).collect()),
        ..Default::default()
    };
    st.users.insert("anna".into(), anna);
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let end = fake.state_json();
    let avatar = end["users"]["anna"]["avatar"].as_str().unwrap();
    assert!(avatar.len() > 400_000);
}

#[test]
fn drift_report_and_fatal() {
    let dir = tmpdir("drift");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = fake::State::empty();
    let mallory = fake::UserRow {
        email: "mallory@example.org".into(),
        ..Default::default()
    };
    st.users.insert("mallory".into(), mallory);
    st.groups.insert(
        "rogue".into(),
        fake::GroupRow {
            id: 90,
            attributes: BTreeMap::new(),
        },
    );
    st.user_schema.push(fake::SchemaAttr {
        name: "legacy".into(),
        attribute_type: "STRING".into(),
        is_list: false,
        is_visible: true,
        is_editable: false,
        is_hardcoded: false,
    });
    let fake = fake::Fake::start(st);

    let out = run(&fake, &dir, &[("DRIFT_MODE", "report")]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let s = stdout(&out);
    assert!(
        s.contains("DRIFT: user mallory exists in LLDAP but is not declared"),
        "{s}"
    );
    assert!(
        s.contains("DRIFT: group rogue exists in LLDAP but is not declared"),
        "{s}"
    );
    assert!(
        s.contains("DRIFT: user attribute legacy exists in the LLDAP schema but is not declared"),
        "{s}"
    );
    assert!(
        s.contains("result: apply-problems=0 drift=3 mode=report"),
        "{s}"
    );

    let out = run(&fake, &dir, &[("DRIFT_MODE", "fatal")]);
    assert_eq!(out.status.code(), Some(3), "{}", stdout(&out));
}

#[test]
fn prune_removes_undeclared_attribute_and_stale_value() {
    let dir = tmpdir("prune");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = fake::State::empty();
    // anna already exists with mailalias set; the declaration drops it below
    let mut anna = fake::UserRow {
        email: "anna+id@example.org".into(),
        display_name: "Anna Example".into(),
        first_name: "Anna".into(),
        last_name: "Example".into(),
        ..Default::default()
    };
    anna.attributes
        .insert("mailalias".into(), vec!["old@example.org".into()]);
    anna.attributes
        .insert("uidnumber".into(), vec!["1000".into()]);
    st.users.insert("anna".into(), anna);
    st.user_schema.push(fake::SchemaAttr {
        name: "legacy".into(),
        attribute_type: "STRING".into(),
        is_list: false,
        is_visible: true,
        is_editable: false,
        is_hardcoded: false,
    });
    let fake = fake::Fake::start(st);

    // without PRUNE the stale value and attribute stay (drift)
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(
        stdout(&out).contains("DRIFT: user attribute legacy"),
        "{}",
        stdout(&out)
    );

    // with PRUNE they go (this declaration does not declare mailalias on anna either)
    let mut users2 = synthetic().0;
    users2[0].as_object_mut().unwrap().remove("mailalias");
    write_decl(&dir, users2, synthetic().1, synthetic().2, synthetic().3);
    let out = run(&fake, &dir, &[("PRUNE", "true")]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let s = stdout(&out);
    assert!(
        s.contains("PRUNE: user attribute legacy is not declared: deleted from the schema"),
        "{s}"
    );
    assert!(
        s.contains("PRUNE: user anna no longer declares mailalias: value removed"),
        "{s}"
    );
    assert!(s.contains("result: apply-problems=0 drift=0"), "{s}");
    let end = fake.state_json();
    assert!(end["users"]["anna"]["attributes"]
        .get("mailalias")
        .is_none());
    assert!(end["userSchema"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["name"] != "legacy"));
    // and the user herself was never deleted
    assert!(end["users"].get("anna").is_some());
}

#[test]
fn usage_errors_exit_2_and_missing_password_exits_1() {
    let fake = fake::Fake::start(fake::State::empty());

    // declared password
    let dir = tmpdir("pw");
    let (mut u, g, us, gs) = synthetic();
    u[0]["password"] = json!("x");
    write_decl(&dir, u, g, us, gs);
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("users.json declares a password: passwords are never declared"));

    // unsafe name
    let dir = tmpdir("unsafe");
    let (mut u, g, us, gs) = synthetic();
    u[0]["id"] = json!("Anna");
    write_decl(&dir, u, g, us, gs);
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unsafe name in"));

    // bad PRUNE value
    let dir = tmpdir("badprune");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let out = run(&fake, &dir, &[("PRUNE", "yes")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("PRUNE must be true or false"));

    // bad DRIFT_MODE
    let out = run(&fake, &dir, &[("DRIFT_MODE", "strict")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("DRIFT_MODE must be report or fatal"));

    // no password at all: the shell aborted under set -u before anything ran
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
    let out = cmd
        .env_remove("LLDAP_ADMIN_PASSWORD")
        .env("DECLARED_DIR", &dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("LLDAP_ADMIN_PASSWORD is required"));
}

#[test]
fn not_an_array_exits_2() {
    let dir = tmpdir("notarray");
    std::fs::write(dir.join("users.json"), "{\"not\":\"an array\"}").unwrap();
    for f in ["groups.json", "user-schema.json", "group-schema.json"] {
        std::fs::write(dir.join(f), "[]").unwrap();
    }
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("users.json is not a JSON array"));
}

// ---------------------------------------------------------------------------
// helpers for the tests below

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn user_row(email: &str, display: &str, first: &str, last: &str, groups: &[&str]) -> fake::UserRow {
    fake::UserRow {
        email: email.into(),
        display_name: display.into(),
        first_name: first.into(),
        last_name: last.into(),
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        ..Default::default()
    }
}

/// The synthetic declaration already applied: both groups, both users with
/// their declared memberships.
fn applied_state() -> fake::State {
    let mut st = fake::State::empty();
    st.groups.insert(
        "app_user".into(),
        fake::GroupRow {
            id: 10,
            attributes: BTreeMap::new(),
        },
    );
    st.groups.insert(
        "commons".into(),
        fake::GroupRow {
            id: 11,
            attributes: BTreeMap::new(),
        },
    );
    st.users.insert(
        "anna".into(),
        user_row(
            "anna+id@example.org",
            "Anna Example",
            "Anna",
            "Example",
            &["app_user", "commons"],
        ),
    );
    st.users.insert(
        "bert".into(),
        user_row("bert@example.org", "Bert Example", "", "", &["app_user"]),
    );
    st
}

/// The query texts of every mutation the program sent, whitespace collapsed.
fn mutation_texts(fake: &fake::Fake) -> Vec<String> {
    fake.requests()
        .iter()
        .filter_map(|r| r.body.get("query").and_then(|q| q.as_str()))
        .filter(|q| q.contains("mutation"))
        .map(|q| q.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// The variable `path` of every request whose query contains `needle`.
fn sent_vars(fake: &fake::Fake, needle: &str, path: &[&str]) -> Vec<String> {
    fake.requests()
        .iter()
        .filter(|r| {
            r.body
                .get("query")
                .and_then(|q| q.as_str())
                .is_some_and(|q| q.contains(needle))
        })
        .filter_map(|r| {
            let mut v = r.body.get("variables")?;
            for p in path {
                v = v.get(*p)?;
            }
            v.as_str().map(str::to_owned)
        })
        .collect()
}

fn unused_url() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    format!("http://127.0.0.1:{port}")
}

// ---------------------------------------------------------------------------
// the contract: no default names a deployment

#[test]
fn url_ca_file_and_declared_dir_are_required() {
    let dir = tmpdir("required");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let fake = fake::Fake::start(fake::State::empty());
    let ca = ca_file(&dir);
    for missing in ["LLDAP_URL", "LLDAP_CA_FILE", "DECLARED_DIR"] {
        for empty in [false, true] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
            cmd.env_clear()
                .env("LLDAP_URL", fake.url())
                .env("LLDAP_CA_FILE", &ca)
                .env("DECLARED_DIR", &dir)
                .env("LLDAP_ADMIN_PASSWORD", "fake-password");
            cmd.env_remove(missing);
            if empty {
                cmd.env(missing, "");
            }
            let out = cmd.output().unwrap();
            assert_eq!(out.status.code(), Some(1), "{missing} empty={empty}");
            assert!(
                stderr(&out).contains(&format!("{missing} is required")),
                "{missing}: {}",
                stderr(&out)
            );
        }
    }
    assert!(fake.requests().is_empty(), "no contact before the check");
}

#[test]
fn the_binary_names_no_deployment() {
    // No default of ours may be compiled in: scan the sources of the tool.
    for f in [
        "main.rs",
        "apply.rs",
        "client.rs",
        "declared.rs",
        "prune.rs",
        "verify.rs",
    ] {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(f))
                .unwrap();
        // no host name, no mount path: those come from the caller
        for bad in ["https://", ".internal", "/ca/ca.crt", "\"/declared\""] {
            assert!(!text.contains(bad), "{f} contains {bad}");
        }
    }
}

// ---------------------------------------------------------------------------
// verify: the APPLY half and exit 1

#[test]
fn a_refused_membership_is_an_apply_problem_with_exit_1() {
    let dir = tmpdir("apply-member");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = fake::State::empty();
    st.refuse.push("mutation AddUserToGroup".into());
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{s}");
    assert!(
        s.contains("APPLY: user anna is declared in group app_user but is not a member"),
        "{s}"
    );
    assert!(
        s.contains("APPLY: user anna is declared in group commons but is not a member"),
        "{s}"
    );
    assert!(
        s.contains("APPLY: user bert is declared in group app_user but is not a member"),
        "{s}"
    );
    assert!(
        s.contains("result: apply-problems=3 drift=0 mode=report"),
        "{s}"
    );
    // APPLY lines come before the summary lines, sorted
    let apply_at = s.find("APPLY:").unwrap();
    assert!(apply_at < s.find("declared: 2 users").unwrap());
}

#[test]
fn a_refused_group_is_an_apply_problem_with_exit_1() {
    let dir = tmpdir("apply-group");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = fake::State::empty();
    st.refuse.push("mutation CreateGroup(".into());
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{s}");
    assert!(
        s.contains("APPLY: group app_user is declared but missing"),
        "{s}"
    );
    assert!(
        s.contains("APPLY: group commons is declared but missing"),
        "{s}"
    );
}

#[test]
fn a_refused_group_attribute_is_an_apply_problem_with_exit_1() {
    let dir = tmpdir("apply-gattr");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = fake::State::empty();
    st.refuse.push("mutation UpdateGroup(".into());
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{s}");
    assert!(
        s.contains("APPLY: group commons attribute gidnumber differs"),
        "{s}"
    );
    assert!(s.contains("result: apply-problems=1 drift=0"), "{s}");
}

#[test]
fn a_refused_user_field_is_an_apply_problem_with_exit_1() {
    let dir = tmpdir("apply-field");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = applied_state();
    st.users.get_mut("bert").unwrap().display_name = "Bert Old".into();
    st.refuse.push("mutation UpdateUser(".into());
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{s}");
    assert!(
        s.contains("APPLY: user bert field displayName differs"),
        "{s}"
    );
}

#[test]
fn a_lost_avatar_is_an_apply_problem() {
    let dir = tmpdir("avatar-lost");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = applied_state();
    st.users.get_mut("anna").unwrap().avatar = Some(b"fake-jpeg-bytes".to_vec());
    st.drop_avatar_on_update = true;
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{s}");
    assert!(
        s.contains("APPLY: user anna lost or changed their avatar"),
        "{s}"
    );
    assert!(s.contains("result: apply-problems=1 drift=0"), "{s}");
}

// ---------------------------------------------------------------------------
// verify: the DRIFT half

#[test]
fn an_extra_live_membership_is_drift_and_is_not_removed() {
    let dir = tmpdir("drift-member");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = applied_state();
    st.users
        .get_mut("bert")
        .unwrap()
        .groups
        .push("commons".into());
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[("DRIFT_MODE", "fatal")]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(3), "{s}");
    assert!(
        s.contains("DRIFT: user bert is a member of commons in LLDAP but not declared there"),
        "{s}"
    );
    assert!(
        s.contains("result: apply-problems=0 drift=1 mode=fatal"),
        "{s}"
    );
    assert!(fake.state_json()["users"]["bert"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g == "commons"));
}

#[test]
fn a_stale_group_attribute_value_is_drift_then_pruned() {
    let dir = tmpdir("group-attr");
    let (u, _, us, gs) = synthetic();
    // commons no longer declares its gidnumber (the schema still does)
    let g = json!([{"name":"app_user"},{"name":"commons"}]);
    write_decl(&dir, u, g, us, gs);
    let mut st = applied_state();
    st.group_schema.push(fake::SchemaAttr {
        name: "gidnumber".into(),
        attribute_type: "INTEGER".into(),
        is_list: false,
        is_visible: true,
        is_editable: false,
        is_hardcoded: false,
    });
    st.groups
        .get_mut("commons")
        .unwrap()
        .attributes
        .insert("gidnumber".into(), vec!["100".into()]);
    let fake = fake::Fake::start(st);

    let out = run(&fake, &dir, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{s}");
    assert!(
        s.contains("DRIFT: group commons has attribute gidnumber in LLDAP but it is not declared"),
        "{s}"
    );

    let out = run(&fake, &dir, &[("PRUNE", "true")]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{s}");
    assert!(
        s.contains("PRUNE: group commons no longer declares gidnumber: value removed"),
        "{s}"
    );
    assert!(s.contains("result: apply-problems=0 drift=0"), "{s}");
    assert!(fake.state_json()["groups"]["commons"]["attributes"]
        .get("gidnumber")
        .is_none());
}

#[test]
fn a_live_list_holding_an_empty_string_is_a_value() {
    // the shell's `select(length > 0)` kept `[""]`: an undeclared one is drift
    let dir = tmpdir("empty-string");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = applied_state();
    st.user_schema.push(fake::SchemaAttr {
        name: "uidnumber".into(),
        attribute_type: "INTEGER".into(),
        is_list: false,
        is_visible: true,
        is_editable: false,
        is_hardcoded: false,
    });
    st.users
        .get_mut("bert")
        .unwrap()
        .attributes
        .insert("uidnumber".into(), vec![String::new()]);
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    let s = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{s}");
    assert!(
        s.contains("DRIFT: user bert has attribute uidnumber in LLDAP but it is not declared"),
        "{s}"
    );
}

// ---------------------------------------------------------------------------
// transport failures

#[test]
fn lldap_down_waits_then_exits_4() {
    let dir = tmpdir("down");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let out = run_url(&unused_url(), &dir, &[]);
    assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
    assert_eq!(
        stdout(&out).matches("waiting for lldap ...").count(),
        3,
        "{}",
        stdout(&out)
    );
    assert!(!stdout(&out).contains("=== apply"), "{}", stdout(&out));
}

#[test]
fn a_missing_ca_file_exits_4_before_any_contact() {
    let dir = tmpdir("noca");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &dir, &[("LLDAP_CA_FILE", "/nonexistent/ca.crt")]);
    assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
    assert!(!stdout(&out).contains("waiting for lldap"));
    assert!(fake.requests().is_empty());
}

// ---------------------------------------------------------------------------
// what the apply never does

#[test]
fn the_additive_run_sends_no_delete_or_remove() {
    let dir = tmpdir("additive");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    // everything undeclared the directory can hold: a user, a group, an extra
    // membership, a schema attribute and a stale value
    let mut st = applied_state();
    st.users.insert(
        "mallory".into(),
        user_row("mallory@example.org", "", "", "", &["commons"]),
    );
    st.groups.insert(
        "rogue".into(),
        fake::GroupRow {
            id: 90,
            attributes: BTreeMap::new(),
        },
    );
    st.users
        .get_mut("bert")
        .unwrap()
        .groups
        .push("commons".into());
    st.user_schema.push(fake::SchemaAttr {
        name: "legacy".into(),
        attribute_type: "STRING".into(),
        is_list: false,
        is_visible: true,
        is_editable: false,
        is_hardcoded: false,
    });
    st.users
        .get_mut("anna")
        .unwrap()
        .attributes
        .insert("legacy".into(), vec!["stale".into()]);
    let fake = fake::Fake::start(st);
    let before = fake.state_json();
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    for q in mutation_texts(&fake) {
        let l = q.to_lowercase();
        assert!(!l.contains("delete"), "additive run sent: {q}");
        assert!(!l.contains("remove"), "additive run sent: {q}");
    }
    let after = fake.state_json();
    for (id, _) in before["users"].as_object().unwrap() {
        assert!(after["users"].get(id).is_some(), "user {id} vanished");
    }
    for (name, _) in before["groups"].as_object().unwrap() {
        assert!(after["groups"].get(name).is_some(), "group {name} vanished");
    }
    assert_eq!(
        after["users"]["bert"]["groups"],
        before["users"]["bert"]["groups"]
    );
    assert_eq!(
        after["users"]["anna"]["attributes"]["legacy"],
        json!(["stale"])
    );
}

#[test]
fn prune_never_deletes_a_user_a_group_or_a_membership() {
    let dir = tmpdir("prune-safe");
    let (u, g, us, gs) = synthetic();
    write_decl(&dir, u, g, us, gs);
    let mut st = applied_state();
    st.users.insert(
        "mallory".into(),
        user_row("mallory@example.org", "", "", "", &["commons"]),
    );
    st.groups.insert(
        "rogue".into(),
        fake::GroupRow {
            id: 90,
            attributes: BTreeMap::new(),
        },
    );
    st.users
        .get_mut("bert")
        .unwrap()
        .groups
        .push("commons".into());
    st.user_schema.push(fake::SchemaAttr {
        name: "legacy".into(),
        attribute_type: "STRING".into(),
        is_list: false,
        is_visible: true,
        is_editable: false,
        is_hardcoded: false,
    });
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[("PRUNE", "true")]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    for q in mutation_texts(&fake) {
        for bad in [
            "DeleteUserQuery",
            "DeleteGroupQuery",
            "RemoveUserFromGroup",
            "removeUserFromGroup",
            "deleteUser(",
            "deleteGroup(",
        ] {
            assert!(!q.contains(bad), "prune run sent: {q}");
        }
    }
    let after = fake.state_json();
    assert!(after["users"].get("mallory").is_some());
    assert!(after["groups"].get("rogue").is_some());
    assert!(after["users"]["bert"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g == "commons"));
}

// ---------------------------------------------------------------------------
// the declaration, as the shell's split read it

#[test]
fn objects_are_applied_in_file_glob_order_and_the_last_duplicate_wins() {
    // The shell wrote `<name>.json` per object and walked the glob bytewise:
    // "ann-b.json" < "ann.c.json" < "ann.json" ('-' < '.', then 'c' < 'j'),
    // the reverse of sorting the bare ids ("ann" < "ann-b" < "ann.c").
    let dir = tmpdir("order");
    let (_, _, us, gs) = synthetic();
    let users = json!([
        {"id":"ann","email":"ann@example.org"},
        {"id":"ann-b","email":"annb@example.org"},
        {"id":"ann.c","email":"annc@example.org"}
    ]);
    let groups = json!([{"name":"grp"},{"name":"grp-b"},{"name":"grp.c"}]);
    write_decl(&dir, users, groups, us, gs);
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert_eq!(
        sent_vars(&fake, "mutation CreateUser(", &["user", "id"]),
        vec!["ann-b", "ann.c", "ann"]
    );
    assert_eq!(
        sent_vars(&fake, "mutation CreateGroup(", &["name"]),
        vec!["grp-b", "grp.c", "grp"]
    );
}

#[test]
fn a_duplicate_id_is_applied_once_the_last_one_wins() {
    let dir = tmpdir("dup");
    let (_, _, us, gs) = synthetic();
    let users = json!([
        {"id":"anna","email":"first@example.org","displayName":"First Wins Not"},
        {"id":"anna","email":"second@example.org","displayName":"Second"}
    ]);
    write_decl(&dir, users, json!([{"name":"grp"}]), us, gs);
    let fake = fake::Fake::start(fake::State::empty());
    let _ = run(&fake, &dir, &[]);
    for q in fake.write_requests() {
        assert!(
            !q.contains("First Wins Not"),
            "first duplicate was sent: {q}"
        );
    }
    assert_eq!(fake.state_json()["users"]["anna"]["displayName"], "Second");
    assert_eq!(
        sent_vars(&fake, "mutation CreateUser(", &["user", "id"]),
        vec!["anna"]
    );
}

#[test]
fn avatar_source_keys_are_refused_with_exit_2() {
    for key in [
        "avatar_file",
        "avatar_url",
        "gravatar_avatar",
        "weserv_avatar",
    ] {
        let dir = tmpdir("avatar-key");
        let (mut u, g, us, gs) = synthetic();
        u[1][key] = json!("x");
        write_decl(&dir, u, g, us, gs);
        let fake = fake::Fake::start(fake::State::empty());
        let out = run(&fake, &dir, &[]);
        assert_eq!(out.status.code(), Some(2), "{key}: {}", stdout(&out));
        assert!(
            stderr(&out).contains(&format!("users.json declares {key}")),
            "{}",
            stderr(&out)
        );
        assert!(fake.requests().is_empty(), "{key}: no contact");
    }
}

#[test]
fn a_null_attribute_next_to_another_dies_after_the_user_exists_as_in_the_shell() {
    let dir = tmpdir("null-attr");
    let (mut u, g, us, gs) = synthetic();
    u[1]["uidnumber"] = json!(null);
    u[1]["mailalias"] = json!(["b@example.org"]);
    write_decl(&dir, u, g, us, gs);
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("user bert: invalid JSON text"),
        "{}",
        stderr(&out)
    );
    let st = fake.state_json();
    // users go in file order, anna first: the run died while applying bert,
    // after its create and before its attributes and its verify
    assert!(st["users"].get("anna").is_some());
    assert!(st["users"].get("bert").is_some());
    assert!(st["users"]["bert"]["attributes"]
        .as_object()
        .unwrap()
        .is_empty());
    assert!(!stdout(&out).contains("=== verify ==="));

    // a lone null value is just skipped
    let dir = tmpdir("null-alone");
    let (mut u, g, us, gs) = synthetic();
    u[1]["uidnumber"] = json!(null);
    write_decl(&dir, u, g, us, gs);
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
}

#[test]
fn a_null_group_attribute_next_to_another_dies_the_same_way() {
    let dir = tmpdir("null-gattr");
    let (u, _, us, mut gs) = synthetic();
    let mut other = gs[0].clone();
    other["name"] = json!("other");
    gs.as_array_mut().unwrap().push(other);
    let g = json!([{"name":"grp","gidnumber":null,"other":"v"}]);
    write_decl(&dir, u, g, us, gs);
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("group grp: invalid JSON text"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// every stage of the old pipelines (apply.sh ran under `set -euo pipefail`)

/// The old `avatars_before=$(gql '{ users { id avatar } }' | jq -c ...)`: a failing `gql` (curl -f on an HTTP error) or a
/// failing `jq` (an answer with `data: null`) killed the script before the first write. Going on would let the upstream
/// update null every avatar it was not handed.
#[test]
fn a_failed_avatar_read_stops_the_run_before_any_write() {
    let (u, g, us, gs) = synthetic();
    for (tag, http) in [("avatarhttp", true), ("avatarerrors", false)] {
        let dir = tmpdir(tag);
        write_decl(&dir, u.clone(), g.clone(), us.clone(), gs.clone());
        let mut st = applied_state();
        st.users.get_mut("anna").unwrap().avatar = Some(vec![1, 2, 3]);
        if http {
            st.fail_query_http.push("{ users { id avatar } }".into());
        } else {
            st.fail_query_errors.push("{ users { id avatar } }".into());
        }
        let fake = fake::Fake::start(st);
        let out = run(&fake, &dir, &[]);
        assert_eq!(
            out.status.code(),
            Some(4),
            "{tag}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            !stdout(&out).contains("=== apply"),
            "{tag}: {}",
            stdout(&out)
        );
        assert!(
            mutation_texts(&fake).is_empty(),
            "{tag}: a write went out: {:?}",
            mutation_texts(&fake)
        );
        assert_eq!(
            fake.state_json()["users"]["anna"]["avatar"],
            applied_avatar(&[1, 2, 3]),
            "{tag}"
        );
    }
}

fn applied_avatar(bytes: &[u8]) -> serde_json::Value {
    use base64::Engine;
    json!(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// The old `findings=$(jq ... | sort -u)` read the live directory from a file written by `gql`: a failed `gql` (HTTP error)
/// killed the script, and an answer without `data.users` made the `jq -e` check print "the LLDAP query failed" and exit 1.
/// Neither may end in a green "result: apply-problems=0".
#[test]
fn a_failed_verify_read_never_reports_a_result() {
    let (u, g, us, gs) = synthetic();
    for (tag, http, code) in [("verifyhttp", true, 4), ("verifyerrors", false, 1)] {
        let dir = tmpdir(tag);
        write_decl(&dir, u.clone(), g.clone(), us.clone(), gs.clone());
        let mut st = applied_state();
        let q = "users { id email displayName firstName lastName avatar groups";
        if http {
            st.fail_query_http.push(q.into());
        } else {
            st.fail_query_errors.push(q.into());
        }
        let fake = fake::Fake::start(st);
        let out = run(&fake, &dir, &[]);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{tag}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        // the read comes before the apply: nothing is written
        assert!(
            !stdout(&out).contains("=== apply"),
            "{tag}: {}",
            stdout(&out)
        );
        assert!(mutation_texts(&fake).is_empty(), "{tag}");
        assert!(!stdout(&out).contains("result:"), "{tag}: {}", stdout(&out));
    }
}

/// The old verify program ran `jq` over the declared schema files: an element that is not an object made the jq program
/// fail, and under pipefail the script with it (exit 5), before any "result:" line.
#[test]
fn a_declared_schema_that_is_not_a_list_of_objects_never_verifies_green() {
    let (u, g, _us, gs) = synthetic();
    let dir = tmpdir("schemaelem");
    write_decl(&dir, u, g, json!([1]), gs);
    let fake = fake::Fake::start(applied_state());
    let out = run(&fake, &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("user-schema.json holds an element that is not an object"),
        "{}",
        stderr(&out)
    );
    assert!(fake.requests().is_empty(), "no server contact");
    assert!(
        !stdout(&out).contains("result: apply-problems=0"),
        "{}",
        stdout(&out)
    );
}

/// The prune step: the old `gql ... >schema.json` died on an HTTP error (curl -f, a stage of the `gql` pipeline) and its
/// `jq -e` check printed "the LLDAP schema query failed" for an answer without a schema (exit 1); `out=$(gql "$mutation")`
/// died the same way on an HTTP error. No prune line may be printed for a mutation that never went through.
#[test]
fn a_failed_prune_stage_stops_the_prune_with_the_old_codes() {
    let (u, g, us, gs) = synthetic();
    let stale = || {
        let mut st = applied_state();
        st.user_schema.push(fake::SchemaAttr {
            name: "legacy".into(),
            attribute_type: "STRING".into(),
            is_list: false,
            is_visible: true,
            is_editable: false,
            is_hardcoded: false,
        });
        st
    };
    for (tag, http, errors, code, needle) in [
        (
            "schemahttp",
            Some("{ schema { userSchema { attributes { name isHardcoded"),
            None,
            4,
            "",
        ),
        (
            "schemaerrors",
            None,
            Some("{ schema { userSchema { attributes { name isHardcoded"),
            1,
            "the LLDAP schema query failed",
        ),
        ("mutationhttp", Some("deleteUserAttribute"), None, 4, ""),
    ] {
        let dir = tmpdir(tag);
        write_decl(&dir, u.clone(), g.clone(), us.clone(), gs.clone());
        let mut st = stale();
        st.fail_query_http.extend(http.map(String::from));
        st.fail_query_errors.extend(errors.map(String::from));
        let fake = fake::Fake::start(st);
        let out = run(&fake, &dir, &[("PRUNE", "true")]);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{tag}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stderr(&out).contains(needle), "{tag}: {}", stderr(&out));
        assert!(!stdout(&out).contains("PRUNE:"), "{tag}: {}", stdout(&out));
        assert!(
            !stdout(&out).contains("=== verify"),
            "{tag}: {}",
            stdout(&out)
        );
        assert!(
            fake.state_json()["userSchema"]
                .to_string()
                .contains("legacy"),
            "{tag}: the attribute stays"
        );
    }
}

/// The old `grep -oE '"[^"]*"' <<<"$mutation" | grep -qvE '^"[A-Za-z0-9._-]+$"'`: a live schema attribute whose name is
/// not plain is never put into a mutation; the prune stops with exit 1 and nothing is deleted.
#[test]
fn a_prune_name_that_is_not_plain_is_refused_before_any_write() {
    let (u, g, us, gs) = synthetic();
    let dir = tmpdir("unsafeprune");
    write_decl(&dir, u, g, us, gs);
    let mut st = applied_state();
    st.user_schema.push(fake::SchemaAttr {
        name: "odd name".into(),
        attribute_type: "STRING".into(),
        is_list: false,
        is_visible: true,
        is_editable: false,
        is_hardcoded: false,
    });
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[("PRUNE", "true")]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("PRUNE refused, unsafe name:"),
        "{}",
        stderr(&out)
    );
    assert!(
        !mutation_texts(&fake)
            .iter()
            .any(|m| m.contains("deleteUserAttribute")),
        "{:?}",
        mutation_texts(&fake)
    );
}
