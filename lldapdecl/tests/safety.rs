//! These runs decide who can sign in: what was not read stops the run before any write, what the declaration does
//! not name stays as it is and is reported, and a declaration that was not carried out is never a success.

#[path = "fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

fn declaration() -> [Value; 4] {
    [
        json!([{"id":"anna","email":"anna@example.org","displayName":"Anna Example","groups":["commons"]}]),
        json!([{"name":"commons"}]),
        json!([{"name":"uidnumber","attributeType":"INTEGER","isEditable":false,"isList":false,"isVisible":true}]),
        json!([]),
    ]
}

fn tmpdir(tag: &str, [users, groups, user_schema, group_schema]: &[Value; 4]) -> PathBuf {
    let d = std::env::temp_dir().join(format!("lldapdecl-safety-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("tmpdir");
    std::fs::write(d.join("ca.crt"), b"").expect("ca file");
    for (name, v) in [
        ("users.json", users),
        ("groups.json", groups),
        ("user-schema.json", user_schema),
        ("group-schema.json", group_schema),
    ] {
        std::fs::write(d.join(name), v.to_string()).expect(name);
    }
    d
}

fn run(fake: &fake::Fake, dir: &Path, env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
    cmd.env("LLDAP_URL", fake.url())
        .env("LLDAP_CA_FILE", dir.join("ca.crt"))
        .env("LLDAP_ADMIN_PASSWORD", "fake-password")
        .env("DRY_RUN", "0")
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

/// A directory that holds what `declaration` declares.
fn applied() -> fake::State {
    // tests run side by side: each seeds from a directory of its own
    static SEEDS: AtomicUsize = AtomicUsize::new(0);
    let seed = format!("seed{}", SEEDS.fetch_add(1, Ordering::Relaxed));
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &tmpdir(&seed, &declaration()), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    fake.state()
}

#[test]
fn a_declared_attribute_that_was_refused_fails_the_run_and_is_named() {
    // no object carries it: the values alone would look right
    let mut declared = declaration();
    declared[3] = json!([{"name":"colour","attributeType":"STRING","isEditable":false,"isList":false,"isVisible":true}]);
    let dir = tmpdir("refused", &declared);
    let mut st = fake::State::empty();
    st.refuse.push("addGroupAttribute".into());
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("APPLY: group attribute colour is declared but missing"),
        "{}",
        text(&out)
    );
}

#[test]
fn a_name_the_declaration_leaves_out_stays_and_is_reported() {
    let mut st = applied();
    let anna = st.users.get_mut("anna").unwrap();
    anna.first_name = "Anna".into();
    anna.last_name = "Real".into();
    let fake = fake::Fake::start(st);
    let dir = tmpdir("names", &declaration());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    for field in ["firstName", "lastName"] {
        assert!(
            text(&out).contains(&format!(
                "DRIFT: user anna has {field} in LLDAP but it is not declared"
            )),
            "{}",
            text(&out)
        );
    }
    let after = fake.state_json();
    assert_eq!(after["users"]["anna"]["firstName"], "Anna");
    assert_eq!(after["users"]["anna"]["lastName"], "Real");
    for r in fake.requests() {
        let user = &r.body["variables"]["user"];
        assert!(
            user.get("firstName").is_none() && user.get("lastName").is_none(),
            "{user}"
        );
    }
}

#[test]
fn a_flag_that_differs_fails_and_one_that_is_not_declared_is_reported() {
    let mut st = applied();
    st.user_schema[0].is_editable = true;
    let fake = fake::Fake::start(st);
    let out = run(&fake, &tmpdir("flag", &declaration()), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("APPLY: user attribute uidnumber has another isEditable than declared"),
        "{}",
        text(&out)
    );

    let mut declared = declaration();
    declared[2][0].as_object_mut().unwrap().remove("isEditable");
    let out = run(&fake, &tmpdir("unnamed-flag", &declared), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains(
            "DRIFT: user attribute uidnumber has isEditable in LLDAP but it is not declared"
        ),
        "{}",
        text(&out)
    );
    assert!(fake.state().user_schema[0].is_editable);
}

#[test]
fn what_the_server_would_ignore_is_refused_before_any_request() {
    let fake = fake::Fake::start(fake::State::empty());
    let change = |file: usize, key: &str, value: Value| {
        let mut declared = declaration();
        declared[file][0][key] = value;
        declared
    };
    for (tag, declared) in [
        ("user-key", change(0, "uidnumbr", json!(1000))),
        ("group-key", change(1, "gidnumbr", json!(100))),
        ("groups-text", change(0, "groups", json!("commons"))),
        ("no-id", change(0, "id", json!(null))),
        ("number-name", change(1, "name", json!(7))),
    ] {
        let out = run(&fake, &tmpdir(tag, &declared), &[]);
        assert_eq!(out.status.code(), Some(2), "{tag}: {}", text(&out));
    }
    assert!(fake.requests().is_empty());
}

#[test]
fn only_the_three_built_in_groups_are_exempt() {
    let mut st = applied();
    let id = st.next_group_id;
    st.groups.insert(
        "lldap_backdoor".into(),
        fake::GroupRow {
            id,
            attributes: Default::default(),
        },
    );
    let fake = fake::Fake::start(st);
    let out = run(&fake, &tmpdir("builtin", &declaration()), &[]);
    assert!(
        text(&out).contains("DRIFT: group lldap_backdoor exists in LLDAP but is not declared"),
        "{}",
        text(&out)
    );
}

#[test]
fn an_answer_with_errors_stops_the_run_before_any_write() {
    for (tag, query) in [
        (
            "compare",
            "users { id email displayName firstName lastName avatar groups",
        ),
        ("apply", "query GetUserAttributesSchema"),
    ] {
        let mut st = fake::State::empty();
        st.fail_query_errors.push(query.into());
        let fake = fake::Fake::start(st);
        let out = run(&fake, &tmpdir(tag, &declaration()), &[]);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(
            fake.requests()
                .iter()
                .all(|r| !r.body["query"].to_string().contains("mutation")),
            "{tag}"
        );
    }
}

/// `DRY_RUN=1` writes nothing, names what a run would change, prints no value and says by its exit code whether
/// there is something to change.
#[test]
fn a_dry_run_names_what_it_would_change_and_writes_nothing() {
    let mutations = |fake: &fake::Fake| {
        fake.requests()
            .iter()
            .filter(|r| r.body["query"].to_string().contains("mutation"))
            .count()
    };
    let dry = [("DRY_RUN", "1"), ("PRUNE", "true"), ("DRIFT_MODE", "fatal")];

    // nothing there yet
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, &tmpdir("dry-empty", &declaration()), &dry);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    for line in [
        "WOULD: create user attribute uidnumber",
        "WOULD: create group commons",
        "WOULD: create user anna",
        "WOULD: add user anna to group commons",
        "result: dry run, 4 change(s) planned, apply-problems=0 drift=0 mode=fatal",
    ] {
        assert!(text(&out).contains(line), "{line}: {}", text(&out));
    }
    assert_eq!(mutations(&fake), 0);

    // as declared
    let fake = fake::Fake::start(applied());
    let out = run(&fake, &tmpdir("dry-same", &declaration()), &dry);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains("0 change(s) planned"), "{}", text(&out));
    assert_eq!(mutations(&fake), 0);

    // a declared empty name over a live one is a change; no value is printed
    let mut st = applied();
    let anna = st.users.get_mut("anna").unwrap();
    anna.first_name = "Realname".into();
    anna.display_name = "Shown".into();
    anna.groups.clear();
    st.user_schema.push(fake::SchemaAttr {
        name: "legacy".into(),
        attribute_type: "STRING".into(),
        is_list: false,
        is_visible: true,
        is_editable: false,
        is_hardcoded: false,
    });
    let fake = fake::Fake::start(st);
    let mut declared = declaration();
    declared[0][0]["firstName"] = json!("");
    let dir = tmpdir("dry-change", &declared);
    let out = run(&fake, &dir, &dry);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    for line in [
        "WOULD: change user anna field firstName",
        "WOULD: change user anna field displayName",
        "WOULD: add user anna to group commons",
        "WOULD: delete user attribute legacy from the schema",
        "4 change(s) planned",
    ] {
        assert!(text(&out).contains(line), "{line}: {}", text(&out));
    }
    for value in ["Realname", "Shown", "Anna Example", "anna@example.org"] {
        assert!(!text(&out).contains(value), "{value}: {}", text(&out));
    }
    assert_eq!(mutations(&fake), 0);

    // with a report: exit 3, nothing applied
    let report = dir.join("report.json");
    let out = Command::new(env!("CARGO_BIN_EXE_lldapdecl"))
        .args(["--report", report.to_str().expect("path")])
        .env("LLDAP_URL", fake.url())
        .env("LLDAP_CA_FILE", dir.join("ca.crt"))
        .env("LLDAP_ADMIN_PASSWORD", "fake-password")
        .env("DRY_RUN", "0")
        .env("DECLARED_DIR", &dir)
        .env("DRY_RUN", "1")
        .output()
        .expect("run lldapdecl");
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    let written: Value =
        serde_json::from_slice(&std::fs::read(&report).expect("report")).expect("json");
    assert_eq!(written["applied"], json!(false));
    assert!(written["drift"]
        .as_array()
        .expect("drift")
        .iter()
        .any(|d| d["object"] == "user/anna/firstName"));
    assert_eq!(mutations(&fake), 0);
}

#[test]
fn a_dry_run_names_an_empty_list_sent_over_a_value() {
    let mut st = applied();
    st.users
        .get_mut("anna")
        .unwrap()
        .attributes
        .insert("uidnumber".into(), vec!["7".into()]);
    let fake = fake::Fake::start(st);
    let mut declared = declaration();
    declared[0][0]["uidnumber"] = json!([]);
    let out = run(
        &fake,
        &tmpdir("dry-empty-list", &declared),
        &[("DRY_RUN", "1")],
    );
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    assert!(
        text(&out).contains("WOULD: send an empty list for user anna attribute uidnumber\n"),
        "{}",
        text(&out)
    );
}

#[test]
fn a_dry_run_fails_what_a_run_could_not_carry_out() {
    let mut st = applied();
    st.user_schema[0].is_editable = true;
    let fake = fake::Fake::start(st);
    let mut declared = declaration();
    declared[0][0]["groups"] = json!(["commons", "ghost"]);
    let out = run(
        &fake,
        &tmpdir("dry-problem", &declared),
        &[("DRY_RUN", "1")],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    for line in [
        "APPLY: user attribute uidnumber has another isEditable than declared",
        "APPLY: user anna is declared in group ghost, which is neither live nor declared",
        "apply-problems=2",
    ] {
        assert!(text(&out).contains(line), "{line}: {}", text(&out));
    }
    let bad = run(
        &fake,
        &tmpdir("dry-value", &declaration()),
        &[("DRY_RUN", "yes")],
    );
    assert_eq!(bad.status.code(), Some(2), "{}", text(&bad));
}

#[test]
fn a_dry_run_with_only_drift_exits_3() {
    let mut st = applied();
    let id = st.next_group_id;
    st.groups.insert(
        "handmade".into(),
        fake::GroupRow {
            id,
            attributes: Default::default(),
        },
    );
    let fake = fake::Fake::start(st);
    let out = run(
        &fake,
        &tmpdir("dry-drift", &declaration()),
        &[("DRY_RUN", "1")],
    );
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    assert!(
        text(&out).contains("0 change(s) planned, apply-problems=0 drift=1"),
        "{}",
        text(&out)
    );
}

/// A job asks this before it gives the program an environment.
#[test]
fn the_version_needs_no_environment() {
    let out = Command::new(env!("CARGO_BIN_EXE_lldapdecl"))
        .arg("--version")
        .env_clear()
        .output()
        .expect("run lldapdecl");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("lldapdecl {}\n", env!("CARGO_PKG_VERSION"))
    );
}

/// A new user and a new group, with a membership and an attribute each.
fn with_newcomers(groups: Value) -> [Value; 4] {
    let mut declared = declaration();
    declared[0].as_array_mut().unwrap().push(json!(
        {"id":"bert","email":"bert@example.org","displayName":"Bert Example","groups":groups,"uidnumber":7}
    ));
    declared[1]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"staff","gidnumber":100}));
    declared[3] = json!([{"name":"gidnumber","attributeType":"INTEGER","isEditable":false,"isList":false,"isVisible":true}]);
    declared
}

#[test]
fn a_dry_run_names_what_a_new_user_and_group_get() {
    let declared = with_newcomers(json!(["lldap_admin", "staff"]));
    let dir = tmpdir("newcomers", &declared);
    let report = dir.join("report.json");
    let entries = |env: &[(&str, &str)]| {
        let fake = fake::Fake::start(applied());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
        cmd.arg("--report")
            .arg(&report)
            .env("LLDAP_URL", fake.url())
            .env("LLDAP_CA_FILE", dir.join("ca.crt"))
            .env("LLDAP_ADMIN_PASSWORD", "fake-password")
            .env("DRY_RUN", "0")
            .env("DECLARED_DIR", &dir);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("run lldapdecl");
        let r: Value = serde_json::from_slice(&std::fs::read(&report).expect("report"))
            .expect("report is JSON");
        let mut list: Vec<String> = r["drift"]
            .as_array()
            .expect("drift")
            .iter()
            .map(|d| {
                format!(
                    "{} {}",
                    d["action"].as_str().unwrap(),
                    d["object"].as_str().unwrap()
                )
            })
            .collect();
        list.sort();
        (text(&out), list)
    };
    let (said, planned) = entries(&[("DRY_RUN", "1")]);
    for line in [
        "WOULD: add user bert to group lldap_admin",
        "WOULD: add user bert to group staff",
        "WOULD: set user bert attribute uidnumber",
        "WOULD: set group staff attribute gidnumber",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    for entry in [
        "create user/bert/group/lldap_admin",
        "update user/bert/attribute/uidnumber",
        "update group/staff/attribute/gidnumber",
    ] {
        assert!(planned.iter().any(|e| e == entry), "{entry}: {planned:?}");
    }
    // the run that writes names the same
    assert_eq!(entries(&[]).1, planned);
}

#[test]
fn a_dry_run_fails_a_new_user_in_a_group_that_is_neither_live_nor_declared() {
    let declared = with_newcomers(json!(["lldap_admin", "nowhere"]));
    let dir = tmpdir("nowhere", &declared);
    let fake = fake::Fake::start(applied());
    let out = run(&fake, &dir, &[("DRY_RUN", "1")]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains(
            "APPLY: user bert is declared in group nowhere, which is neither live nor declared"
        ),
        "{}",
        text(&out)
    );
    assert!(fake.write_requests().is_empty());
    // as the run that writes does
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
}

/// The variables of every user mutation the program sent.
fn user_mutations(fake: &fake::Fake) -> Vec<Value> {
    fake.requests()
        .iter()
        .filter(|r| {
            let q = r.body["query"].to_string();
            q.contains("mutation CreateUser(") || q.contains("mutation UpdateUser(")
        })
        .map(|r| r.body["variables"]["user"].clone())
        .collect()
}

/// A server that empties what an update does not name: a user without a change is not written, and one that is
/// written and loses an undeclared name fails the run.
#[test]
fn an_undeclared_name_is_neither_sent_nor_lost_unnoticed() {
    let named = || {
        let mut st = applied();
        st.blank_omitted_on_update = true;
        let anna = st.users.get_mut("anna").unwrap();
        anna.first_name = "Set".into();
        anna.last_name = "ByHand".into();
        anna.avatar = Some(b"fake-jpeg-bytes".to_vec());
        st
    };
    let fake = fake::Fake::start(named());
    let out = run(&fake, &tmpdir("keep-same", &declaration()), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(user_mutations(&fake), Vec::<Value>::new());

    let mut st = named();
    st.users.get_mut("anna").unwrap().display_name = "Anna Old".into();
    let fake = fake::Fake::start(st);
    let out = run(&fake, &tmpdir("keep-update", &declaration()), &[]);
    assert_eq!(
        user_mutations(&fake),
        [json!({"id":"anna","email":"anna@example.org","displayName":"Anna Example"})]
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    for field in ["firstName", "lastName"] {
        let line = format!("APPLY: user anna lost or changed their undeclared field {field}");
        assert!(text(&out).contains(&line), "{}", text(&out));
    }
    assert!(!text(&out).contains("ByHand"), "no value is printed");
}

/// A variable that is lost or misspelt never makes a run that writes.
#[test]
fn a_run_without_dry_run_0_or_1_is_refused_before_any_request() {
    let fake = fake::Fake::start(fake::State::empty());
    let dir = tmpdir("dry-unset", &declaration());
    for value in [None, Some(""), Some("true"), Some("01")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
        cmd.env_clear()
            .env("LLDAP_URL", fake.url())
            .env("LLDAP_CA_FILE", dir.join("ca.crt"))
            .env("LLDAP_ADMIN_PASSWORD", "fake-password")
            .env("DECLARED_DIR", &dir)
            .env("DRYRUN", "1");
        if let Some(v) = value {
            cmd.env("DRY_RUN", v);
        }
        let out = cmd.output().expect("run lldapdecl");
        assert_eq!(out.status.code(), Some(2), "{value:?} {}", text(&out));
        assert!(text(&out).contains("DRY_RUN must be given as 0 or 1"));
    }
    assert!(fake.requests().is_empty());
}

#[test]
fn a_dry_run_fails_a_new_user_without_an_email() {
    let mut declared = declaration();
    declared[0]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"cleo","displayName":"Cleo Example","groups":[]}));
    let fake = fake::Fake::start(applied());
    let out = run(&fake, &tmpdir("no-email", &declared), &[("DRY_RUN", "1")]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("APPLY: user cleo is to be created and declares no email"),
        "{}",
        text(&out)
    );
    assert!(fake.write_requests().is_empty());
}

/// The log of a Job says at both ends which kind of run it was, also when the run fails.
#[test]
fn the_first_and_the_last_line_say_whether_it_was_a_dry_run() {
    let fake = fake::Fake::start(fake::State::empty());
    let dir = tmpdir("kind", &declaration());
    let lines = |dry: &str, url: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
        cmd.env_clear();
        for (k, v) in [
            ("LLDAP_URL", fake.url()),
            ("LLDAP_CA_FILE", dir.join("ca.crt").display().to_string()),
            ("LLDAP_ADMIN_PASSWORD", "fake-password".to_owned()),
        ] {
            cmd.env(k, v);
        }
        let out = cmd
            .env("LLDAP_URL", url)
            .env("DECLARED_DIR", &dir)
            .env("LLDAPDECL_HEALTH_TRIES", "1")
            .env("LLDAPDECL_HEALTH_DELAY_MS", "1")
            .env("DRY_RUN", dry)
            .output()
            .expect("run lldapdecl");
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        let code = out.status.code().expect("exit code");
        (
            said.lines().next().unwrap_or_default().to_owned(),
            said.lines().last().unwrap_or_default().to_owned(),
            code,
        )
    };
    for (dry, first, kind) in [
        ("1", "DRY RUN: nothing is written", "DRY RUN"),
        ("0", "REAL RUN: what differs is written", "REAL RUN"),
    ] {
        for url in [fake.url().as_str(), "http://127.0.0.1:1"] {
            let (head, tail, code) = lines(dry, url);
            assert_eq!(head, first);
            assert_eq!(tail, format!("{kind} ended with exit {code}"));
        }
    }
}
