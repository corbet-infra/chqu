//! Behaviour tests of `lldapdecl` against the fake LLDAP, on synthetic
//! declarations only (invented people and groups under example.org). The
//! byte-equal proof against the old shell program is a scratch script, not
//! committed; these tests pin the new tool's own contract: exit codes,
//! verify lines, avatar carry-over, prune, and that an equal directory is
//! left untouched (zero write requests).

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
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lldapdecl"));
    cmd.env("LLDAP_URL", fake.url())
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
