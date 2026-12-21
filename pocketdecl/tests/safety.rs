//! These runs decide who can sign in: what was not read stops the run before any write, a declaration has to say
//! who a restricted client admits, and what it does not name stays as it is.

#[path = "fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

fn client(id: &str) -> Value {
    json!({
        "id": id, "name": "App", "description": "", "launchURL": null,
        "callbackURLs": ["https://app.example.org/cb"], "logoutCallbackURLs": [],
        "isPublic": false, "pkceEnabled": true, "requiresReauthentication": false,
        "requiresPushedAuthorizationRequests": false, "skipConsent": false, "isGroupRestricted": true,
        "accessTokenDurationMinutes": 60, "refreshTokenDurationMinutes": 1440,
    })
}

/// The client `c1` restricted to one group and a user with the claim, all as declared.
fn live() -> fake::State {
    let mut st = fake::State::empty();
    st.groups.push(fake::GroupRow {
        id: json!("g1"),
        name: "staff".into(),
        ldap_id: Some("cn=staff".into()),
    });
    st.users.push(fake::UserRow {
        id: "u1".into(),
        username: "anna".into(),
        ldap_id: Some("uid=anna".into()),
        first_name: "Anna".into(),
        custom_claims: vec![json!({"key": "mailbox", "value": "anna@example.org"})],
    });
    st.clients.insert(
        "c1".into(),
        fake::ClientRow {
            fields: client("c1"),
            client_type: "standard".into(),
            allowed_groups: vec![json!({"id": "g1", "name": "staff"})],
            ..Default::default()
        },
    );
    st
}

fn declared() -> Value {
    let mut c = client("c1");
    c["allowedUserGroups"] = json!(["staff"]);
    c
}

fn tmpdir(tag: &str, client: &Value) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pocketdecl-safety-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("tmpdir");
    std::fs::write(
        d.join("oidc-clients.json"),
        json!({"clients": [client], "absent": [], "localUsers": []}).to_string(),
    )
    .expect("clients");
    std::fs::write(
        d.join("user-claims.json"),
        json!({"claim": "mailbox", "users": {"anna": "anna@example.org"}}).to_string(),
    )
    .expect("claims");
    d
}

fn run(fake: &fake::Fake, dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pocketdecl"))
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("POCKET_ID_API_KEY", "fake-key")
        .env("DRY_RUN", "0")
        .env("POCKET_ID_URL", fake.url())
        .env("DECLARED_DIR", dir)
        .env("POCKETDECL_HEALTH_TRIES", "2")
        .env("POCKETDECL_HEALTH_DELAY_MS", "10")
        .output()
        .expect("run pocketdecl")
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The run stops with `code` and writes nothing, and with a report there is none.
fn stops(state: fake::State, tag: &str, client: &Value, code: i32) -> String {
    let dir = tmpdir(tag, client);
    let fake = fake::Fake::start(state);
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(code), "{tag}: {}", text(&out));
    assert!(
        fake.write_requests().is_empty(),
        "{tag}: {:?}",
        fake.write_requests()
    );
    let reported = run(&fake, &dir, &["--report", "report.json"]);
    assert_ne!(reported.status.code(), Some(0), "{tag}");
    assert!(!dir.join("report.json").exists(), "{tag}");
    text(&out)
}

#[test]
fn the_state_as_declared_is_clean() {
    let dir = tmpdir("clean", &declared());
    let fake = fake::Fake::start(live());
    let out = run(&fake, &dir, &["--report", "report.json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(fake.write_requests().is_empty());
}

#[test]
fn a_list_that_was_not_read_is_not_an_empty_list() {
    let page = json!({"totalPages": 1, "totalItems": 1});
    for path in ["/api/oidc/clients", "/api/user-groups", "/api/users"] {
        for (tag, answer) in [
            ("nothing", json!({})),
            ("no-counts", json!({"data": []})),
            ("no-data", json!({"pagination": page})),
            ("null-data", json!({"data": null, "pagination": page})),
            ("too-few", json!({"data": [], "pagination": page})),
        ] {
            let mut st = live();
            st.answer.push((path.to_owned(), answer));
            let tag = format!("{tag}{}", path.replace('/', "-"));
            stops(st, &tag, &declared(), 4);
        }
    }
    // no list is an empty one only when the server counts none
    let mut st = live();
    st.clients.clear();
    st.answer.push((
        "/api/oidc/clients".into(),
        json!({"data": null, "pagination": {"totalPages": 1, "totalItems": 0}}),
    ));
    let dir = tmpdir("none", &declared());
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    assert!(text(&out).contains("created client App"), "{}", text(&out));
}

#[test]
fn a_user_row_without_its_claims_is_unread() {
    let mut st = live();
    st.answer.push((
        "/api/users".into(),
        json!({"data": [{"id": "u1", "username": "anna", "ldapId": "uid=anna"}],
               "pagination": {"totalPages": 1, "totalItems": 1}}),
    ));
    let out = stops(st, "claims", &declared(), 4);
    assert!(out.contains("a user without customClaims"), "{out}");
}

#[test]
fn a_client_read_in_part_is_not_written_back() {
    for field in [
        "callbackURLs",
        "isGroupRestricted",
        "allowedUserGroups",
        "credentials",
    ] {
        let mut st = live();
        let mut detail = client("c1");
        detail["clientType"] = json!("standard");
        detail["allowedUserGroups"] = json!([{"id": "g1"}]);
        detail["credentials"] = json!({"secrets": []});
        detail.as_object_mut().unwrap().remove(field);
        st.answer.push(("/api/oidc/clients/c1".into(), detail));
        stops(st, &format!("detail-{field}"), &declared(), 4);
    }
}

#[test]
fn a_restricted_client_has_to_name_its_groups() {
    // declared restricted, no groups named: refused before any request
    let mut unnamed = declared();
    unnamed.as_object_mut().unwrap().remove("allowedUserGroups");
    let dir = tmpdir("declared-restricted", &unnamed);
    let fake = fake::Fake::start(live());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(fake.requests().is_empty());
    // restricted only live: refused before any write
    unnamed.as_object_mut().unwrap().remove("isGroupRestricted");
    let out = stops(live(), "live-restricted", &unnamed, 2);
    assert!(
        out.contains("client c1 is restricted in Pocket ID"),
        "{out}"
    );
    // [] is none
    let mut none = declared();
    none["allowedUserGroups"] = json!([]);
    let dir = tmpdir("none-allowed", &none);
    let fake = fake::Fake::start(live());
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("to 0 group(s)") || text(&out).contains("(0)"),
        "{}",
        text(&out)
    );
}

#[test]
fn groups_that_would_not_be_applied_are_refused() {
    for (tag, key, value) in [
        ("open", "isGroupRestricted", json!(false)),
        ("text-groups", "allowedUserGroups", json!("staff")),
        ("null-groups", "allowedUserGroups", json!(null)),
        ("text-flag", "isGroupRestricted", json!("true")),
        ("no-id", "id", json!("")),
        ("no-name", "name", json!(null)),
    ] {
        let mut c = declared();
        c[key] = value;
        let dir = tmpdir(tag, &c);
        let fake = fake::Fake::start(live());
        let out = run(&fake, &dir, &[]);
        assert_eq!(out.status.code(), Some(2), "{tag}: {}", text(&out));
        assert!(fake.requests().is_empty(), "{tag}");
    }
}

#[test]
fn an_update_sends_back_what_a_declaration_cannot_name() {
    let mut st = live();
    let row = st.clients.get_mut("c1").unwrap();
    row.fields["backchannelLogoutURL"] = json!("https://app.example.org/logout");
    let mut c = declared();
    c["description"] = json!("changed");
    let dir = tmpdir("backchannel", &c);
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let put = fake
        .requests()
        .into_iter()
        .find(|r| r.method == "PUT" && r.path == "/api/oidc/clients/c1")
        .expect("the update");
    assert_eq!(
        put.body["backchannelLogoutURL"],
        "https://app.example.org/logout"
    );
}

#[test]
fn a_claim_nobody_declares_stays_and_is_reported() {
    let mut st = live();
    st.users[0].custom_claims = vec![json!({"key": "team", "value": "red"})];
    let dir = tmpdir("other-claim", &declared());
    let fake = fake::Fake::start(st);
    let out = run(&fake, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("DRIFT: user anna holds the claim team, which is not declared"),
        "{}",
        text(&out)
    );
    let put = fake
        .requests()
        .into_iter()
        .find(|r| r.path == "/api/custom-claims/user/u1")
        .expect("the claims");
    assert_eq!(
        put.body,
        json!([{"key": "team", "value": "red"}, {"key": "mailbox", "value": "anna@example.org"}])
    );
}

#[test]
fn a_dry_run_says_by_its_exit_code_whether_anything_differs() {
    let dry = |state: fake::State, tag: &str| {
        let dir = tmpdir(tag, &declared());
        let fake = fake::Fake::start(state);
        let out = Command::new(env!("CARGO_BIN_EXE_pocketdecl"))
            .env_clear()
            .env("POCKET_ID_API_KEY", "fake-key")
            .env("DRY_RUN", "0")
            .env("POCKET_ID_URL", fake.url())
            .env("DECLARED_DIR", &dir)
            .env("DRY_RUN", "1")
            .output()
            .expect("run pocketdecl");
        assert!(fake.write_requests().is_empty());
        out
    };
    // as declared
    let out = dry(live(), "dry-same");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    // only something live that is not declared
    let mut st = live();
    st.users[0]
        .custom_claims
        .push(json!({"key": "team", "value": "red"}));
    let out = dry(st, "dry-drift");
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    assert!(
        text(&out).contains("DRIFT: user anna holds the claim team"),
        "{}",
        text(&out)
    );
    assert!(
        text(&out).contains("0 write operation(s) planned, apply-problems=0 drift=1"),
        "{}",
        text(&out)
    );
}

/// A job asks this before it gives the program an environment.
#[test]
fn the_version_needs_no_environment() {
    let out = Command::new(env!("CARGO_BIN_EXE_pocketdecl"))
        .arg("--version")
        .env_clear()
        .output()
        .expect("run pocketdecl");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("pocketdecl {}\n", env!("CARGO_PKG_VERSION"))
    );
}

/// The dry run of one declared client against `state`, with its report's entries.
fn planned(state: fake::State, tag: &str, client: &Value) -> (Output, String) {
    let dir = tmpdir(tag, client);
    let fake = fake::Fake::start(state);
    let out = Command::new(env!("CARGO_BIN_EXE_pocketdecl"))
        .args(["--report", "report.json"])
        .current_dir(&dir)
        .env_clear()
        .env("POCKET_ID_API_KEY", "fake-key")
        .env("POCKET_ID_URL", fake.url())
        .env("DECLARED_DIR", &dir)
        .env("DRY_RUN", "1")
        .output()
        .expect("run pocketdecl");
    assert!(fake.write_requests().is_empty());
    let report = std::fs::read_to_string(dir.join("report.json")).expect("report");
    (out, report)
}

#[test]
fn a_dry_run_names_the_groups_that_get_access() {
    let two_groups = || {
        let mut st = live();
        st.groups.push(fake::GroupRow {
            id: json!("g2"),
            name: "admins".into(),
            ldap_id: Some("cn=admins".into()),
        });
        st
    };
    let mut c = declared();
    c["allowedUserGroups"] = json!(["staff", "admins"]);
    let line = "WOULD: set the allowed groups of client App (c1) to 2 group(s): admins, staff";

    // a client that is there
    let (out, _) = planned(two_groups(), "names-update", &c);
    assert!(text(&out).contains(line), "{}", text(&out));

    // and one that the run creates
    let mut st = two_groups();
    st.clients.clear();
    let (out, report) = planned(st, "names-create", &c);
    assert!(text(&out).contains(line), "{}", text(&out));
    assert!(
        text(&out).contains("2 write operation(s) planned"),
        "{}",
        text(&out)
    );
    assert!(report.contains("client/c1/allowedUserGroups"), "{report}");
}

/// A variable that is lost or misspelt never makes a run that writes.
#[test]
fn a_run_without_dry_run_0_or_1_is_refused_before_any_request() {
    let fake = fake::Fake::start(live());
    let dir = tmpdir("dry-unset", &declared());
    for value in [None, Some(""), Some("true"), Some("01")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pocketdecl"));
        cmd.env_clear()
            .env("POCKET_ID_API_KEY", "fake-key")
            .env("POCKET_ID_URL", fake.url())
            .env("DECLARED_DIR", &dir)
            .env("DRYRUN", "1");
        if let Some(v) = value {
            cmd.env("DRY_RUN", v);
        }
        let out = cmd.output().expect("run pocketdecl");
        assert_eq!(out.status.code(), Some(2), "{value:?} {}", text(&out));
        assert!(text(&out).contains("DRY_RUN must be given as 0 or 1"));
    }
    assert!(fake.requests().is_empty());
}

/// The log of a Job says at both ends which kind of run it was, also when the run fails.
#[test]
fn the_first_and_the_last_line_say_whether_it_was_a_dry_run() {
    let fake = fake::Fake::start(live());
    let dir = tmpdir("kind", &declared());
    let lines = |dry: &str, url: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pocketdecl"));
        cmd.env_clear();
        for (k, v) in [
            ("POCKET_ID_URL", fake.url()),
            ("POCKET_ID_API_KEY", "fake-key".to_owned()),
        ] {
            cmd.env(k, v);
        }
        let out = cmd
            .env("POCKET_ID_URL", url)
            .env("DECLARED_DIR", &dir)
            .env("POCKETDECL_HEALTH_TRIES", "1")
            .env("POCKETDECL_HEALTH_DELAY_MS", "1")
            .env("DRY_RUN", dry)
            .output()
            .expect("run pocketdecl");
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
