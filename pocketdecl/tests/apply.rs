//! Behaviour tests of `pocketdecl` against the fake Pocket ID, on synthetic
//! declarations only (invented clients and people under example.org). The
//! byte-equal proof against the old shell program is a scratch script, not
//! committed; these tests pin the new tool's own contract: exit codes,
//! output lines, the logo/secret guard, drift, dry run, and the HTTP error
//! format.

#[path = "fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

const API_KEY: &str = "fake-api-key";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pocketdecl-test-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&d).expect("tmpdir");
    d
}

fn write_decl(dir: &Path, clients: Value, claims: Value) {
    std::fs::write(
        dir.join("oidc-clients.json"),
        serde_json::to_string(&clients).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.join("user-claims.json"),
        serde_json::to_string(&claims).unwrap(),
    )
    .unwrap();
}

fn run_with(fake_url: &str, decl_dir: &Path, extra: &[(&str, &str)]) -> Output {
    run_env(fake_url, decl_dir, extra, &[])
}

fn run_env(fake_url: &str, decl_dir: &Path, extra: &[(&str, &str)], remove: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pocketdecl"));
    cmd.env_clear()
        .env("POCKET_ID_API_KEY", API_KEY)
        .env("DRY_RUN", "0")
        .env("POCKET_ID_URL", fake_url)
        .env("DECLARED_DIR", decl_dir)
        .env("POCKETDECL_HEALTH_TRIES", "3")
        .env("POCKETDECL_HEALTH_DELAY_MS", "10")
        .env("POCKETDECL_HTTP_TIMEOUT_SECS", "10");
    for (k, v) in extra {
        cmd.env(k, v);
    }
    for k in remove {
        cmd.env_remove(k);
    }
    cmd.output().expect("run pocketdecl")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A declared client that is already exactly live.
fn app_client(id: &str, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "description": "Example app",
        "launchURL": "https://app.example.org/",
        "callbackURLs": ["https://app.example.org/callback"],
        "logoutCallbackURLs": [],
        "isPublic": false,
        "pkceEnabled": true,
        "requiresReauthentication": false,
        "requiresPushedAuthorizationRequests": false,
        "skipConsent": false,
        "isGroupRestricted": false,
        "accessTokenDurationMinutes": 60,
        "refreshTokenDurationMinutes": 1440,
    })
}

fn live_client(id: &str, name: &str) -> fake::ClientRow {
    fake::ClientRow {
        fields: app_client(id, name),
        client_type: "standard".into(),
        has_logo: false,
        has_dark_logo: false,
        secrets: vec![],
        federated: vec![],
        allowed_groups: vec![],
    }
}

fn base_state() -> fake::State {
    let mut st = fake::State::empty();
    st.groups.push(fake::GroupRow {
        id: json!("g1"),
        name: "app_user".into(),
        ldap_id: Some("cn=app_user".into()),
    });
    st.groups.push(fake::GroupRow {
        id: json!("g2"),
        name: "commons".into(),
        ldap_id: Some("cn=commons".into()),
    });
    st.users.push(fake::UserRow {
        id: "u1".into(),
        username: "anna".into(),
        ldap_id: Some("uid=anna".into()),
        first_name: "Anna".into(),
        custom_claims: vec![json!({"key": "mailbox", "value": "anna@example.org"})],
    });
    st
}

fn base_decl() -> (Value, Value) {
    (
        json!({
            "clients": [app_client("c1", "Example App")],
            "absent": [],
            "localUsers": [],
        }),
        json!({"claim": "mailbox", "users": {"anna": "anna@example.org"}}),
    )
}

#[test]
fn clean_run_writes_nothing() {
    let dir = tmpdir("clean");
    let (clients, claims) = base_decl();
    write_decl(&dir, clients, claims);
    let mut st = base_state();
    st.clients
        .insert("c1".into(), live_client("c1", "Example App"));
    let fake = fake::Fake::start(st);
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(
        s.contains("nothing to do: every declared client already matches"),
        "{s}"
    );
    assert!(
        s.contains("nothing to do: every declared claim already matches"),
        "{s}"
    );
    assert!(
        s.contains("result: apply-problems=0 drift=0 mode=report"),
        "{s}"
    );
    assert!(
        fake.write_requests().is_empty(),
        "{:?}",
        fake.write_requests()
    );
}

#[test]
fn creates_missing_clients_restricted_and_unrestricted() {
    let dir = tmpdir("create");
    let mut c2 = app_client("c2", "Second App");
    c2["isGroupRestricted"] = json!(true);
    c2["allowedUserGroups"] = json!(["app_user"]);
    let clients = json!({
        "clients": [app_client("c1", "Example App"), c2],
        "absent": [],
        "localUsers": [],
    });
    let claims = json!({"claim": "mailbox", "users": {}});
    write_decl(&dir, clients, claims);
    let fake = fake::Fake::start(base_state());
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(s.contains("created client Example App (c1)"), "{s}");
    assert!(s.contains("created client Second App (c2)"), "{s}");
    assert!(s.contains("  allowed groups set (1)"), "{s}");
    let end = fake.state_json();
    assert!(end["clients"].get("c1").is_some());
    assert_eq!(
        end["clients"]["c2"]["allowedUserGroups"],
        json!([{"id": "g1"}])
    );
    // a second run writes nothing but the creates are done
    let out2 = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out2.status.code(),
        Some(0),
        "{}{}",
        stdout(&out2),
        stderr(&out2)
    );
}

#[test]
fn updates_changed_fields_and_groups() {
    let dir = tmpdir("update");
    let mut declared = app_client("c1", "Example App");
    declared["description"] = json!("Renamed description");
    declared["callbackURLs"] = json!(["https://app.example.org/other"]);
    declared["accessTokenDurationMinutes"] = json!(120);
    declared["isGroupRestricted"] = json!(true);
    declared["allowedUserGroups"] = json!(["commons"]);
    let clients = json!({"clients": [declared], "absent": [], "localUsers": []});
    let claims = json!({"claim": "mailbox", "users": {}});
    write_decl(&dir, clients, claims);
    let mut st = base_state();
    st.clients
        .insert("c1".into(), live_client("c1", "Example App"));
    let fake = fake::Fake::start(st);
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(
        s.contains("updated client Example App (c1): description, callbackURLs, isGroupRestricted, accessTokenDurationMinutes"),
        "{s}"
    );
    assert!(
        s.contains("set the allowed groups of client Example App (c1) (1)"),
        "{s}"
    );
    let end = fake.state_json();
    assert_eq!(end["clients"]["c1"]["description"], "Renamed description");
    assert_eq!(
        end["clients"]["c1"]["allowedUserGroups"],
        json!([{"id": "g2"}])
    );
}

#[test]
fn absent_deleted_only_when_name_matches() {
    let dir = tmpdir("absent");
    let clients = json!({
        "clients": [],
        "absent": [{"id": "c1", "name": "Example App"}, {"id": "c2", "name": "Wrong Name"}],
        "localUsers": [],
    });
    let claims = json!({"claim": "mailbox", "users": {}});
    write_decl(&dir, clients, claims);
    let mut st = base_state();
    st.clients
        .insert("c1".into(), live_client("c1", "Example App"));
    st.clients
        .insert("c2".into(), live_client("c2", "Other App"));
    let fake = fake::Fake::start(st);
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(
        s.contains("deleted client Example App (c1) (declared absent)"),
        "{s}"
    );
    assert!(
        s.contains("APPLY: client Wrong Name (c2) is declared absent, but the live client with this id is named Other App: not deleted"),
        "{s}"
    );
    let end = fake.state_json();
    assert!(end["clients"].get("c1").is_none());
    assert!(end["clients"].get("c2").is_some());
}

#[test]
fn problems_for_missing_group_nonstandard_and_unknown_user() {
    let dir = tmpdir("problems");
    let mut c1 = app_client("c1", "Example App");
    c1["isGroupRestricted"] = json!(true);
    c1["allowedUserGroups"] = json!(["nope"]);
    let c2 = app_client("c2", "Machines App");
    let clients = json!({"clients": [c1, c2], "absent": [], "localUsers": []});
    let claims = json!({"claim": "mailbox", "users": {"ghost": "ghost@example.org"}});
    write_decl(&dir, clients, claims);
    let mut st = base_state();
    let mut mach = live_client("c2", "Machines App");
    mach.client_type = "machine".into();
    st.clients.insert("c2".into(), mach);
    let fake = fake::Fake::start(st);
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(
        s.contains("APPLY: client Example App (c1) allowed group(s) nope do not exist in Pocket ID (declared in LLDAP and synced?)"),
        "{s}"
    );
    assert!(
        s.contains(
            "APPLY: client Machines App (c2) is a machine client, which is not managed here"
        ),
        "{s}"
    );
    assert!(
        s.contains("APPLY: user ghost is not a Pocket ID user (declared in LLDAP and synced?)"),
        "{s}"
    );
    assert!(
        fake.write_requests().is_empty(),
        "{:?}",
        fake.write_requests()
    );
}

#[test]
fn sets_missing_claim_preserving_other_claims() {
    let dir = tmpdir("claim");
    let clients = json!({"clients": [], "absent": [], "localUsers": []});
    let claims = json!({"claim": "mailbox", "users": {"anna": "anna@mail.example.org"}});
    write_decl(&dir, clients, claims);
    let mut st = base_state();
    st.users[0].custom_claims = vec![json!({"key": "theme", "value": "dark"})];
    let fake = fake::Fake::start(st);
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(s.contains("set the claim mailbox of user anna"), "{s}");
    assert!(
        !s.contains("anna@mail.example.org"),
        "claim value printed: {s}"
    );
    assert!(!stderr(&out).contains("anna@mail.example.org"));
    let end = fake.state_json();
    assert_eq!(
        end["users"][0]["customClaims"],
        json!([{"key": "theme", "value": "dark"}, {"key": "mailbox", "value": "anna@mail.example.org"}])
    );
}

#[test]
fn drift_report_and_fatal() {
    let dir = tmpdir("drift");
    let (clients, claims) = base_decl();
    write_decl(&dir, clients, claims.clone());
    let mut st = base_state();
    st.clients
        .insert("c1".into(), live_client("c1", "Example App"));
    st.clients
        .insert("cx".into(), live_client("cx", "Rogue App"));
    st.groups.push(fake::GroupRow {
        id: json!("g9"),
        name: "rogue_group".into(),
        ldap_id: None,
    });
    st.users.push(fake::UserRow {
        id: "u9".into(),
        username: "mallory".into(),
        ldap_id: None,
        first_name: "Mallory".into(),
        custom_claims: vec![json!({"key": "mailbox", "value": "mallory@example.org"})],
    });
    let fake = fake::Fake::start(st);

    let out = run_with(&fake.url(), &dir, &[("DRIFT_MODE", "report")]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(
        s.contains("DRIFT: client Rogue App (cx) exists in Pocket ID but is not declared"),
        "{s}"
    );
    assert!(s.contains("DRIFT: group rogue_group is local to Pocket ID (no LDAP origin): groups belong in LLDAP"), "{s}");
    assert!(
        s.contains(
            "DRIFT: user mallory is local to Pocket ID (no LDAP origin) and not in localUsers"
        ),
        "{s}"
    );
    assert!(
        s.contains(
            "DRIFT: user mallory holds the claim mailbox but no mailbox is declared for them"
        ),
        "{s}"
    );
    assert!(s.contains("drift=4"), "{s}");

    let out = run_with(&fake.url(), &dir, &[("DRIFT_MODE", "fatal")]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );

    // localUsers and the static API user are exempt from the user drift
    let clients2 = json!({
        "clients": [app_client("c1", "Example App")],
        "absent": [],
        "localUsers": ["mallory"],
    });
    write_decl(&dir, clients2, claims.clone());
    let out = run_with(&fake.url(), &dir, &[("DRIFT_MODE", "report")]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(
        !stdout(&out).contains("user mallory is local"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn static_api_user_drift_exemption() {
    let dir = tmpdir("staticapi");
    write_decl(
        &dir,
        json!({
            "clients": [app_client("c1", "Example App")],
            "absent": [],
            "localUsers": [],
        }),
        json!({"claim": "mailbox", "users": {"anna": "anna@example.org"}}),
    );
    let mut st = base_state();
    st.clients
        .insert("c1".into(), live_client("c1", "Example App"));
    st.users.push(fake::UserRow {
        id: "u-sa".into(),
        username: "static-api-user-example".into(),
        ldap_id: None,
        first_name: "Static API User".into(),
        custom_claims: vec![],
    });
    st.users.push(fake::UserRow {
        id: "u-ns".into(),
        username: "not-static-prefix".into(),
        ldap_id: None,
        first_name: "Static API User".into(),
        custom_claims: vec![],
    });
    st.users.push(fake::UserRow {
        id: "u-fake".into(),
        username: "static-api-user-fake".into(),
        ldap_id: None,
        first_name: "Impostor".into(),
        custom_claims: vec![],
    });
    let fake = fake::Fake::start(st);

    // The exempt user (firstName and username prefix both match) raises no
    // drift; the two boundary cases (only one half matches) each do.
    let out = run_with(&fake.url(), &dir, &[("DRIFT_MODE", "fatal")]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(!s.contains("user static-api-user-example is local"), "{s}");
    assert!(
        s.contains(
            "DRIFT: user not-static-prefix is local to Pocket ID (no LDAP origin) and not in localUsers"
        ),
        "{s}"
    );
    assert!(
        s.contains(
            "DRIFT: user static-api-user-fake is local to Pocket ID (no LDAP origin) and not in localUsers"
        ),
        "{s}"
    );
    assert!(s.contains("drift=2"), "{s}");

    // With only the exempt user present, even fatal mode exits 0.
    let mut st2 = base_state();
    st2.clients
        .insert("c1".into(), live_client("c1", "Example App"));
    st2.users.push(fake::UserRow {
        id: "u-sa".into(),
        username: "static-api-user-example".into(),
        ldap_id: None,
        first_name: "Static API User".into(),
        custom_claims: vec![],
    });
    let fake2 = fake::Fake::start(st2);
    let out = run_with(&fake2.url(), &dir, &[("DRIFT_MODE", "fatal")]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(s.contains("drift=0"), "{s}");
    assert!(!s.contains("DRIFT: user static-api-user-example"), "{s}");
}

#[test]
fn dry_run_plans_without_writing() {
    let dir = tmpdir("dry");
    let clients =
        json!({"clients": [app_client("c1", "Example App")], "absent": [], "localUsers": []});
    let claims = json!({"claim": "mailbox", "users": {"anna": "anna@other.example.org"}});
    write_decl(&dir, clients, claims);
    let fake = fake::Fake::start(base_state());
    let out = run_with(&fake.url(), &dir, &[("DRY_RUN", "1")]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let s = stdout(&out);
    assert!(
        s.contains("=== apply (DRY RUN: nothing is written) ==="),
        "{s}"
    );
    assert!(s.contains("WOULD: create client Example App (c1)"), "{s}");
    assert!(
        s.contains("WOULD: set the claim mailbox of user anna"),
        "{s}"
    );
    assert!(
        s.contains("result: dry run, 2 write operation(s) planned, apply-problems=0"),
        "{s}"
    );
    assert!(fake.write_requests().is_empty());
    assert!(fake.state_json()["clients"].get("c1").is_none());
}

#[test]
fn guard_catches_lost_logo_and_secret() {
    for (tag, flip_logo) in [("logo", true), ("secret", false)] {
        let dir = tmpdir(tag);
        let mut declared = app_client("c1", "Example App");
        declared["description"] = json!("Changed");
        let clients = json!({"clients": [declared], "absent": [], "localUsers": []});
        let claims = json!({"claim": "mailbox", "users": {}});
        write_decl(&dir, clients, claims);
        let mut st = base_state();
        let mut live = live_client("c1", "Example App");
        live.has_logo = true;
        live.secrets = vec![json!("s3cr3t-ref")];
        if flip_logo {
            st.flip_logo_on_update = vec!["c1".into()];
        } else {
            st.flip_secret_on_update = vec!["c1".into()];
        }
        st.clients.insert("c1".into(), live);
        let fake = fake::Fake::start(st);
        let out = run_with(&fake.url(), &dir, &[]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{tag}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).contains("APPLY: client c1 lost or changed its logo or secret list"),
            "{tag}: {}",
            stdout(&out)
        );
    }
}

#[test]
fn http_500_on_write_is_an_apply_problem_with_http_line() {
    let dir = tmpdir("http500");
    let clients =
        json!({"clients": [app_client("c1", "Example App")], "absent": [], "localUsers": []});
    let claims = json!({"claim": "mailbox", "users": {"anna": "anna@example.org"}});
    write_decl(&dir, clients, claims);
    let mut st = base_state();
    st.fail_http = vec!["POST /api/oidc/clients".into()];
    let fake = fake::Fake::start(st);
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("HTTP 500 from POST /oidc/clients:"),
        "{}",
        stderr(&out)
    );
    // the failed write plus the still-differing client in verify
    assert!(
        stdout(&out).contains("apply-problems=2"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn required_env_and_usage_errors() {
    let dir = tmpdir("env");
    let (clients, claims) = base_decl();
    write_decl(&dir, clients, claims);
    let fake = fake::Fake::start(base_state());
    for missing in ["POCKET_ID_API_KEY", "POCKET_ID_URL", "DECLARED_DIR"] {
        for empty in [false, true] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_pocketdecl"));
            cmd.env_clear()
                .env("POCKET_ID_API_KEY", API_KEY)
                .env("DRY_RUN", "0")
                .env("POCKET_ID_URL", fake.url())
                .env("DECLARED_DIR", &dir);
            if empty {
                cmd.env(missing, "");
            } else {
                cmd.env_remove(missing);
            }
            let out = cmd.output().unwrap();
            assert_eq!(out.status.code(), Some(1), "{missing} empty={empty}");
            assert!(
                stderr(&out).contains(&format!("pocketdecl: {missing}: {missing} is required")),
                "{}",
                stderr(&out)
            );
        }
    }
    assert!(fake.requests().is_empty(), "no contact before the check");

    let out = run_with(&fake.url(), &dir, &[("DRIFT_MODE", "strict")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("DRIFT_MODE must be report or fatal"));

    let out = run_with(&fake.url(), &dir, &[("DRY_RUN", "yes")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("DRY_RUN must be given as 0 or 1"));
}

#[test]
fn declaration_validation_exits_2_before_contact() {
    let fake = fake::Fake::start(base_state());
    // bad oidc shape
    let dir = tmpdir("badshape");
    std::fs::write(dir.join("oidc-clients.json"), "{\"clients\":[]}").unwrap();
    std::fs::write(
        dir.join("user-claims.json"),
        "{\"claim\":\"mailbox\",\"users\":{}}",
    )
    .unwrap();
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(
        stderr(&out).contains(
            "oidc-clients.json must be an object with the arrays clients, absent and localUsers"
        ),
        "{}",
        stderr(&out)
    );

    // unknown key on a client (a declared secret fails closed)
    let dir = tmpdir("unknownkey");
    let mut c = app_client("c1", "Example App");
    c["credentials"] = json!({"secrets": []});
    write_decl(
        &dir,
        json!({"clients": [c], "absent": [], "localUsers": []}),
        json!({"claim": "mailbox", "users": {}}),
    );
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("unknown key credentials"),
        "{}",
        stderr(&out)
    );

    // non-object element in clients (fails closed)
    let dir = tmpdir("clientnotobj");
    write_decl(
        &dir,
        json!({"clients": ["not-an-object"], "absent": [], "localUsers": []}),
        json!({"claim": "mailbox", "users": {}}),
    );
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("oidc-clients.json: each client must be a JSON object"),
        "{}",
        stderr(&out)
    );

    // non-object element in absent (fails closed)
    let dir = tmpdir("absentnotobj");
    write_decl(
        &dir,
        json!({"clients": [], "absent": [42], "localUsers": []}),
        json!({"claim": "mailbox", "users": {}}),
    );
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("oidc-clients.json: each absent entry must be a JSON object"),
        "{}",
        stderr(&out)
    );

    // bad claims shape: empty value
    let dir = tmpdir("badclaims");
    write_decl(
        &dir,
        json!({"clients": [], "absent": [], "localUsers": []}),
        json!({"claim": "mailbox", "users": {"anna": ""}}),
    );
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out)
            .contains("user-claims.json must be {claim, users: {username: non-empty value}}"),
        "{}",
        stderr(&out)
    );
    assert!(fake.requests().is_empty(), "no contact");
}

#[test]
fn missing_ca_file_exits_4_before_contact() {
    let dir = tmpdir("noca");
    let (clients, claims) = base_decl();
    write_decl(&dir, clients, claims);
    let fake = fake::Fake::start(base_state());
    let out = run_with(&fake.url(), &dir, &[("CA_FILE", "/nonexistent/ca.crt")]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(!stdout(&out).contains("waiting for Pocket ID"));
    assert!(fake.requests().is_empty());
}

#[test]
fn server_down_exits_4_after_waits() {
    let dir = tmpdir("down");
    let (clients, claims) = base_decl();
    write_decl(&dir, clients, claims);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let out = run_with(&format!("http://127.0.0.1:{port}"), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(stdout(&out).matches("waiting for Pocket ID ...").count(), 3);
}

#[test]
fn pagination_reads_every_page() {
    let dir = tmpdir("paging");
    write_decl(
        &dir,
        json!({"clients": [], "absent": [], "localUsers": []}),
        json!({"claim": "mailbox", "users": {}}),
    );
    let mut st = base_state();
    st.page_size = 1;
    for i in 0..3 {
        st.groups.push(fake::GroupRow {
            id: json!(format!("gx{i}")),
            name: format!("extra_{i}"),
            ldap_id: Some("cn=extra".into()),
        });
    }
    let fake = fake::Fake::start(st);
    let out = run_with(&fake.url(), &dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stdout(&out).contains("live: 0 clients, 5 groups, 1 users"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn the_binary_names_no_deployment() {
    // No default of ours may be compiled in: scan the sources of the tool.
    for f in [
        "main.rs",
        "client.rs",
        "declared.rs",
        "plan.rs",
        "claims.rs",
        "verify.rs",
        "state.rs",
    ] {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(f))
                .unwrap();
        // no host name, no mount path: those come from the caller
        for bad in ["https://", ".internal", "\"/declared\""] {
            assert!(!text.contains(bad), "{f} contains {bad}");
        }
    }
}
