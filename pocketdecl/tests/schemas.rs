//! The schemas of the login declaration (`../schemas`) and their examples say the same as the program: what they
//! accept the program reads, what they refuse it refuses before any request.

#[path = "fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

fn file(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo(path)).expect(path)).expect(path)
}

fn fits(name: &str, document: &Value) -> bool {
    jsonschema::validator_for(&file(&format!("schemas/{name}.schema.json")))
        .expect("the schema is valid")
        .is_valid(document)
}

/// A dry run against a fake that holds the users the claims name.
fn run(fake: &fake::Fake, tag: &str, clients: &Value, claims: &Value) -> Output {
    let dir = std::env::temp_dir().join(format!("pocketdecl-schema-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    std::fs::write(dir.join("oidc-clients.json"), clients.to_string()).expect("clients");
    std::fs::write(dir.join("user-claims.json"), claims.to_string()).expect("claims");
    let out = Command::new(env!("CARGO_BIN_EXE_pocketdecl"))
        .env_clear()
        .env("POCKET_ID_API_KEY", "fake-key")
        .env("DRY_RUN", "0")
        .env("POCKET_ID_URL", fake.url())
        .env("DECLARED_DIR", &dir)
        .env("DRY_RUN", "1")
        .env("POCKETDECL_HEALTH_TRIES", "3")
        .env("POCKETDECL_HEALTH_DELAY_MS", "10")
        .output()
        .expect("run pocketdecl");
    let _ = std::fs::remove_dir_all(&dir);
    out
}

fn fake_with_alice() -> fake::Fake {
    let mut state = fake::State::empty();
    state.users.push(fake::UserRow {
        id: "u1".into(),
        username: "alice".into(),
        ldap_id: Some("uid=alice".into()),
        first_name: "Alice".into(),
        custom_claims: vec![],
    });
    fake::Fake::start(state)
}

fn examples() -> (Value, Value) {
    (
        file("examples/oidc-declaration.valid.json"),
        file("examples/user-claims.valid.json"),
    )
}

#[test]
fn the_valid_examples_fit_and_are_read() {
    let (clients, claims) = examples();
    assert!(fits("oidc-declaration", &clients));
    assert!(fits("user-claims", &claims));
    let out = run(&fake_with_alice(), "valid", &clients, &claims);
    // a dry run that was read and has something to change
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_invalid_examples_are_refused_by_both_before_any_request() {
    let (clients, claims) = examples();
    let bad_clients = file("examples/oidc-declaration.invalid.json");
    let bad_claims = file("examples/user-claims.invalid.json");
    assert!(!fits("oidc-declaration", &bad_clients));
    assert!(!fits("user-claims", &bad_claims));
    for (tag, clients, claims) in [
        ("clients", &bad_clients, &claims),
        ("claims", &clients, &bad_claims),
    ] {
        let fake = fake_with_alice();
        let out = run(&fake, tag, clients, claims);
        assert_eq!(out.status.code(), Some(2), "{tag}");
        assert!(fake.requests().is_empty(), "{tag}");
    }
}

#[test]
fn the_client_keys_of_the_schema_are_the_ones_the_program_takes() {
    let schema = file("schemas/oidc-declaration.schema.json");
    let keys = schema["properties"]["clients"]["items"]["properties"]
        .as_object()
        .expect("client properties");
    assert_eq!(keys.len(), 16);
    let (mut clients, claims) = examples();
    for key in keys.keys() {
        let client = clients["clients"][0].as_object_mut().expect("client");
        client.entry(key.clone()).or_insert(match key.as_str() {
            "isGroupRestricted" => json!(false),
            "allowedUserGroups" => json!([]),
            _ => Value::Null,
        });
    }
    let out = run(&fake_with_alice(), "keys", &clients, &claims);
    assert_ne!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    clients["clients"][0]["logo"] = json!("x");
    let out = run(&fake_with_alice(), "other", &clients, &claims);
    assert_eq!(out.status.code(), Some(2));
}

/// One change to the valid example at a time: the schema refuses exactly what the program refuses.
#[test]
fn schema_and_program_accept_the_same_clients() {
    let (clients, claims) = examples();
    let gone = Value::String("(removed)".into());
    let cases: [(&[(&str, Value)], bool); 14] = [
        (&[], true),
        (&[("id", gone.clone())], false),
        (&[("id", json!(""))], false),
        (&[("name", json!(7))], false),
        (&[("isGroupRestricted", json!("true"))], false),
        (&[("isGroupRestricted", json!(true))], false),
        (
            &[
                ("isGroupRestricted", json!(true)),
                ("allowedUserGroups", json!([])),
            ],
            true,
        ),
        (
            &[
                ("isGroupRestricted", json!(true)),
                ("allowedUserGroups", json!(["a"])),
            ],
            true,
        ),
        (
            &[
                ("isGroupRestricted", json!(false)),
                ("allowedUserGroups", json!([])),
            ],
            true,
        ),
        (
            &[
                ("isGroupRestricted", json!(false)),
                ("allowedUserGroups", json!(["a"])),
            ],
            false,
        ),
        (&[("allowedUserGroups", json!(["a"]))], false),
        (&[("allowedUserGroups", json!([]))], true),
        (&[("allowedUserGroups", json!("a"))], false),
        (&[("allowedUserGroups", json!([1]))], false),
    ];
    for (n, (changes, good)) in cases.iter().enumerate() {
        let mut document = clients.clone();
        let client = document["clients"][0].as_object_mut().expect("client");
        for (key, value) in changes.iter() {
            if *value == gone {
                client.remove(*key);
            } else {
                client.insert((*key).to_owned(), value.clone());
            }
        }
        assert_eq!(
            fits("oidc-declaration", &document),
            *good,
            "schema, case {n}"
        );
        let out = run(&fake_with_alice(), &format!("case{n}"), &document, &claims);
        assert_eq!(
            out.status.code() != Some(2),
            *good,
            "program, case {n}: {out:?}"
        );
    }
    for (n, absent) in [json!({"id": 1}), json!({"name": null}), json!({"url": "x"})]
        .into_iter()
        .enumerate()
    {
        let mut document = clients.clone();
        document["absent"] = json!([absent]);
        assert!(!fits("oidc-declaration", &document), "schema, absent {n}");
        let out = run(
            &fake_with_alice(),
            &format!("absent{n}"),
            &document,
            &claims,
        );
        assert_eq!(out.status.code(), Some(2), "program, absent {n}");
    }
}
