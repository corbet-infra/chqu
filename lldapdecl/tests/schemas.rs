//! The schema of the directory declaration (`../schemas`) and its examples say the same as the program: what the
//! schema accepts is applied, what it refuses for a password the program refuses before any request.

#[path = "fake.rs"]
mod fake;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

fn json(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo(path)).expect(path)).expect(path)
}

fn fits(document: &Value) -> bool {
    jsonschema::validator_for(&json("schemas/directory-declaration.schema.json"))
        .expect("the schema is valid")
        .is_valid(document)
}

/// The example joins the four files of `DECLARED_DIR` into one object; write them apart and run the program on them.
fn run(fake: &fake::Fake, tag: &str, document: &Value) -> Output {
    let dir = std::env::temp_dir().join(format!("lldapdecl-schema-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    for (key, file) in [
        ("users", "users.json"),
        ("groups", "groups.json"),
        ("user_schema", "user-schema.json"),
        ("group_schema", "group-schema.json"),
    ] {
        std::fs::write(dir.join(file), document[key].to_string()).expect(file);
    }
    std::fs::write(dir.join("ca.crt"), b"").expect("ca file");
    let out = Command::new(env!("CARGO_BIN_EXE_lldapdecl"))
        .env("LLDAP_URL", fake.url())
        .env("LLDAP_CA_FILE", dir.join("ca.crt"))
        .env("LLDAP_ADMIN_PASSWORD", "fake-password")
        .env("DRY_RUN", "0")
        .env("DECLARED_DIR", &dir)
        .env("LLDAPDECL_HEALTH_TRIES", "3")
        .env("LLDAPDECL_HEALTH_DELAY_MS", "10")
        .output()
        .expect("run lldapdecl");
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn the_valid_example_fits_and_is_applied() {
    let document = json("examples/directory-declaration.valid.json");
    assert!(fits(&document));
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, "valid", &document);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("apply-problems=0 drift=0"));
}

#[test]
fn the_invalid_example_is_refused_by_both_before_any_request() {
    let document = json("examples/directory-declaration.invalid.json");
    assert!(!fits(&document));
    let fake = fake::Fake::start(fake::State::empty());
    let out = run(&fake, "invalid", &document);
    assert_eq!(out.status.code(), Some(2));
    assert!(fake.requests().is_empty());
}

/// One change to the valid example at a time: the schema refuses exactly what the program refuses.
#[test]
fn schema_and_program_accept_the_same_declarations() {
    let example = json("examples/directory-declaration.valid.json");
    let cases: [(&str, Value, bool); 15] = [
        ("/users/0/displayName", "Other".into(), true),
        (
            "/users/0/avatar_url",
            "https://example.org/a.png".into(),
            false,
        ),
        ("/users/0/avatar_file", "a.png".into(), false),
        ("/users/0/gravatar_avatar", true.into(), false),
        ("/users/0/weserv_avatar", true.into(), false),
        ("/users/0/password", "x".into(), false),
        ("/users/0/id", "Alice".into(), false),
        ("/users/0/id", "".into(), false),
        ("/users/0/id", 5.into(), false),
        ("/users/0/groups", "staff".into(), false),
        ("/users/0/groups", serde_json::json!([1]), false),
        ("/groups/0/name", "Staff".into(), false),
        ("/user_schema/0", serde_json::json!({}), false),
        ("/user_schema/0", Value::Null, false),
        ("/users/0", "alice".into(), false),
    ];
    for (n, (pointer, value, good)) in cases.into_iter().enumerate() {
        let mut document = example.clone();
        let (parent, key) = pointer.rsplit_once('/').expect("a pointer");
        match document.pointer_mut(parent).expect(parent) {
            Value::Object(object) => {
                object.insert(key.to_owned(), value);
            }
            Value::Array(array) => array[key.parse::<usize>().expect("index")] = value,
            _ => unreachable!("{pointer}"),
        }
        assert_eq!(fits(&document), good, "schema, {pointer}, case {n}");
        let fake = fake::Fake::start(fake::State::empty());
        let out = run(&fake, &format!("case{n}"), &document);
        assert_eq!(
            out.status.code() != Some(2),
            good,
            "program, {pointer}, case {n}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// The one thing only the program can say: a key has to be declared in a schema file.
#[test]
fn an_attribute_no_schema_file_declares_is_refused_by_the_program_alone() {
    let mut document = json("examples/directory-declaration.valid.json");
    document["users"][0]["nickname"] = "al".into();
    assert!(fits(&document));
    let fake = fake::Fake::start(fake::State::empty());
    assert_eq!(run(&fake, "undeclared", &document).status.code(), Some(2));
    assert!(fake.requests().is_empty());
}
