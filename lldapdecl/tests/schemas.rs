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
