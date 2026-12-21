//! The declaration: the four JSON files of `DECLARED_DIR`, read and checked the
//! way the shell checked them (each an array, no password declared, plain
//! names), and kept in file order. The upstream script read its one-file-per
//! object directories in glob order (`${DIR}/*.json`, bytewise in the C
//! locale), where each object was written to `<id>.json` (`<name>.json`) and a
//! later object with the same id overwrote the earlier one; `file_order`
//! reproduces that for the apply.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::apply::{GROUP_STANDARD, USER_STANDARD};

pub struct Declaration {
    pub users: Vec<Value>,
    pub groups: Vec<Value>,
    pub user_schema: Vec<Value>,
    pub group_schema: Vec<Value>,
    dir: PathBuf,
}

impl Declaration {
    /// The attribute names of a schema file, in file order.
    pub fn user_attr_names(&self) -> Vec<String> {
        names_of(&self.user_schema)
    }

    pub fn group_attr_names(&self) -> Vec<String> {
        names_of(&self.group_schema)
    }

    /// Declared users by id.
    pub fn users_by_id(&self) -> BTreeMap<String, &Value> {
        let mut m = BTreeMap::new();
        for u in &self.users {
            if let Some(id) = u.get("id").and_then(Value::as_str) {
                m.insert(id.to_owned(), u);
            }
        }
        m
    }

    /// Declared groups by name.
    pub fn groups_by_name(&self) -> BTreeMap<String, &Value> {
        let mut m = BTreeMap::new();
        for g in &self.groups {
            if let Some(name) = g.get("name").and_then(Value::as_str) {
                m.insert(name.to_owned(), g);
            }
        }
        m
    }
}

/// The user keys of the upstream script that name an avatar source.
const AVATAR_KEYS: [&str; 4] = [
    "avatar_file",
    "avatar_url",
    "gravatar_avatar",
    "weserv_avatar",
];

/// The objects in the order the upstream script walked them: one file
/// `<name>.json` per object (a later object with the same name overwrites the
/// earlier one), files taken in bytewise glob order. This differs from sorting
/// by the bare name when one name is a prefix of another followed by `-` or
/// `.` (`ann-b.json` sorts before `ann.json`).
pub fn file_order<'a>(objects: &'a [Value], key: &str) -> Vec<&'a Value> {
    let mut files: BTreeMap<String, &'a Value> = BTreeMap::new();
    for o in objects {
        files.insert(format!("{}.json", display_name(o, key)), o);
    }
    files.into_values().collect()
}

fn names_of(schema: &[Value]) -> Vec<String> {
    schema
        .iter()
        .filter_map(|a| a.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// Load the four files. Every failure the shell rejected with exit 2 is an
/// `Err` carrying the message and the caller exits 2; a file that cannot even
/// be read is the same class (jq failed on it in the shell too).
pub fn load(dir: &Path) -> Result<Declaration, String> {
    let mut arrays: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for f in ["users", "groups", "user-schema", "group-schema"] {
        let path = dir.join(format!("{f}.json"));
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("{f}.json is not a JSON array: {e}"))?;
        let v: Value =
            serde_json::from_str(&text).map_err(|_| format!("{f}.json is not a JSON array"))?;
        let arr = v
            .as_array()
            .ok_or_else(|| format!("{f}.json is not a JSON array"))?
            .clone();
        arrays.insert(f, arr);
    }
    // The shell's verify ran `jq` over the schema files (`map(.name)`), which fails on an element that is not an object
    // (under `pipefail`, the script with it): refuse such a file here, before any server contact.
    for f in ["user-schema", "group-schema"] {
        if arrays[f].iter().any(|a| !(a.is_object() || a.is_null())) {
            return Err(format!("{f}.json holds an element that is not an object"));
        }
    }
    let decl = Declaration {
        users: arrays.remove("users").unwrap_or_default(),
        groups: arrays.remove("groups").unwrap_or_default(),
        user_schema: arrays.remove("user-schema").unwrap_or_default(),
        group_schema: arrays.remove("group-schema").unwrap_or_default(),
        dir: dir.to_path_buf(),
    };
    // No password is ever declared (the shell checked before anything else
    // touched the server, right after the array checks).
    if decl
        .users
        .iter()
        .any(|u| u.get("password").is_some() || u.get("password_file").is_some())
    {
        return Err("users.json declares a password: passwords are never declared".to_owned());
    }
    // The upstream script honoured avatar sources (a file, a download, a
    // gravatar); this tool only ever carries the live avatar over. A silent
    // drop would hide the difference, so such a declaration is refused.
    for u in &decl.users {
        for key in AVATAR_KEYS {
            if u.get(key).is_some() {
                return Err(format!(
                    "users.json declares {key}: avatar sources are not supported, the live avatar is carried over"
                ));
            }
        }
    }
    // What the server would ignore is not carried out, so it is refused here.
    for (file, key, objects) in [
        ("users.json", "id", &decl.users),
        ("groups.json", "name", &decl.groups),
        ("user-schema.json", "name", &decl.user_schema),
        ("group-schema.json", "name", &decl.group_schema),
    ] {
        if !objects.iter().all(|o| {
            o.get(key)
                .is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        }) {
            return Err(format!("{file}: every element is an object with a {key}"));
        }
    }
    known_keys(
        "users.json",
        "id",
        &decl.users,
        USER_STANDARD,
        &decl.user_attr_names(),
    )?;
    known_keys(
        "groups.json",
        "name",
        &decl.groups,
        GROUP_STANDARD,
        &decl.group_attr_names(),
    )?;
    for u in &decl.users {
        let listed = match u.get("groups") {
            None | Some(Value::Null) => true,
            Some(Value::Array(groups)) => groups.iter().all(Value::is_string),
            Some(_) => false,
        };
        if !listed {
            return Err(format!(
                "users.json: the groups of user {} are not a list of group names",
                display_name(u, "id")
            ));
        }
    }
    // The split checked every name against ^[a-z0-9][a-z0-9._@-]*$ and named
    // the file it came from: users first (split is called for users, then groups).
    for (file, key, objects) in [
        ("users.json", "id", &decl.users),
        ("groups.json", "name", &decl.groups),
    ] {
        for o in objects {
            let name = display_name(o, key);
            if !is_plain_name(&name) {
                return Err(format!(
                    "unsafe name in {}/{file}: {name}",
                    decl.dir.display()
                ));
            }
        }
    }
    Ok(decl)
}

/// A key is a standard one or an attribute its schema file declares.
fn known_keys(
    file: &str,
    key: &str,
    objects: &[Value],
    standard: &[&str],
    attributes: &[String],
) -> Result<(), String> {
    for o in objects {
        let unknown = o
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys())
            .find(|k| !standard.contains(&k.as_str()) && !attributes.iter().any(|a| a == *k));
        if let Some(unknown) = unknown {
            return Err(format!(
                "{file}: {} has the key {unknown}, which no schema file declares",
                display_name(o, key)
            ));
        }
    }
    Ok(())
}

/// What the shell's `jq -r '.[][$k]'` printed for a missing or non-string key:
/// `null` for a missing key, the value itself for a string, and for other
/// types jq's `-r` prints the JSON form. Such names then fail the plain-name
/// check exactly as in the shell.
pub fn display_name(o: &Value, key: &str) -> String {
    match o.get(key) {
        None | Some(Value::Null) => "null".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
    }
}

/// `^[a-z0-9][a-z0-9._@-]*$`
pub fn is_plain_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '@' | '-'))
}

/// `^[A-Za-z0-9._-]+$`, the prune guard for names put into a mutation text.
pub fn is_prune_safe(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
