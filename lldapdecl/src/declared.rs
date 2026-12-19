//! The declaration: the four JSON files of `DECLARED_DIR`, read and checked the
//! way the shell checked them (each an array, no password declared, plain
//! names), and kept in file order. The upstream script read its one-file-per
//! object directories in filename order (`${DIR}/*.json` under bash glob), so
//! the apply walks users and groups sorted by id / name.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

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
