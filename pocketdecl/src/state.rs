//! Reading the live state: the three paginated lists plus the detail of
//! every declared (or absent) client that exists live — the shell's
//! `fetch_state`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::client::Client;
use crate::declared::Declaration;

fn read(whole: bool, what: &str) -> Result<(), String> {
    if whole {
        Ok(())
    } else {
        Err(format!("the live state was not read: {what}"))
    }
}

/// The whole-set claim update is built from this row, so a row without its
/// claims is unread, not a user without claims.
fn check_user(user: &Value) -> Result<(), String> {
    let text = |k: &str| user.get(k).is_some_and(Value::is_string);
    read(
        text("id") && text("username"),
        "a user without id or username",
    )?;
    let claims = match user.get("customClaims") {
        Some(Value::Null) => return Ok(()),
        Some(Value::Array(claims)) => claims,
        _ => return read(false, "a user without customClaims"),
    };
    read(
        claims
            .iter()
            .all(|c| c.get("key").is_some_and(Value::is_string) && c.get("value").is_some()),
        "a custom claim without key or value",
    )
}

/// An update sends the whole client, so every field the declaration does not
/// name must have been answered.
fn check_detail(id: &str, detail: &Value, decl: &Declaration) -> Result<(), String> {
    let declared = decl
        .clients
        .iter()
        .any(|c| c.get("id").and_then(Value::as_str) == Some(id));
    let has = |k: &str| detail.get(k).is_some();
    if !declared {
        return read(has("name"), &format!("client {id} without name"));
    }
    if let Some(field) = crate::plan::FIELDS.iter().find(|f| !has(f)) {
        return read(false, &format!("client {id} without {field}"));
    }
    read(
        detail["isGroupRestricted"].is_boolean(),
        &format!("client {id} without isGroupRestricted"),
    )?;
    let groups = match detail.get("allowedUserGroups") {
        Some(Value::Null) => true,
        Some(Value::Array(groups)) => groups.iter().all(|g| g.get("id").is_some()),
        _ => false,
    };
    read(groups, &format!("client {id} without allowedUserGroups"))?;
    read(
        detail.get("credentials").is_some_and(Value::is_object),
        &format!("client {id} without credentials"),
    )
}

pub struct LiveState {
    /// Every live client (the `/oidc/clients` list).
    pub clients: Vec<Value>,
    /// Every live group (the `/user-groups` list).
    pub groups: Vec<Value>,
    /// Every live user (the `/users` list).
    pub users: Vec<Value>,
    /// id -> detail object, for declared/absent ids that exist live.
    pub detail: BTreeMap<String, Value>,
}

pub fn fetch_state(client: &Client, decl: &Declaration) -> Result<LiveState, String> {
    let clients = client.list("/oidc/clients")?;
    let groups = client.list("/user-groups")?;
    let users = client.list("/users")?;
    for c in &clients {
        read(
            c.get("id").is_some_and(Value::is_string),
            "a client without id",
        )?;
    }
    for g in &groups {
        read(
            g.get("name").is_some_and(Value::is_string)
                && g.get("id").is_some_and(|v| !v.is_null()),
            "a group without id or name",
        )?;
    }
    for u in &users {
        check_user(u)?;
    }
    let live_ids: BTreeSet<String> = clients
        .iter()
        .filter_map(|c| c.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let mut wanted: BTreeSet<String> = BTreeSet::new();
    for c in decl.clients.iter().chain(decl.absent.iter()) {
        if let Some(id) = c.get("id").and_then(Value::as_str) {
            wanted.insert(id.to_owned());
        }
    }
    let mut detail = BTreeMap::new();
    for id in &wanted {
        if !live_ids.contains(id) {
            continue;
        }
        let d = client.get(&format!("/oidc/clients/{id}"))?;
        check_detail(id, &d, decl)?;
        detail.insert(id.clone(), d);
    }
    Ok(LiveState {
        clients,
        groups,
        users,
        detail,
    })
}
