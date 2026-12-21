//! Reading the live state: the three paginated lists plus the detail of
//! every declared (or absent) client that exists live — the shell's
//! `fetch_state`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::client::Client;
use crate::declared::Declaration;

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
        detail.insert(id.clone(), d);
    }
    Ok(LiveState {
        clients,
        groups,
        users,
        detail,
    })
}
