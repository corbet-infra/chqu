//! The client planner: `apply.sh`'s `plan_program` as a pure function, and
//! the `guard` snapshot of logo flags and secret lists.
//!
//! `merged(d, l)`: for each field take the declared value when the key is
//! present in the declaration, else the live one (or null). `norm` sorts the
//! callback lists and defaults a null description and a missing
//! federated-identities list. A client that already matches live produces
//! no operation at all.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::declared::Declaration;
use crate::state::LiveState;

pub const FIELDS: [&str; 13] = [
    "name",
    "description",
    "launchURL",
    "callbackURLs",
    "logoutCallbackURLs",
    "isPublic",
    "pkceEnabled",
    "requiresReauthentication",
    "requiresPushedAuthorizationRequests",
    "skipConsent",
    "isGroupRestricted",
    "accessTokenDurationMinutes",
    "refreshTokenDurationMinutes",
];

#[derive(Debug, Clone, PartialEq)]
pub enum PlanOp {
    Problem {
        id: String,
        name: String,
        msg: String,
    },
    Create {
        id: String,
        name: String,
        body: Value,
        user_group_ids: Vec<Value>,
        restricted: bool,
    },
    Update {
        id: String,
        name: String,
        body: Value,
        fields: Vec<String>,
    },
    Groups {
        id: String,
        name: String,
        user_group_ids: Vec<Value>,
    },
    Delete {
        id: String,
        name: String,
    },
}

impl PlanOp {
    pub fn is_problem(&self) -> bool {
        matches!(self, PlanOp::Problem { .. })
    }
    pub fn id(&self) -> &str {
        match self {
            PlanOp::Problem { id, .. }
            | PlanOp::Create { id, .. }
            | PlanOp::Update { id, .. }
            | PlanOp::Groups { id, .. }
            | PlanOp::Delete { id, .. } => id,
        }
    }
    pub fn name(&self) -> &str {
        match self {
            PlanOp::Problem { name, .. }
            | PlanOp::Create { name, .. }
            | PlanOp::Update { name, .. }
            | PlanOp::Groups { name, .. }
            | PlanOp::Delete { name, .. } => name,
        }
    }
    /// The `op` word the shell printed in verify findings.
    pub fn op_name(&self) -> &'static str {
        match self {
            PlanOp::Problem { .. } => "problem",
            PlanOp::Create { .. } => "create",
            PlanOp::Update { .. } => "update",
            PlanOp::Groups { .. } => "groups",
            PlanOp::Delete { .. } => "delete",
        }
    }
    /// The differing fields of an update, empty for other ops.
    pub fn fields(&self) -> &[String] {
        match self {
            PlanOp::Update { fields, .. } => fields,
            _ => &[],
        }
    }
}

/// What jq prints for a missing or non-string value in interpolation.
fn interp(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "null".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn str_field(o: &Value, key: &str) -> String {
    interp(o.get(key))
}

/// `merged($d; $l)`: the 13 fields plus federatedIdentities.
fn merged(d: Option<&Value>, l: &Value) -> Value {
    let empty = Value::Object(serde_json::Map::new());
    let d = d.unwrap_or(&empty);
    let mut out = serde_json::Map::new();
    for f in FIELDS {
        let v = if d.as_object().is_some_and(|o| o.contains_key(f)) {
            d.get(f).cloned().unwrap_or(Value::Null)
        } else {
            l.get(f).cloned().unwrap_or(Value::Null)
        };
        out.insert(f.to_owned(), v);
    }
    let fed = if d
        .as_object()
        .is_some_and(|o| o.contains_key("federatedIdentities"))
    {
        d.get("federatedIdentities").cloned().unwrap_or(Value::Null)
    } else {
        // jq: ($l.credentials.federatedIdentities // []) -- null also defaults
        l.get("credentials")
            .and_then(|c| c.get("federatedIdentities"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!([]))
    };
    out.insert("federatedIdentities".to_owned(), fed);
    Value::Object(out)
}

fn sorted_array(v: &Value) -> Value {
    match v.as_array() {
        Some(a) => {
            let mut items = a.clone();
            items.sort_by(cmp_jq);
            Value::Array(items)
        }
        None => v.clone(),
    }
}

/// jq ordering: null < false < true < numbers < strings < arrays < objects.
fn rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(false) => 1,
        Value::Bool(true) => 2,
        Value::Number(_) => 3,
        Value::String(_) => 4,
        Value::Array(_) => 5,
        Value::Object(_) => 6,
    }
}

fn cmp_jq(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (ra, rb) = (rank(a), rank(b));
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Number(x), Value::Number(y)) => x
            .as_f64()
            .partial_cmp(&y.as_f64())
            .unwrap_or(Ordering::Equal),
        (Value::String(x), Value::String(y)) => x.cmp(y),
        (Value::Array(x), Value::Array(y)) => {
            for (u, v) in x.iter().zip(y.iter()) {
                let c = cmp_jq(u, v);
                if c != Ordering::Equal {
                    return c;
                }
            }
            x.len().cmp(&y.len())
        }
        _ => Ordering::Equal,
    }
}

/// `norm`: sort the callback lists, description null -> "", federated default [].
fn norm(m: &Value) -> Value {
    let mut o = match m.as_object() {
        Some(o) => o.clone(),
        None => return m.clone(),
    };
    for k in ["callbackURLs", "logoutCallbackURLs"] {
        let v = o.get(k).cloned().unwrap_or(Value::Null);
        let v = if v.is_null() { json!([]) } else { v };
        o.insert(k.to_owned(), sorted_array(&v));
    }
    if o.get("description").is_none_or(|d| d.is_null()) {
        o.insert("description".to_owned(), json!(""));
    }
    if o.get("federatedIdentities").is_none_or(|f| f.is_null()) {
        o.insert("federatedIdentities".to_owned(), json!([]));
    }
    let _ = &m;
    Value::Object(o)
}

fn normalized_sort(mut items: Vec<Value>) -> Vec<Value> {
    items.sort_by(cmp_jq);
    items
}

/// `put_body`: del(.federatedIdentities) + {credentials: {federatedIdentities}}.
fn put_body(m: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(o) = m.as_object() {
        for (k, v) in o {
            if k != "federatedIdentities" {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    let fed = m
        .get("federatedIdentities")
        .cloned()
        .unwrap_or_else(|| json!([]));
    out.insert(
        "credentials".to_owned(),
        json!({"federatedIdentities": fed}),
    );
    Value::Object(out)
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().map(|x| interp(Some(x))).collect())
        .unwrap_or_default()
}

/// Plan the clients (and the absent deletions) against the live state,
/// in declaration order, clients first then absent.
pub fn plan_clients(decl: &Declaration, live: &LiveState) -> Vec<PlanOp> {
    let gid: BTreeMap<String, Value> = live
        .groups
        .iter()
        .filter_map(|g| {
            let n = g.get("name").and_then(Value::as_str)?;
            Some((n.to_owned(), g.get("id").cloned().unwrap_or(Value::Null)))
        })
        .collect();
    let mut ops = Vec::new();
    for c in &decl.clients {
        let id = str_field(c, "id");
        let name = str_field(c, "name");
        let l = live.detail.get(&id);
        let names = string_list(c.get("allowedUserGroups"));
        let missing: Vec<String> = names
            .iter()
            .filter(|n| !gid.contains_key(*n))
            .cloned()
            .collect();
        if let Some(lv) = l {
            let ctype = lv
                .get("clientType")
                .and_then(Value::as_str)
                .unwrap_or("standard");
            // jq: ($l.clientType // "standard") -- null also defaults.
            let ctype = if lv.get("clientType").is_none_or(|v| v.is_null()) {
                "standard"
            } else {
                ctype
            };
            if ctype != "standard" {
                ops.push(PlanOp::Problem {
                    id,
                    name,
                    msg: format!("is a {ctype} client, which is not managed here"),
                });
                continue;
            }
        }
        if !missing.is_empty() {
            ops.push(PlanOp::Problem {
                id,
                name,
                msg: format!(
                    "allowed group(s) {} do not exist in Pocket ID (declared in LLDAP and synced?)",
                    missing.join(", ")
                ),
            });
            continue;
        }
        let mut want: Vec<Value> = names.iter().filter_map(|n| gid.get(n).cloned()).collect();
        want = normalized_sort(want);
        let empty_live = Value::Object(serde_json::Map::new());
        let lv = l.unwrap_or(&empty_live);
        let body = merged(Some(c), lv);
        if l.is_none() {
            let mut b = put_body(&body);
            if let Some(o) = b.as_object_mut() {
                o.insert("id".to_owned(), json!(id));
            }
            let restricted = body.get("isGroupRestricted") == Some(&Value::Bool(true));
            ops.push(PlanOp::Create {
                id,
                name,
                body: b,
                user_group_ids: want,
                restricted,
            });
        } else {
            let live_only = merged(None, lv);
            let body_n = norm(&body);
            let live_n = norm(&live_only);
            if body_n != live_n {
                let mut fields = Vec::new();
                for f in FIELDS.iter().chain(std::iter::once(&"federatedIdentities")) {
                    if body_n.get(f) != live_n.get(f) {
                        fields.push(f.to_string());
                    }
                }
                let mut sent = put_body(&body);
                // Not a key of the declaration, and the server clears what an
                // update leaves out: the live value goes back with it.
                if let (Some(o), Some(url)) = (sent.as_object_mut(), lv.get("backchannelLogoutURL"))
                {
                    o.insert("backchannelLogoutURL".to_owned(), url.clone());
                }
                ops.push(PlanOp::Update {
                    id: id.clone(),
                    name: name.clone(),
                    body: sent,
                    fields,
                });
            }
            if body.get("isGroupRestricted") == Some(&Value::Bool(true)) {
                let mut live_ids: Vec<Value> = lv
                    .get("allowedUserGroups")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|g| g.get("id").cloned()).collect())
                    .unwrap_or_default();
                live_ids = normalized_sort(live_ids);
                if live_ids != want {
                    ops.push(PlanOp::Groups {
                        id,
                        name,
                        user_group_ids: want,
                    });
                }
            }
        }
    }
    for a in &decl.absent {
        let id = str_field(a, "id");
        let name = str_field(a, "name");
        match live.detail.get(&id) {
            None => {}
            Some(lv) => {
                let live_name = interp(lv.get("name"));
                if live_name != name {
                    ops.push(PlanOp::Problem {
                        id,
                        name,
                        msg: format!("is declared absent, but the live client with this id is named {live_name}: not deleted"),
                    });
                } else {
                    ops.push(PlanOp::Delete { id, name });
                }
            }
        }
    }
    ops
}

/// The first declared client that is restricted live, is not declared open
/// or restricted, and names no groups.
pub fn unnamed_restriction(decl: &Declaration, live: &LiveState) -> Option<String> {
    decl.clients
        .iter()
        .filter(|c| c.get("isGroupRestricted").is_none() && c.get("allowedUserGroups").is_none())
        .map(|c| str_field(c, "id"))
        .find(|id| {
            live.detail
                .get(id)
                .is_some_and(|l| l.get("isGroupRestricted") == Some(&Value::Bool(true)))
        })
}

/// The guard snapshot: for every declared client id present live, its
/// `{hasLogo, hasDarkLogo, secrets}`. Key order is sorted (BTreeMap),
/// matching the shell's `jq -S ... | from_entries` consumers (`keys[]`).
pub fn guard_snapshot(decl: &Declaration, live: &LiveState) -> BTreeMap<String, Value> {
    let wanted: std::collections::BTreeSet<String> =
        decl.clients.iter().map(|c| str_field(c, "id")).collect();
    let mut out = BTreeMap::new();
    for (id, detail) in &live.detail {
        if !wanted.contains(id) {
            continue;
        }
        let secrets = detail
            .get("credentials")
            .and_then(|c| c.get("secrets"))
            .cloned()
            .unwrap_or(Value::Null);
        out.insert(
            id.clone(),
            json!({
                "hasLogo": detail.get("hasLogo").cloned().unwrap_or(Value::Null),
                "hasDarkLogo": detail.get("hasDarkLogo").cloned().unwrap_or(Value::Null),
                "secrets": secrets,
            }),
        );
    }
    out
}
