//! The prune step (`PRUNE=true`): delete custom schema attributes the
//! declaration no longer declares, and remove attribute values from declared
//! objects that no longer declare them. Users, groups and memberships are
//! never deleted here. Every name that goes into a mutation text is checked
//! against `^[A-Za-z0-9._-]+$` first; an unsafe name refuses the run with
//! exit 1 and the line `PRUNE refused, unsafe name: <what>`.
//!
//! The mutation texts are interpolated exactly as the shell's jq built them,
//! and each action is printed as `PRUNE: <what>` after it succeeded.

use driftreport::{Action, Drift};
use serde_json::Value;

use crate::client::{mutation_ok, Client};
use crate::declared::{is_prune_safe, Declaration};
use crate::{RunError, PROTOCOL_EXIT};

pub const Q_SCHEMA: &str =
    "{ schema { userSchema { attributes { name isHardcoded } } groupSchema { attributes { name isHardcoded } } } }";
pub const Q_USERS_GROUPS_ATTRS: &str =
    "{ users { id attributes { name value } } groups { id displayName attributes { name value } } }";

/// Whether the declaration no longer carries a value for `attr`: missing,
/// null or an empty list. The shell's jq (`($d[$a] // null) == null`) also
/// counted a declared `false` as gone, so a declared `false` was applied,
/// pruned and reported as an APPLY problem on every run; that is not
/// reproduced: a declared `false` is a value.
fn gone(declared: &Value, attr: &str) -> bool {
    match declared.get(attr) {
        None | Some(Value::Null) => true,
        Some(Value::Array(a)) => a.is_empty(),
        Some(_) => false,
    }
}

/// All prune actions, in the shell jq program's order (user schema, group
/// schema, user values, group values), each `(mutation text, what, object)`.
/// The live attribute lists come from two queries, as in the shell.
pub fn plan(
    client: &Client,
    decl: &Declaration,
) -> Result<Vec<(String, String, String)>, RunError> {
    let schema = client
        .gql_query(Q_SCHEMA)
        .map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))?;
    let (Some(us), Some(gs)) = (
        schema
            .get("data")
            .and_then(|d| d.get("schema"))
            .and_then(|s| s.get("userSchema")),
        schema
            .get("data")
            .and_then(|d| d.get("schema"))
            .and_then(|s| s.get("groupSchema")),
    ) else {
        return Err(RunError::Exit(1, "the LLDAP schema query failed".into()));
    };
    let live = client
        .gql_query(Q_USERS_GROUPS_ATTRS)
        .map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))?;
    let (Some(users), Some(groups)) = (
        live.get("data").and_then(|d| d.get("users")),
        live.get("data").and_then(|d| d.get("groups")),
    ) else {
        return Err(RunError::Exit(1, "the LLDAP query failed".into()));
    };
    if [&schema, &live]
        .iter()
        .any(|v| v.get("errors").is_some_and(|e| !e.is_null()))
    {
        return Err(RunError::Exit(1, "the LLDAP query failed".into()));
    }

    let uattr = decl.user_attr_names();
    let gattr = decl.group_attr_names();
    let du_by_id = decl.users_by_id();
    let dg_by_name = decl.groups_by_name();
    let mut actions: Vec<(String, String, String)> = Vec::new();

    let schema_attrs = |section: &Value| -> Vec<(String, bool)> {
        section
            .get("attributes")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        Some((
                            x.get("name").and_then(Value::as_str)?.to_owned(),
                            x.get("isHardcoded")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    for (name, hardcoded) in schema_attrs(us) {
        if !hardcoded && !uattr.contains(&name) {
            actions.push((
                format!("mutation {{ deleteUserAttribute(name: \"{name}\") {{ ok }} }}"),
                format!("user attribute {name} is not declared: deleted from the schema"),
                format!("user-attribute/{name}"),
            ));
        }
    }
    for (name, hardcoded) in schema_attrs(gs) {
        if !hardcoded && !gattr.contains(&name) {
            actions.push((
                format!("mutation {{ deleteGroupAttribute(name: \"{name}\") {{ ok }} }}"),
                format!("group attribute {name} is not declared: deleted from the schema"),
                format!("group-attribute/{name}"),
            ));
        }
    }
    for u in users.as_array().cloned().unwrap_or_default() {
        let Some(id) = u.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(declared) = du_by_id.get(id) else {
            continue;
        };
        if let Some(attrs) = u.get("attributes").and_then(Value::as_array) {
            for a in attrs {
                let Some(n) = a.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if uattr.iter().any(|x| x == n) && gone(declared, n) {
                    actions.push((
                        format!("mutation {{ updateUser(user: {{id: \"{id}\", removeAttributes: [\"{n}\"]}}) {{ ok }} }}"),
                        format!("user {id} no longer declares {n}: value removed"),
format!("user/{id}/attribute/{n}"),
                    ));
                }
            }
        }
    }
    for g in groups.as_array().cloned().unwrap_or_default() {
        let Some(display) = g.get("displayName").and_then(Value::as_str) else {
            continue;
        };
        let Some(declared) = dg_by_name.get(display) else {
            continue;
        };
        if let Some(attrs) = g.get("attributes").and_then(Value::as_array) {
            for a in attrs {
                let Some(n) = a.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if gattr.iter().any(|x| x == n) && gone(declared, n) {
                    let gid = g.get("id").map(jq_number).unwrap_or_default();
                    actions.push((
                        format!("mutation {{ updateGroup(group: {{id: {gid}, removeAttributes: [\"{n}\"]}}) {{ ok }} }}"),
                        format!("group {display} no longer declares {n}: value removed"),
format!("group/{display}/attribute/{n}"),
                    ));
                }
            }
        }
    }
    Ok(actions)
}

/// jq interpolation of a JSON number: 3 prints as `3`, 3.0 as `3`, 1e2 as `100`.
fn jq_number(v: &Value) -> String {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 && f.is_finite() {
                    format!("{}", f as i64)
                } else {
                    f.to_string()
                }
            } else {
                n.to_string()
            }
        }
        _ => String::new(),
    }
}

/// Run the prune: print the header (the caller prints it), execute each
/// action in order, print `PRUNE: <what>` per success. A refused (unsafe)
/// name or a failed mutation is exit 1, exactly as the shell.
/// Answers what was removed, for the report.
pub fn prune(client: &Client, decl: &Declaration) -> Result<Vec<Drift>, RunError> {
    let actions = plan(client, decl)?;
    let mut removed = Vec::with_capacity(actions.len());
    for (mutation, what, object) in &actions {
        refuse_unsafe(mutation, what)?;
        let out = client
            .gql_query(mutation)
            .map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))?;
        if !mutation_ok(&out) {
            return Err(RunError::Exit(
                1,
                format!("PRUNE failed: {what}: {}", failure_detail(&out)),
            ));
        }
        println!("PRUNE: {what}");
        removed.push(Drift::new(object.as_str(), Action::Delete));
    }
    if actions.is_empty() {
        println!("nothing to prune");
    }
    Ok(removed)
}

/// The only free text in a mutation is a name between double quotes; the shell
/// checked every quoted string in the text.
pub fn refuse_unsafe(mutation: &str, what: &str) -> Result<(), RunError> {
    if quoted_names(mutation).iter().all(|n| is_prune_safe(n)) {
        Ok(())
    } else {
        Err(RunError::Exit(
            1,
            format!("PRUNE refused, unsafe name: {what}"),
        ))
    }
}

/// `jq -c '.errors // .'` of the answer, keys in the order the server sent.
fn failure_detail(out: &Value) -> String {
    serde_json::to_string(out.get("errors").unwrap_or(out)).unwrap_or_default()
}

/// Every `"..."` span of a mutation text (the shell's `grep -oE '"[^"]*"'`).
fn quoted_names(mutation: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = mutation;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        match after.find('"') {
            Some(end) => {
                out.push(&after[..end]);
                rest = &after[end + 1..];
            }
            None => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn gone_means_missing_null_or_empty_list() {
        let d = json!({"a": null, "b": [], "c": "x", "d": [1], "e": false});
        assert!(gone(&d, "a"));
        assert!(gone(&d, "b"));
        assert!(gone(&d, "missing"));
        assert!(!gone(&d, "c"));
        assert!(!gone(&d, "d"));
        // a declared false is a value (the shell's jq counted it as gone)
        assert!(!gone(&d, "e"));
    }

    #[test]
    fn failure_detail_keeps_the_servers_key_order() {
        let out: Value =
            serde_json::from_str(r#"{"errors":[{"path":["x"],"message":"m"}]}"#).unwrap();
        assert_eq!(failure_detail(&out), r#"[{"path":["x"],"message":"m"}]"#);
    }
}
