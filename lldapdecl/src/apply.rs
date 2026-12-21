//! The additive apply: the upstream `bootstrap.sh` (lldap v0.6.3) replayed
//! mutation for mutation, in its order, with `DO_CLEANUP=false`.
//!
//! Order (the upstream `main`): all group schema attributes, all user schema
//! attributes, then the groups (each created if missing, then its custom
//! attributes set), then the users (each created or updated from its declared
//! fields with the live avatar carried over, then its custom attributes set,
//! then its declared memberships added). Nothing is ever deleted here: no
//! user, group or membership removal exists in this path.
//!
//! Lines the upstream script printed while applying are not reproduced: the
//! byte-equal proof begins at `=== verify ===` (see the crate README).

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::client::Client;
use crate::declared::{file_order, Declaration};
use crate::{RunError, PROTOCOL_EXIT};

const Q_LIST_USERS: &str =
    "query ListUsersQuery($filters: RequestFilter) {users(filters: $filters) {id email displayName firstName lastName creationDate}}";
const Q_GET_USER_DETAILS: &str = "query GetUserDetails($id: String!) {user(userId: $id) {id email displayName firstName lastName creationDate uuid groups {id displayName} attributes {name value}}}";
const Q_GET_GROUP_LIST: &str = "query GetGroupList {groups {id displayName}}";
const Q_GET_GROUP_ATTRS: &str =
    "query GetGroupAttributesSchema { schema { groupSchema { attributes { name }}} }";
const Q_GET_USER_ATTRS: &str =
    "query GetUserAttributesSchema { schema { userSchema { attributes { name }}} }";

const M_CREATE_GROUP: &str =
    "mutation CreateGroup($name: String!) {createGroup(name: $name) {id displayName}}";
const M_ADD_USER_ATTRIBUTE: &str = "mutation CreateUserAttribute($name: String!, $attributeType: AttributeType!, $isList: Boolean!, $isVisible: Boolean!, $isEditable: Boolean!) {addUserAttribute(name: $name, attributeType: $attributeType, isList: $isList, isVisible: $isVisible, isEditable: $isEditable) {ok}}";
const M_ADD_GROUP_ATTRIBUTE: &str = "mutation CreateGroupAttribute($name: String!, $attributeType: AttributeType!, $isList: Boolean!, $isVisible: Boolean!, $isEditable: Boolean!) {addGroupAttribute(name: $name, attributeType: $attributeType, isList: $isList, isVisible: $isVisible, isEditable: $isEditable) {ok}}";
const M_UPDATE_GROUP: &str =
    "mutation UpdateGroup($group: UpdateGroupInput!) {updateGroup(group: $group) {ok}}";
const M_UPDATE_USER: &str =
    "mutation UpdateUser($user: UpdateUserInput!) {updateUser(user: $user) {ok}}";
const M_CREATE_USER: &str =
    "mutation CreateUser($user: CreateUserInput!) {createUser(user: $user) {id creationDate}}";
const M_ADD_USER_TO_GROUP: &str =
    "mutation AddUserToGroup($user: String!, $group: Int!) {addUserToGroup(userId: $user, groupId: $group) {ok}}";

/// The fields the upstream script treats as standard on a user object; every
/// other key is a custom attribute.
pub const USER_STANDARD: &[&str] = &[
    "id",
    "email",
    "password",
    "password_file",
    "displayName",
    "firstName",
    "lastName",
    "groups",
    "avatar_file",
    "avatar_url",
    "gravatar_avatar",
    "weserv_avatar",
];
/// On a group object only `name` is standard.
pub const GROUP_STANDARD: &[&str] = &["name"];

/// Exit `PROTOCOL_EXIT` on any transport or GraphQL-level failure of the apply
/// queries, the way the shell died when a `curl -f` or a `jq` in a pipeline
/// failed under `set -e`/`pipefail`. A mutation that the server answers with
/// GraphQL `errors` is different: the upstream script printed the messages
/// and carried on (the verify step then reports the APPLY problems), so those
/// are returned, not raised.
fn gql(client: &Client, query: &str, op: &str, vars: Value) -> Result<Value, RunError> {
    client
        .gql_named(query, op, vars)
        .map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))
}

/// A read the apply decides from: an answer with errors or without data is not
/// an empty one, the run stops.
fn query(client: &Client, query: &str, op: &str, vars: Value) -> Result<Value, RunError> {
    let v = gql(client, query, op, vars)?;
    if v.get("errors").is_some_and(|e| !e.is_null()) || !v.get("data").is_some_and(Value::is_object)
    {
        return Err(RunError::Exit(1, format!("the LLDAP query {op} failed")));
    }
    Ok(v)
}

fn data_array<'a>(v: &'a Value, field: &str) -> Vec<&'a Value> {
    v.get("data")
        .and_then(|d| d.get(field))
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

fn get_group_list(client: &Client) -> Result<Vec<(i64, String)>, RunError> {
    let v = query(client, Q_GET_GROUP_LIST, "GetGroupList", json!({}))?;
    Ok(data_array(&v, "groups")
        .into_iter()
        .filter_map(|g| {
            Some((
                g.get("id").and_then(Value::as_i64)?,
                g.get("displayName").and_then(Value::as_str)?.to_owned(),
            ))
        })
        .collect())
}

fn group_id(groups: &[(i64, String)], name: &str) -> Option<i64> {
    groups.iter().find(|(_, n)| n == name).map(|(id, _)| *id)
}

fn user_exists(client: &Client, id: &str) -> Result<bool, RunError> {
    // The upstream asked the server afresh (ListUsersQuery) before every
    // user, so a user created by an earlier config file is seen. Mirror that.
    let v = query(
        client,
        Q_LIST_USERS,
        "ListUsersQuery",
        json!({"filters": null}),
    )?;
    Ok(data_array(&v, "users")
        .into_iter()
        .any(|u| u.get("id").and_then(Value::as_str) == Some(id)))
}

fn get_user_details(client: &Client, id: &str) -> Result<Value, RunError> {
    gql(
        client,
        Q_GET_USER_DETAILS,
        "GetUserDetails",
        json!({"id": id}),
    )
}

/// What `jq --raw-output '.[$field]'` printed for one declared field: the
/// string itself, `null` for null or missing, `true`/`false`, a number as
/// written. (Numbers in the declaration keep serde_json's source form.)
fn raw_field(o: &Value, field: &str) -> String {
    match o.get(field) {
        None | Some(Value::Null) => "null".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(v) => v.to_string(),
    }
}

/// The custom attributes of one declared object, in jq `keys` order (sorted),
/// as `[{"name": k, "value": [strings]}]` — the upstream `extract_custom_attributes`.
/// A null value is skipped; an array value is stringified elementwise; any
/// other value becomes a one-element list of its `tostring`.
///
/// The upstream built the list as text and put the separating comma before
/// every key, skipped ones included: a null value next to any other custom
/// attribute left a stray comma (`[,{...}]`), and the script then died in
/// `jq --argjson` with exit 2. That text is built here the same way and
/// checked the same way, so such a declaration is an error where the old
/// program failed (a lone null value gives `[]`, which was accepted).
pub fn custom_attributes(o: &Value, standard: &[&str]) -> Result<Vec<Value>, String> {
    let Some(obj) = o.as_object() else {
        return Ok(Vec::new());
    };
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    let mut text = String::from("[");
    let mut first = true;
    let mut out = Vec::new();
    for k in keys {
        if standard.contains(&k.as_str()) {
            continue;
        }
        if first {
            first = false;
        } else {
            text.push(',');
        }
        let v = &obj[k];
        if k.is_empty() || v.is_null() {
            continue;
        }
        let values: Vec<Value> = match v {
            Value::Array(items) => items.iter().map(|i| Value::String(tostring(i))).collect(),
            other => vec![Value::String(tostring(other))],
        };
        let item = json!({"name": k, "value": values});
        text.push_str(&item.to_string());
        out.push(item);
    }
    text.push(']');
    if serde_json::from_str::<Value>(&text).is_err() {
        return Err(
            "invalid JSON text for the custom attributes (a null value next to another custom attribute)"
                .to_owned(),
        );
    }
    Ok(out)
}

/// jq `tostring`: a string is itself, everything else its compact JSON form.
pub fn tostring(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// One schema attribute, created when the live schema lacks it. The variables
/// go through `jo` in the upstream script, so `isEditable`/`isList`/`isVisible`
/// arrive as booleans (or the string "null" passed through as a boolean field
/// would be a server error upstream too); a declared `attributeType` arrives
/// as its string; a missing field is the string "null".
fn create_schema_property(client: &Client, is_user: bool, attr: &Value) -> Result<(), RunError> {
    let (list_query, op_list, mutation, op_create) = if is_user {
        (
            Q_GET_USER_ATTRS,
            "GetUserAttributesSchema",
            M_ADD_USER_ATTRIBUTE,
            "CreateUserAttribute",
        )
    } else {
        (
            Q_GET_GROUP_ATTRS,
            "GetGroupAttributesSchema",
            M_ADD_GROUP_ATTRIBUTE,
            "CreateGroupAttribute",
        )
    };
    let name = raw_field(attr, "name");
    let v = query(client, list_query, op_list, json!({}))?;
    let schema_key = if is_user { "userSchema" } else { "groupSchema" };
    let attrs = v
        .get("data")
        .and_then(|d| d.get("schema"))
        .and_then(|s| s.get(schema_key))
        .and_then(|s| s.get("attributes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if attrs
        .iter()
        .any(|a| a.get("name").and_then(Value::as_str) == Some(name.as_str()))
    {
        return Ok(()); // already exists
    }
    let mut vars = Map::new();
    vars.insert("name".into(), json!(name));
    vars.insert(
        "attributeType".into(),
        json!(raw_field(attr, "attributeType")),
    );
    for field in ["isEditable", "isList", "isVisible"] {
        vars.insert(field.into(), jo_bool(attr, field));
    }
    let _ = gql(client, mutation, op_create, Value::Object(vars));
    Ok(())
}

/// jo's type guessing for one word: `true`/`false` to bool, `null` to null,
/// a number to a number, anything else to the string itself. The upstream
/// passed the raw printed field through `jo --`, so a missing field arrived
/// as the string "null" guessed to JSON null.
fn jo_bool(o: &Value, field: &str) -> Value {
    match raw_field(o, field).as_str() {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        "null" => Value::Null,
        s => match s.parse::<f64>() {
            Ok(n)
                if s.chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit() || c == '-') =>
            {
                serde_json::Number::from_f64(n).map_or_else(|| json!(s), Value::Number)
            }
            _ => json!(s),
        },
    }
}

/// The avatar base64 for one user mutation, passed through jo's `-s` rule:
/// `avatar=%file` means the base64 of the file, `avatar=null` with `-s` is
/// the empty string "". Returns the JSON string value.
fn avatar_value(bytes: Option<&[u8]>) -> String {
    match bytes {
        Some(b) => base64_encode(b),
        None => String::new(),
    }
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// The whole additive apply. `avatars` maps a user id to the base64 the shell
/// read before the apply and handed over as `avatar_file` (the decoded bytes
/// re-encoded by jo). `get_avatar` returns the bytes to send for a declared
/// user, or None for the empty string.
pub fn apply(
    client: &Client,
    decl: &Declaration,
    avatars: &BTreeMap<String, Vec<u8>>,
) -> Result<(), RunError> {
    // --- group schemas, then user schemas (file order within each file) ---
    for attr in &decl.group_schema {
        // The upstream read the row with jq and stopped on set -e when a row
        // was not an object; serde_json access here just yields "null" names,
        // which create_schema_property then asks the server about.
        create_schema_property(client, false, attr)?;
    }
    for attr in &decl.user_schema {
        create_schema_property(client, true, attr)?;
    }

    // --- groups, in glob order of the split files (`<name>.json`) ---
    for g in &file_order(&decl.groups, "name") {
        let name = raw_field(g, "name");
        let groups = get_group_list(client)?;
        if group_id(&groups, &name).is_none() {
            let _ = gql(client, M_CREATE_GROUP, "CreateGroup", json!({"name": name}));
        }
        let attrs = custom_attributes(g, GROUP_STANDARD)
            .map_err(|e| RunError::Exit(2, format!("group {name}: {e}")))?;
        if !attrs.is_empty() {
            let groups = get_group_list(client)?;
            if let Some(id) = group_id(&groups, &name) {
                let vars = json!({"group": {"id": id, "insertAttributes": attrs}});
                let _ = gql(client, M_UPDATE_GROUP, "UpdateGroup", vars);
            }
        }
    }

    // --- users, in glob order of the split files (`<id>.json`) ---
    for u in &file_order(&decl.users, "id") {
        let id = raw_field(u, "id");
        let exists = user_exists(client, &id)?;
        let avatar = avatars.get(&id).map(|b| b.as_slice());
        let mut user_vars = user_mutation_vars(u, avatar);
        if exists {
            keep_undeclared(u, &mut user_vars);
            let _ = gql(
                client,
                M_UPDATE_USER,
                "UpdateUser",
                json!({"user": user_vars}),
            );
        } else {
            let _ = gql(
                client,
                M_CREATE_USER,
                "CreateUser",
                json!({"user": user_vars}),
            );
        }
        let attrs = custom_attributes(u, USER_STANDARD)
            .map_err(|e| RunError::Exit(2, format!("user {id}: {e}")))?;
        if !attrs.is_empty() {
            let _ = gql(
                client,
                M_UPDATE_USER,
                "UpdateUser",
                json!({"user": {"id": id, "insertAttributes": attrs}}),
            );
        }
        // Memberships: the upstream added each declared group the user is not
        // yet in (it re-read the user's groups right before), and warned for
        // a group that does not exist.
        if let Some(groups_arr) = u.get("groups").and_then(Value::as_array) {
            let details = get_user_details(client, &id)?;
            let live_groups: Vec<String> = details
                .get("data")
                .and_then(|d| d.get("user"))
                .and_then(|usr| usr.get("groups"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|g| {
                            g.get("displayName")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        })
                        .collect()
                })
                .unwrap_or_default();
            for gname in groups_arr {
                let gname = tostring(gname);
                if live_groups.contains(&gname) {
                    continue;
                }
                let groups = get_group_list(client)?;
                if let Some(gid) = group_id(&groups, &gname) {
                    let _ = gql(
                        client,
                        M_ADD_USER_TO_GROUP,
                        "AddUserToGroup",
                        json!({"user": id, "group": gid}),
                    );
                }
                // A group that does not exist: the upstream warned and moved
                // on; the verify reports the missing membership.
            }
        }
    }
    Ok(())
}

/// An update leaves what it does not name, so a field the declaration does not
/// name is left out of it and the live value stays.
fn keep_undeclared(u: &Value, vars: &mut Value) {
    if let Some(vars) = vars.as_object_mut() {
        for field in ["email", "displayName", "firstName", "lastName"] {
            if u.get(field).is_none_or(Value::is_null) {
                vars.remove(field);
            }
        }
    }
}

/// The variables of a create/update user mutation, through jo's `-s` rule:
/// every field is `-s` (a string; the literal text "null" for a missing one
/// stays the empty string under `-s`), and `avatar` is `-s avatar=%file`
/// (base64 of the bytes) or `-s avatar=null` (the empty string).
fn user_mutation_vars(u: &Value, avatar: Option<&[u8]>) -> Value {
    let s = |field: &str| -> String {
        match u.get(field) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(v)) => v.clone(),
            Some(v) => v.to_string(),
        }
    };
    json!({
        "id": s("id"),
        "email": s("email"),
        "displayName": s("displayName"),
        "firstName": s("firstName"),
        "lastName": s("lastName"),
        "avatar": avatar_value(avatar),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_attributes_skip_standard_and_stringify() {
        let o = json!({"id": "a", "uidnumber": 1000, "mailalias": ["x", 2], "email": "e"});
        let got = custom_attributes(&o, USER_STANDARD).unwrap();
        assert_eq!(
            got,
            vec![
                json!({"name": "mailalias", "value": ["x", "2"]}),
                json!({"name": "uidnumber", "value": ["1000"]}),
            ]
        );
    }

    #[test]
    fn a_lone_null_attribute_is_skipped() {
        let o = json!({"id": "a", "uidnumber": null});
        assert_eq!(
            custom_attributes(&o, USER_STANDARD).unwrap(),
            Vec::<Value>::new()
        );
    }

    #[test]
    fn a_null_next_to_another_attribute_is_an_error_as_in_the_shell() {
        for o in [
            json!({"id": "a", "mailalias": null, "uidnumber": 1}),
            json!({"id": "a", "mailalias": ["x"], "uidnumber": null}),
            json!({"id": "a", "mailalias": null, "uidnumber": null}),
        ] {
            assert!(custom_attributes(&o, USER_STANDARD).is_err(), "{o}");
        }
    }

    #[test]
    fn an_object_value_keeps_its_key_order_in_tostring() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        assert_eq!(tostring(&v), r#"{"b":1,"a":2}"#);
    }
}
