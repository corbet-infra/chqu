//! A fake LLDAP for the tests and the byte-equal proof: an HTTP server on
//! 127.0.0.1:0 with an in-memory model, answering the exact query texts of
//! `apply.sh` and of the upstream `bootstrap.sh` (lldap v0.6.3), recording
//! every request in order.
//!
//! The model: users (fields, avatar bytes, custom attributes as value lists,
//! group memberships), groups (id, displayName, custom attributes), and the
//! user/group schema attribute lists (name, type, flags, hardcoded). The
//! built-in groups `lldap_admin`, `lldap_password_manager` and
//! `lldap_strict_readonly` exist from the start, as in a real LLDAP.
//!
//! Started from a state file (the JSON dump this module writes), so the old
//! program and the new one can run against two fakes started from the same
//! state, and their final states compared with `cmp`.
//!
//! Semantics that matter for the proof, read from the upstream script and
//! `schema.graphql`:
//! - `createUser`/`updateUser` take the jo`-s` variables: a string field is
//!   set to that string ("" included); `avatar` "" is stored as a null
//!   avatar only on update (create with "" stores none), a base64 string is
//!   decoded to bytes.
//! - `insertAttributes` replaces the whole value list of each named
//!   attribute on the object. An attribute the schema does not declare is
//!   rejected with a GraphQL error (the upstream printed it and carried on).
//! - `addUserAttribute`/`addGroupAttribute` add a schema attribute; a
//!   duplicate is rejected and the caller asked first anyway.
//! - `deleteUserAttribute`/`deleteGroupAttribute` (the prune mutations) drop
//!   the schema row and every value.
//! - `updateUser` with `removeAttributes` (prune, as an inline mutation text)
//!   drops those values; `updateGroup` likewise.
//! - Attribute values read back as `{"name": ..., "value": [...]}` rows.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};

pub const BUILTIN_GROUPS: [&str; 3] = [
    "lldap_admin",
    "lldap_password_manager",
    "lldap_strict_readonly",
];

#[derive(Clone, Default)]
pub struct UserRow {
    pub email: String,
    pub display_name: String,
    pub first_name: String,
    pub last_name: String,
    pub avatar: Option<Vec<u8>>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub groups: Vec<String>,
}

#[derive(Clone)]
pub struct GroupRow {
    pub id: i64,
    pub attributes: BTreeMap<String, Vec<String>>,
}

#[derive(Clone)]
pub struct SchemaAttr {
    pub name: String,
    pub attribute_type: String,
    pub is_list: bool,
    pub is_visible: bool,
    pub is_editable: bool,
    pub is_hardcoded: bool,
}

#[derive(Clone, Default)]
pub struct State {
    pub users: BTreeMap<String, UserRow>,
    pub groups: BTreeMap<String, GroupRow>,
    pub user_schema: Vec<SchemaAttr>,
    pub group_schema: Vec<SchemaAttr>,
    pub next_group_id: i64,
    /// Test hook: a mutation whose whitespace-collapsed text contains one of
    /// these substrings is answered with a GraphQL error and changes nothing.
    pub refuse: Vec<String>,
    /// Test hook: a query or mutation whose whitespace-collapsed text contains one of these substrings is answered with HTTP 500
    /// (what `curl -f` fails on, the left stage of the shell's `gql | jq`).
    pub fail_query_http: Vec<String>,
    /// Test hook: a query whose collapsed text contains one of these substrings is answered with HTTP 200 and
    /// `{"errors": [...], "data": null}` (a GraphQL error, what the shell's `jq` stage choked on).
    pub fail_query_errors: Vec<String>,
    /// Test hook: every `updateUser` mutation clears the user's avatar, as an
    /// upstream update that is not handed the avatar would.
    pub drop_avatar_on_update: bool,
    /// Test hook: a server that empties the name fields an `updateUser` does not name (LLDAP 0.6.3 keeps them).
    pub blank_omitted_on_update: bool,
}

impl State {
    pub fn empty() -> State {
        let mut s = State {
            next_group_id: 4,
            ..Default::default()
        };
        for (i, name) in BUILTIN_GROUPS.iter().enumerate() {
            s.groups.insert(
                (*name).to_owned(),
                GroupRow {
                    id: (i + 1) as i64,
                    attributes: BTreeMap::new(),
                },
            );
        }
        s
    }

    pub fn to_json(&self) -> Value {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let attrs = |m: &BTreeMap<String, Vec<String>>| {
            let mut map = serde_json::Map::new();
            for (k, v) in m {
                map.insert(k.clone(), json!(v));
            }
            Value::Object(map)
        };
        let mut users = serde_json::Map::new();
        for (id, u) in &self.users {
            users.insert(
                id.clone(),
                json!({
                    "email": u.email,
                    "displayName": u.display_name,
                    "firstName": u.first_name,
                    "lastName": u.last_name,
                    "avatar": u.avatar.as_ref().map(|b| b64(b)),
                    "attributes": attrs(&u.attributes),
                    "groups": u.groups,
                }),
            );
        }
        let mut groups = serde_json::Map::new();
        for (name, g) in &self.groups {
            groups.insert(
                name.clone(),
                json!({"id": g.id, "attributes": attrs(&g.attributes)}),
            );
        }
        let schema = |rows: &[SchemaAttr]| {
            Value::Array(
                rows.iter()
                    .map(|a| {
                        json!({
                            "name": a.name,
                            "attributeType": a.attribute_type,
                            "isList": a.is_list,
                            "isVisible": a.is_visible,
                            "isEditable": a.is_editable,
                            "isHardcoded": a.is_hardcoded,
                        })
                    })
                    .collect(),
            )
        };
        json!({
            "users": Value::Object(users),
            "groups": Value::Object(groups),
            "userSchema": schema(&self.user_schema),
            "groupSchema": schema(&self.group_schema),
            "nextGroupId": self.next_group_id,
        })
    }

    pub fn from_json(v: &Value) -> State {
        let mut s = State::empty();
        s.users.clear();
        s.groups.clear();
        s.next_group_id = v.get("nextGroupId").and_then(Value::as_i64).unwrap_or(4);
        if let Some(users) = v.get("users").and_then(Value::as_object) {
            for (id, u) in users {
                let get = |k: &str| u.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
                let avatar = u
                    .get("avatar")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok());
                let mut attributes = BTreeMap::new();
                if let Some(a) = u.get("attributes").and_then(Value::as_object) {
                    for (k, vals) in a {
                        attributes.insert(
                            k.clone(),
                            vals.as_array()
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|x| x.as_str().map(str::to_owned))
                                        .collect()
                                })
                                .unwrap_or_default(),
                        );
                    }
                }
                s.users.insert(
                    id.clone(),
                    UserRow {
                        email: get("email"),
                        display_name: get("displayName"),
                        first_name: get("firstName"),
                        last_name: get("lastName"),
                        avatar,
                        attributes,
                        groups: u
                            .get("groups")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    },
                );
            }
        }
        if let Some(groups) = v.get("groups").and_then(Value::as_object) {
            for (name, g) in groups {
                let mut attributes = BTreeMap::new();
                if let Some(a) = g.get("attributes").and_then(Value::as_object) {
                    for (k, vals) in a {
                        attributes.insert(
                            k.clone(),
                            vals.as_array()
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|x| x.as_str().map(str::to_owned))
                                        .collect()
                                })
                                .unwrap_or_default(),
                        );
                    }
                }
                s.groups.insert(
                    name.clone(),
                    GroupRow {
                        id: g.get("id").and_then(Value::as_i64).unwrap_or(0),
                        attributes,
                    },
                );
            }
        }
        let parse_schema = |key: &str| -> Vec<SchemaAttr> {
            v.get(key)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            Some(SchemaAttr {
                                name: x.get("name")?.as_str()?.to_owned(),
                                attribute_type: x
                                    .get("attributeType")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_owned(),
                                is_list: x.get("isList").and_then(Value::as_bool).unwrap_or(false),
                                is_visible: x
                                    .get("isVisible")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                                is_editable: x
                                    .get("isEditable")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                                is_hardcoded: x
                                    .get("isHardcoded")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        s.user_schema = parse_schema("userSchema");
        s.group_schema = parse_schema("groupSchema");
        s
    }
}

#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub body: Value,
}

pub struct Fake {
    pub addr: std::net::SocketAddr,
    state: Arc<Mutex<State>>,
    log: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Fake {
    pub fn start(state: State) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake");
        let addr = listener.local_addr().expect("local addr");
        let state = Arc::new(Mutex::new(state));
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (st, lg, sp) = (state.clone(), log.clone(), stop.clone());
        let handle = thread::spawn(move || serve(listener, st, lg, sp));
        Fake {
            addr,
            state,
            log,
            stop,
            handle: Some(handle),
        }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    /// A copy of the live state, to start another fake from it.
    #[allow(dead_code)]
    pub fn state(&self) -> State {
        self.state.lock().expect("lock").clone()
    }

    pub fn state_json(&self) -> Value {
        self.state.lock().expect("lock").to_json()
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.log.lock().expect("lock").clone()
    }

    /// The write (mutation) requests, in order, as canonical JSON lines.
    pub fn write_requests(&self) -> Vec<String> {
        self.requests()
            .iter()
            .filter(|r| is_write(&r.body))
            .map(|r| {
                let q = r.body.get("query").and_then(Value::as_str).unwrap_or("");
                let vars = r.body.get("variables").cloned().unwrap_or(Value::Null);
                format!("{}|{}", canonical_query(q), canon(&vars))
            })
            .collect()
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

use std::net::TcpStream;

fn serve(
    listener: TcpListener,
    state: Arc<Mutex<State>>,
    log: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
) {
    listener.set_nonblocking(true).ok();
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let (st, lg) = (state.clone(), log.clone());
                thread::spawn(move || handle_conn(stream, st, lg));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<State>>, log: Arc<Mutex<Vec<Recorded>>>) {
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let t = line.trim_end();
        if t.is_empty() {
            break;
        }
        if let Some(v) = t.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    log.lock().expect("lock").push(Recorded {
        method: method.clone(),
        path: path.clone(),
        body: value.clone(),
    });
    let (status, payload) = respond(&state, &method, &path, &value);
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

fn respond(state: &Arc<Mutex<State>>, method: &str, path: &str, body: &Value) -> (u16, Value) {
    if method == "GET" && path == "/health" {
        return (200, json!({}));
    }
    if method == "POST" && path == "/auth/simple/login" {
        let user = body.get("username").and_then(Value::as_str).unwrap_or("");
        let pass = body.get("password").and_then(Value::as_str).unwrap_or("");
        if user.is_empty() || pass.is_empty() {
            return (401, json!({"error": "bad credentials"}));
        }
        return (200, json!({"token": "fake-token"}));
    }
    if method == "POST" && path == "/api/graphql" {
        let mut st = state.lock().expect("lock");
        let compact = body
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if st
            .fail_query_http
            .iter()
            .any(|r| compact.contains(r.as_str()))
        {
            return (500, json!({"error": "the fake fails this query"}));
        }
        if !compact.contains("mutation")
            && st
                .fail_query_errors
                .iter()
                .any(|r| compact.contains(r.as_str()))
        {
            return (
                200,
                json!({"errors": [{"message": "the fake fails this query"}], "data": null}),
            );
        }
        return (200, graphql(&mut st, body));
    }
    (404, json!({"error": "not found"}))
}

fn is_write(body: &Value) -> bool {
    body.get("query")
        .and_then(Value::as_str)
        .is_some_and(|q| q.contains("mutation"))
}

/// Collapse whitespace runs in a query text so the shell's inline mutation
/// texts and the named-operation texts compare by their words.
fn canonical_query(q: &str) -> String {
    q.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn canon(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| format!("\"{k}\":{}", canon(&m[*k])))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(a) => {
            let inner: Vec<String> = a.iter().map(canon).collect();
            format!("[{}]", inner.join(","))
        }
        other => other.to_string(),
    }
}

fn data_of(v: Value) -> Value {
    json!({"data": v})
}

fn errors(msg: &str) -> Value {
    json!({"errors": [{"message": msg}]})
}

fn attr_rows(attrs: &BTreeMap<String, Vec<String>>) -> Value {
    Value::Array(
        attrs
            .iter()
            .map(|(name, values)| json!({"name": name, "value": values}))
            .collect(),
    )
}

fn schema_rows(rows: &[SchemaAttr], with_hardcoded: bool) -> Value {
    Value::Array(
        rows.iter()
            .map(|a| {
                if with_hardcoded {
                    json!({"name": a.name, "isHardcoded": a.is_hardcoded, "attributeType": a.attribute_type,
                           "isList": a.is_list, "isEditable": a.is_editable, "isVisible": a.is_visible})
                } else {
                    json!({"name": a.name})
                }
            })
            .collect(),
    )
}

fn set_fields(u: &mut UserRow, vars: &Value) {
    if let Some(s) = vars.get("email").and_then(Value::as_str) {
        u.email = s.to_owned();
    }
    if let Some(s) = vars.get("displayName").and_then(Value::as_str) {
        u.display_name = s.to_owned();
    }
    if let Some(s) = vars.get("firstName").and_then(Value::as_str) {
        u.first_name = s.to_owned();
    }
    if let Some(s) = vars.get("lastName").and_then(Value::as_str) {
        u.last_name = s.to_owned();
    }
    if let Some(s) = vars.get("avatar").and_then(Value::as_str) {
        if s.is_empty() {
            u.avatar = None;
        } else if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(s) {
            u.avatar = Some(bytes);
        }
    }
}

fn insert_attributes(
    target: &mut BTreeMap<String, Vec<String>>,
    schema: &[SchemaAttr],
    vars: &Value,
) -> Option<String> {
    let arr = vars.get("insertAttributes").and_then(Value::as_array)?;
    for item in arr {
        let name = item.get("name").and_then(Value::as_str)?;
        if !schema.iter().any(|a| a.name == name) {
            return Some(format!("attribute {name} is not in the schema"));
        }
        let values: Vec<String> = item
            .get("value")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        target.insert(name.to_owned(), values);
    }
    None
}

fn graphql(st: &mut State, body: &Value) -> Value {
    let q = body
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let vars = body.get("variables").cloned().unwrap_or(Value::Null);
    let compact: String = q.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.contains("mutation") && st.refuse.iter().any(|r| compact.contains(r.as_str())) {
        return errors("refused by the fake");
    }

    // ---- the shell's own queries (apply.sh)
    if compact == "{ users { id avatar } }" {
        let users: Vec<Value> = st
            .users
            .iter()
            .map(|(id, u)| {
                json!({
                    "id": id,
                    "avatar": u.avatar.as_ref().map(|b| base64::engine::general_purpose::STANDARD.encode(b)).unwrap_or_default(),
                })
            })
            .collect();
        return data_of(json!({"users": users}));
    }
    if compact.starts_with("{ schema { userSchema { attributes { name isHardcoded } }") {
        return data_of(json!({"schema": {
            "userSchema": {"attributes": schema_rows(&st.user_schema, true)},
            "groupSchema": {"attributes": schema_rows(&st.group_schema, true)},
        }}));
    }
    if compact == "{ users { id attributes { name value } } groups { id displayName attributes { name value } } }" {
        let users: Vec<Value> = st
            .users
            .iter()
            .map(|(id, u)| json!({"id": id, "attributes": attr_rows(&u.attributes)}))
            .collect();
        let groups: Vec<Value> = st
            .groups
            .iter()
            .map(|(name, g)| json!({"id": g.id, "displayName": name, "attributes": attr_rows(&g.attributes)}))
            .collect();
        return data_of(json!({"users": users, "groups": groups}));
    }
    if compact.contains("users { id email displayName firstName lastName avatar groups { displayName } attributes { name value } }") {
        let users: Vec<Value> = st
            .users
            .iter()
            .map(|(id, u)| {
                json!({
                    "id": id,
                    "email": u.email,
                    "displayName": u.display_name,
                    "firstName": u.first_name,
                    "lastName": u.last_name,
                    "avatar": u.avatar.as_ref().map(|b| base64::engine::general_purpose::STANDARD.encode(b)).unwrap_or_default(),
                    "groups": u.groups.iter().map(|g| json!({"displayName": g})).collect::<Vec<_>>(),
                    "attributes": attr_rows(&u.attributes),
                })
            })
            .collect();
        let groups: Vec<Value> = st
            .groups
            .iter()
            .map(|(name, g)| json!({"displayName": name, "attributes": attr_rows(&g.attributes)}))
            .collect();
        return data_of(json!({
            "users": users,
            "groups": groups,
            "schema": {
                "userSchema": {"attributes": schema_rows(&st.user_schema, true)},
                "groupSchema": {"attributes": schema_rows(&st.group_schema, true)},
            },
        }));
    }
    // ---- prune mutations (inline texts of apply.sh)
    if q.contains("deleteUserAttribute") {
        if let Some(name) = quoted(&q) {
            if st.user_schema.iter().any(|a| a.name == name) {
                st.user_schema.retain(|a| a.name != name);
                for u in st.users.values_mut() {
                    u.attributes.remove(&name);
                }
                return data_of(json!({"deleteUserAttribute": {"ok": true}}));
            }
            return errors("no such attribute");
        }
    }
    if q.contains("deleteGroupAttribute") {
        if let Some(name) = quoted(&q) {
            if st.group_schema.iter().any(|a| a.name == name) {
                st.group_schema.retain(|a| a.name != name);
                for g in st.groups.values_mut() {
                    g.attributes.remove(&name);
                }
                return data_of(json!({"deleteGroupAttribute": {"ok": true}}));
            }
            return errors("no such attribute");
        }
    }
    if q.contains("updateUser(user: {id:") && q.contains("removeAttributes") {
        let id = quoted(&q).unwrap_or_default();
        let names = all_quoted(&q);
        if let Some(u) = st.users.get_mut(&id) {
            for n in names.iter().skip(1) {
                u.attributes.remove(n);
            }
            return data_of(json!({"updateUser": {"ok": true}}));
        }
        return errors("no such user");
    }
    if q.contains("updateGroup(group: {id:") && q.contains("removeAttributes") {
        let gid: i64 = q
            .split("id:")
            .nth(1)
            .and_then(|s| {
                s.trim_start()
                    .split(|c: char| !c.is_ascii_digit() && c != '-')
                    .next()
            })
            .and_then(|s| s.parse().ok())
            .unwrap_or(-1);
        let names = all_quoted(&q);
        let gname = st
            .groups
            .iter()
            .find(|(_, g)| g.id == gid)
            .map(|(n, _)| n.clone());
        if let Some(name) = gname {
            if let Some(g) = st.groups.get_mut(&name) {
                for n in &names {
                    g.attributes.remove(n);
                }
                return data_of(json!({"updateGroup": {"ok": true}}));
            }
        }
        return errors("no such group");
    }

    // ---- the upstream bootstrap.sh queries and mutations
    if compact.contains("GetGroupList") || compact == "query GetGroupList {groups {id displayName}}"
    {
        let groups: Vec<Value> = st
            .groups
            .iter()
            .map(|(name, g)| json!({"id": g.id, "displayName": name}))
            .collect();
        return data_of(json!({"groups": groups}));
    }
    if compact.contains("ListUsersQuery") {
        let users: Vec<Value> = st
            .users
            .iter()
            .map(|(id, u)| json!({"id": id, "email": u.email, "displayName": u.display_name, "firstName": u.first_name, "lastName": u.last_name, "creationDate": "2026-01-01T00:00:00Z"}))
            .collect();
        return data_of(json!({"users": users}));
    }
    if compact.contains("GetUserDetails") {
        let id = vars.get("id").and_then(Value::as_str).unwrap_or("");
        return match st.users.get(id) {
            Some(u) => data_of(json!({"user": {
                "id": id,
                "email": u.email,
                "displayName": u.display_name,
                "firstName": u.first_name,
                "lastName": u.last_name,
                "creationDate": "2026-01-01T00:00:00Z",
                "uuid": "00000000-0000-0000-0000-000000000000",
                "groups": u.groups.iter().map(|g| json!({"id": st.groups.get(g).map(|x| x.id).unwrap_or(0), "displayName": g})).collect::<Vec<_>>(),
                "attributes": attr_rows(&u.attributes),
            }})),
            None => data_of(json!({"user": null})),
        };
    }
    if compact.contains("GetGroupAttributesSchema") {
        return data_of(
            json!({"schema": {"groupSchema": {"attributes": schema_rows(&st.group_schema, false)}}}),
        );
    }
    if compact.contains("GetUserAttributesSchema") {
        return data_of(
            json!({"schema": {"userSchema": {"attributes": schema_rows(&st.user_schema, false)}}}),
        );
    }
    if q.contains("mutation CreateGroup(") {
        let name = vars
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if st.groups.contains_key(&name) {
            return errors("group already exists");
        }
        let id = st.next_group_id;
        st.next_group_id += 1;
        st.groups.insert(
            name.clone(),
            GroupRow {
                id,
                attributes: BTreeMap::new(),
            },
        );
        return data_of(json!({"createGroup": {"id": id, "displayName": name}}));
    }
    if q.contains("mutation CreateUser(") {
        let user = vars.get("user").cloned().unwrap_or(Value::Null);
        let id = user
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if id.is_empty() || st.users.contains_key(&id) {
            return errors("user already exists");
        }
        let mut u = UserRow::default();
        set_fields(&mut u, &user);
        st.users.insert(id.clone(), u);
        return data_of(json!({"createUser": {"id": id, "creationDate": "2026-01-01T00:00:00Z"}}));
    }
    if q.contains("mutation UpdateUser(") {
        let user = vars.get("user").cloned().unwrap_or(Value::Null);
        let id = user
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !st.users.contains_key(&id) {
            return errors("no such user");
        }
        // atomic: an undeclared attribute rejects the whole mutation
        let mut probe = st.users.get(&id).expect("present").attributes.clone();
        if let Some(e) = insert_attributes(&mut probe, &st.user_schema.clone(), &user) {
            return errors(&e);
        }
        let drop_avatar = st.drop_avatar_on_update;
        let blank_omitted = st.blank_omitted_on_update;
        let u = st.users.get_mut(&id).expect("present");
        if blank_omitted {
            for (field, value) in [
                ("displayName", &mut u.display_name),
                ("firstName", &mut u.first_name),
                ("lastName", &mut u.last_name),
            ] {
                if user.get(field).is_none() {
                    value.clear();
                }
            }
        }
        set_fields(u, &user);
        if drop_avatar {
            u.avatar = None;
        }
        if let Some(arr) = user.get("insertAttributes").and_then(Value::as_array) {
            for item in arr {
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let values: Vec<String> = item
                    .get("value")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                u.attributes.insert(name, values);
            }
        }
        return data_of(json!({"updateUser": {"ok": true}}));
    }
    if q.contains("mutation UpdateGroup(") {
        let group = vars.get("group").cloned().unwrap_or(Value::Null);
        let gid = group.get("id").and_then(Value::as_i64).unwrap_or(-1);
        let gname = st
            .groups
            .iter()
            .find(|(_, g)| g.id == gid)
            .map(|(n, _)| n.clone());
        let Some(name) = gname else {
            return errors("no such group");
        };
        let schema = st.group_schema.clone();
        {
            let g = st.groups.get(&name).expect("present");
            let mut probe = g.attributes.clone();
            if let Some(e) = insert_attributes(&mut probe, &schema, &group) {
                return errors(&e);
            }
        }
        let g = st.groups.get_mut(&name).expect("present");
        if let Some(arr) = group.get("insertAttributes").and_then(Value::as_array) {
            for item in arr {
                let aname = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let values: Vec<String> = item
                    .get("value")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                g.attributes.insert(aname, values);
            }
        }
        return data_of(json!({"updateGroup": {"ok": true}}));
    }
    if q.contains("addUserAttribute") {
        return add_schema_attr(&mut st.user_schema, &vars, "addUserAttribute");
    }
    if q.contains("addGroupAttribute") {
        return add_schema_attr(&mut st.group_schema, &vars, "addGroupAttribute");
    }
    if q.contains("mutation AddUserToGroup") {
        let uid = vars
            .get("user")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let gid = vars.get("group").and_then(Value::as_i64).unwrap_or(-1);
        let gname = st
            .groups
            .iter()
            .find(|(_, g)| g.id == gid)
            .map(|(n, _)| n.clone());
        let Some(gname) = gname else {
            return errors("no such group");
        };
        let Some(u) = st.users.get_mut(&uid) else {
            return errors("no such user");
        };
        if !u.groups.contains(&gname) {
            u.groups.push(gname);
        }
        return data_of(json!({"addUserToGroup": {"ok": true}}));
    }
    if q.contains("mutation RemoveUserFromGroup") {
        let uid = vars
            .get("user")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let gid = vars.get("group").and_then(Value::as_i64).unwrap_or(-1);
        let gname = st
            .groups
            .iter()
            .find(|(_, g)| g.id == gid)
            .map(|(n, _)| n.clone());
        if let (Some(gname), Some(u)) = (gname, st.users.get_mut(&uid)) {
            u.groups.retain(|g| g != &gname);
        }
        return data_of(json!({"removeUserFromGroup": {"ok": true}}));
    }
    if q.contains("mutation DeleteGroupQuery") || q.contains("mutation DeleteUserQuery") {
        return errors("cleanup is off");
    }
    errors(&format!(
        "unhandled query: {}",
        q.chars().take(80).collect::<String>()
    ))
}

fn add_schema_attr(schema: &mut Vec<SchemaAttr>, vars: &Value, field: &str) -> Value {
    let name = vars
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if name.is_empty() || schema.iter().any(|a| a.name == name) {
        return errors("attribute already exists");
    }
    let flag = |k: &str| vars.get(k).and_then(Value::as_bool).unwrap_or(false);
    schema.push(SchemaAttr {
        name,
        attribute_type: vars
            .get("attributeType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        is_list: flag("isList"),
        is_visible: flag("isVisible"),
        is_editable: flag("isEditable"),
        is_hardcoded: false,
    });
    data_of(json!({field: {"ok": true}}))
}

fn quoted(q: &str) -> Option<String> {
    all_quoted(q).into_iter().next()
}

fn all_quoted(q: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = q;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        match after.find('"') {
            Some(end) => {
                out.push(after[..end].to_owned());
                rest = &after[end + 1..];
            }
            None => break,
        }
    }
    out
}

/// Dump the state of a fake as JSON. Used by the `fake-server` example:
/// after the program under test exits it prints this on stdout behind a
/// marker line, and the proof harness saves it as the end state, and a
/// follow-up run starts from it.
pub fn dump_state(fake: &Fake) {
    println!("=== state ===");
    println!(
        "{}",
        serde_json::to_string_pretty(&fake.state_json()).expect("state json")
    );
    let _ = std::io::stdout().flush();
}

/// Write the state of a fake as a JSON file (the start file of the next fake).
pub fn write_state(fake: &Fake, path: &std::path::Path) -> std::io::Result<()> {
    std::fs::write(path, serde_json::to_string_pretty(&fake.state_json())?)
}

pub fn read_state(path: &std::path::Path) -> Result<State, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    Ok(State::from_json(&v))
}
