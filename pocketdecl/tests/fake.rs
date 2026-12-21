//! A fake Pocket ID for the tests and the byte-equal proof: an HTTP server
//! on 127.0.0.1:0 with an in-memory model, answering the endpoints the
//! shell program used, recording every request in order.
//!
//! The model: clients (the declared fields, `clientType`, `hasLogo` /
//! `hasDarkLogo`, `credentials.{secrets,federatedIdentities}`,
//! `allowedUserGroups`), groups (`id`, `name`, `ldapId`), users (`id`,
//! `username`, `ldapId`, `customClaims`).
//!
//! Started from a state file (the JSON dump this module writes), so the
//! old program and the new one can run against two fakes started from the
//! same state, and their final states and write requests compared.
//!
//! Test hooks: a path whose `METHOD path` contains one of `fail_http`
//! substrings is answered with HTTP 500 and changes nothing; an update to
//! a client whose id is in `flip_logo_on_update` flips its `hasLogo`
//! (true -> false) — and likewise `flip_secret_on_update` — as a server
//! that loses the logo or the secret list on update would.
//!
//! Routing (path without query): `GET /healthz`; paginated
//! `GET /api/oidc/clients` / `/api/user-groups` / `/api/users` (limit and
//! page query, `pagination.totalPages`); `GET /api/oidc/clients/{id}`;
//! `POST /api/oidc/clients`; `PUT`/`DELETE /api/oidc/clients/{id}`;
//! `PUT /api/oidc/clients/{id}/allowed-user-groups`;
//! `PUT /api/custom-claims/user/{id}`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

#[derive(Clone, Default)]
pub struct ClientRow {
    pub fields: Value,
    pub client_type: String,
    pub has_logo: bool,
    pub has_dark_logo: bool,
    pub secrets: Vec<Value>,
    pub federated: Vec<Value>,
    pub allowed_groups: Vec<Value>,
}

#[derive(Clone)]
pub struct GroupRow {
    pub id: Value,
    pub name: String,
    pub ldap_id: Option<String>,
}

#[derive(Clone, Default)]
pub struct UserRow {
    pub id: String,
    pub username: String,
    pub ldap_id: Option<String>,
    pub first_name: String,
    pub custom_claims: Vec<Value>,
}

#[derive(Clone, Default)]
pub struct State {
    pub clients: BTreeMap<String, ClientRow>,
    pub groups: Vec<GroupRow>,
    pub users: Vec<UserRow>,
    pub fail_http: Vec<String>,
    /// Test hook: a GET whose path (without the query) equals the first part is answered with the second.
    pub answer: Vec<(String, Value)>,
    pub flip_logo_on_update: Vec<String>,
    pub flip_secret_on_update: Vec<String>,
    pub page_size: usize,
}

impl State {
    pub fn empty() -> State {
        State {
            page_size: 100,
            ..Default::default()
        }
    }

    pub fn client_detail(&self, id: &str) -> Option<Value> {
        let c = self.clients.get(id)?;
        let mut o = match c.fields.as_object() {
            Some(o) => o.clone(),
            None => serde_json::Map::new(),
        };
        o.insert("id".to_owned(), json!(id));
        fill_fields(&mut o);
        if !o.contains_key("clientType") {
            o.insert(
                "clientType".to_owned(),
                if c.client_type.is_empty() {
                    json!("standard")
                } else {
                    json!(c.client_type)
                },
            );
        }
        o.insert("hasLogo".to_owned(), json!(c.has_logo));
        o.insert("hasDarkLogo".to_owned(), json!(c.has_dark_logo));
        o.insert(
            "credentials".to_owned(),
            json!({"secrets": c.secrets, "federatedIdentities": c.federated}),
        );
        o.insert(
            "allowedUserGroups".to_owned(),
            Value::Array(c.allowed_groups.clone()),
        );
        Some(Value::Object(o))
    }

    pub fn client_list_item(&self, id: &str) -> Option<Value> {
        let c = self.clients.get(id)?;
        let mut o = match c.fields.as_object() {
            Some(o) => o.clone(),
            None => serde_json::Map::new(),
        };
        o.insert("id".to_owned(), json!(id));
        fill_fields(&mut o);
        if !o.contains_key("clientType") {
            o.insert(
                "clientType".to_owned(),
                if c.client_type.is_empty() {
                    json!("standard")
                } else {
                    json!(c.client_type)
                },
            );
        }
        o.insert("hasLogo".to_owned(), json!(c.has_logo));
        o.insert("hasDarkLogo".to_owned(), json!(c.has_dark_logo));
        o.insert(
            "credentials".to_owned(),
            json!({"secrets": c.secrets, "federatedIdentities": c.federated}),
        );
        o.insert(
            "allowedUserGroups".to_owned(),
            Value::Array(c.allowed_groups.clone()),
        );
        Some(Value::Object(o))
    }

    pub fn group_json(g: &GroupRow) -> Value {
        let mut o = json!({"id": g.id, "name": g.name});
        if let Some(l) = &g.ldap_id {
            o["ldapId"] = json!(l);
        }
        o
    }

    pub fn user_json(u: &UserRow) -> Value {
        let mut o = json!({
            "id": u.id,
            "username": u.username,
            "firstName": u.first_name,
            "customClaims": u.custom_claims,
        });
        if let Some(l) = &u.ldap_id {
            o["ldapId"] = json!(l);
        }
        o
    }

    pub fn to_json(&self) -> Value {
        let mut clients = serde_json::Map::new();
        for (id, c) in &self.clients {
            let mut row = c.fields.clone();
            if let Some(o) = row.as_object_mut() {
                o.insert("clientType".to_owned(), json!(c.client_type));
                o.insert("hasLogo".to_owned(), json!(c.has_logo));
                o.insert("hasDarkLogo".to_owned(), json!(c.has_dark_logo));
                o.insert("secrets".to_owned(), json!(c.secrets));
                o.insert("federatedIdentities".to_owned(), json!(c.federated));
                o.insert("allowedUserGroups".to_owned(), json!(c.allowed_groups));
            }
            clients.insert(id.clone(), row);
        }
        json!({
            "clients": Value::Object(clients),
            "groups": self.groups.iter().map(Self::group_json).collect::<Vec<_>>(),
            "users": self.users.iter().map(Self::user_json).collect::<Vec<_>>(),
            "pageSize": self.page_size,
            "failHttp": self.fail_http,
            "flipLogoOnUpdate": self.flip_logo_on_update,
            "flipSecretOnUpdate": self.flip_secret_on_update,
        })
    }

    pub fn from_json(v: &Value) -> State {
        let mut s = State {
            page_size: v.get("pageSize").and_then(Value::as_u64).unwrap_or(100) as usize,
            ..Default::default()
        };
        if let Some(clients) = v.get("clients").and_then(Value::as_object) {
            for (id, c) in clients {
                let get = |k: &str| c.get(k).cloned().unwrap_or(Value::Null);
                s.clients.insert(
                    id.clone(),
                    ClientRow {
                        fields: c.clone(),
                        client_type: get("clientType").as_str().unwrap_or("").to_owned(),
                        has_logo: get("hasLogo").as_bool().unwrap_or(false),
                        has_dark_logo: get("hasDarkLogo").as_bool().unwrap_or(false),
                        secrets: get("secrets").as_array().cloned().unwrap_or_default(),
                        federated: get("federatedIdentities")
                            .as_array()
                            .cloned()
                            .unwrap_or_default(),
                        allowed_groups: get("allowedUserGroups")
                            .as_array()
                            .cloned()
                            .unwrap_or_default(),
                    },
                );
            }
        }
        if let Some(groups) = v.get("groups").and_then(Value::as_array) {
            for g in groups {
                s.groups.push(GroupRow {
                    id: g.get("id").cloned().unwrap_or(Value::Null),
                    name: g
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    ldap_id: g
                        .get("ldapId")
                        .and_then(Value::as_str)
                        .filter(|x| !x.is_empty())
                        .map(str::to_owned),
                });
            }
        }
        let strings = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        s.fail_http = strings("failHttp");
        s.flip_logo_on_update = strings("flipLogoOnUpdate");
        s.flip_secret_on_update = strings("flipSecretOnUpdate");
        if let Some(users) = v.get("users").and_then(Value::as_array) {
            for u in users {
                s.users.push(UserRow {
                    id: u.get("id").and_then(Value::as_str).unwrap_or("").to_owned(),
                    username: u
                        .get("username")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    ldap_id: u
                        .get("ldapId")
                        .and_then(Value::as_str)
                        .filter(|x| !x.is_empty())
                        .map(str::to_owned),
                    first_name: u
                        .get("firstName")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    custom_claims: u
                        .get("customClaims")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default(),
                });
            }
        }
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

    pub fn state_json(&self) -> Value {
        self.state.lock().expect("lock").to_json()
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.log.lock().expect("lock").clone()
    }

    /// The write requests, in order, as `METHOD path|canonical-body` lines.
    pub fn write_requests(&self) -> Vec<String> {
        self.requests()
            .iter()
            .filter(|r| r.method != "GET")
            .map(|r| format!("{} {}|{}", r.method, path_only(&r.path), canon(&r.body)))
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

fn path_only(p: &str) -> String {
    p.split('?').next().unwrap_or(p).to_owned()
}

pub fn canon(v: &Value) -> String {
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
    let value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    log.lock().expect("lock").push(Recorded {
        method: method.clone(),
        path: path.clone(),
        body: value.clone(),
    });
    let (status, payload) = respond(&state, &method, &path, &value);
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let reason = if status == 200 {
        "OK"
    } else if status == 201 {
        "Created"
    } else if status == 204 {
        "No Content"
    } else if status == 404 {
        "Not Found"
    } else if status == 500 {
        "Internal Server Error"
    } else {
        "OK"
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

/// Pocket ID 2.19.3 answers every field of a client, set or not.
fn fill_fields(client: &mut serde_json::Map<String, Value>) {
    for (key, value) in [
        ("description", json!("")),
        ("launchURL", json!(null)),
        ("callbackURLs", json!([])),
        ("logoutCallbackURLs", json!([])),
        ("isPublic", json!(false)),
        ("pkceEnabled", json!(false)),
        ("requiresReauthentication", json!(false)),
        ("requiresPushedAuthorizationRequests", json!(false)),
        ("skipConsent", json!(false)),
        ("isGroupRestricted", json!(false)),
        ("accessTokenDurationMinutes", json!(60)),
        ("refreshTokenDurationMinutes", json!(43200)),
    ] {
        // Go reads a null into a bool, a number or a list as its zero value.
        let slot = client.entry(key.to_owned()).or_insert(Value::Null);
        if slot.is_null() {
            *slot = value;
        }
    }
}

fn query_param(path: &str, key: &str) -> Option<String> {
    let q = path.split_once('?')?.1;
    for part in q.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == key {
                return Some(v.to_owned());
            }
        }
    }
    None
}

fn paginate(items: Vec<Value>, path: &str, page_size: usize) -> Value {
    let page: usize = query_param(path, "pagination%5Bpage%5D")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let limit: usize = query_param(path, "pagination%5Blimit%5D")
        .and_then(|v| v.parse().ok())
        .unwrap_or(page_size.max(1));
    let effective = if page_size > 0 { page_size } else { limit };
    let total = items.len();
    let total_pages = if total == 0 {
        1
    } else {
        total.div_ceil(effective)
    };
    let start = (page.saturating_sub(1)) * effective;
    let slice: Vec<Value> = if start >= total {
        Vec::new()
    } else {
        items[start..(start + effective).min(total)].to_vec()
    };
    json!({
        "data": slice,
        "pagination": {"currentPage": page, "itemsPerPage": effective, "totalItems": total, "totalPages": total_pages},
    })
}

fn respond(state: &Arc<Mutex<State>>, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let bare = path_only(path);
    if method == "GET" {
        let st = state.lock().expect("lock");
        if let Some((_, payload)) = st.answer.iter().find(|(p, _)| *p == bare) {
            return (200, payload.clone());
        }
    }
    if method == "GET" && bare == "/healthz" {
        return (200, json!({}));
    }
    let mut st = state.lock().expect("lock");
    let key = format!("{method} {bare}");
    if st.fail_http.iter().any(|r| key.contains(r.as_str())) {
        return (500, json!({"error": "the fake fails this request"}));
    }
    if method == "GET" && bare == "/api/oidc/clients" {
        let items: Vec<Value> = st
            .clients
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|id| st.client_list_item(&id))
            .collect();
        return (200, paginate(items, path, st.page_size));
    }
    if method == "GET" && bare == "/api/user-groups" {
        let items: Vec<Value> = st.groups.iter().map(State::group_json).collect();
        return (200, paginate(items, path, st.page_size));
    }
    if method == "GET" && bare == "/api/users" {
        let items: Vec<Value> = st.users.iter().map(State::user_json).collect();
        return (200, paginate(items, path, st.page_size));
    }
    if method == "POST" && bare == "/api/oidc/clients" {
        let id = body
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if id.is_empty() || st.clients.contains_key(&id) {
            return (409, json!({"error": "client exists"}));
        }
        let mut fields = body.as_object().cloned().unwrap_or_default();
        fields.remove("credentials");
        let fed = body
            .get("credentials")
            .and_then(|c| c.get("federatedIdentities"))
            .cloned()
            .unwrap_or_else(|| json!([]));
        st.clients.insert(
            id.clone(),
            ClientRow {
                fields: Value::Object(fields),
                client_type: "standard".to_owned(),
                has_logo: false,
                has_dark_logo: false,
                secrets: Vec::new(),
                federated: fed.as_array().cloned().unwrap_or_default(),
                allowed_groups: Vec::new(),
            },
        );
        return (201, st.client_detail(&id).unwrap_or(Value::Null));
    }
    if let Some(id) = bare.strip_prefix("/api/oidc/clients/") {
        if let Some(cid) = id.strip_suffix("/allowed-user-groups") {
            if method == "PUT" {
                let ids = body
                    .get("userGroupIds")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                match st.clients.get_mut(cid) {
                    Some(c) => {
                        c.allowed_groups = ids.iter().map(|g| json!({"id": g.clone()})).collect();
                        return (200, json!({}));
                    }
                    None => return (404, json!({"error": "no such client"})),
                }
            }
            return (405, json!({"error": "method not allowed"}));
        }
        match method {
            "GET" => match st.client_detail(id) {
                Some(d) => return (200, d),
                None => return (404, json!({"error": "no such client"})),
            },
            "PUT" => {
                let flip_logo = st.flip_logo_on_update.iter().any(|x| x == id);
                let flip_secret = st.flip_secret_on_update.iter().any(|x| x == id);
                match st.clients.get_mut(id) {
                    Some(c) => {
                        let mut fields = body.as_object().cloned().unwrap_or_default();
                        fields.remove("credentials");
                        fields.remove("id");
                        c.fields = Value::Object(fields);
                        if let Some(fed) = body
                            .get("credentials")
                            .and_then(|cc| cc.get("federatedIdentities"))
                            .and_then(Value::as_array)
                        {
                            c.federated = fed.clone();
                        }
                        if flip_logo {
                            c.has_logo = false;
                        }
                        if flip_secret {
                            c.secrets = vec![json!("changed-secret")];
                        }
                        return (200, st.client_detail(id).unwrap_or(Value::Null));
                    }
                    None => return (404, json!({"error": "no such client"})),
                }
            }
            "DELETE" => {
                if st.clients.remove(id).is_some() {
                    return (200, json!({}));
                }
                return (404, json!({"error": "no such client"}));
            }
            _ => return (405, json!({"error": "method not allowed"})),
        }
    }
    if method == "PUT" {
        if let Some(uid) = bare.strip_prefix("/api/custom-claims/user/") {
            let claims = body.as_array().cloned().unwrap_or_default();
            for u in st.users.iter_mut() {
                if u.id == uid {
                    u.custom_claims = claims;
                    return (200, json!({}));
                }
            }
            return (404, json!({"error": "no such user"}));
        }
    }
    (404, json!({"error": "not found"}))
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
