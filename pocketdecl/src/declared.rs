//! The declaration: `oidc-clients.json` and `user-claims.json` in
//! `DECLARED_DIR`, read and strictly checked before any server contact,
//! exactly as the shell checked them (plus the unknown-key refusal, so a
//! typo or an accidentally declared secret or logo fails closed).

use std::path::Path;

use serde_json::Value;

pub struct Declaration {
    /// The `clients` array values, in declaration order.
    pub clients: Vec<Value>,
    /// The `absent` array values, in declaration order.
    pub absent: Vec<Value>,
    /// The `localUsers` array values.
    pub local_users: Vec<Value>,
}

pub struct ClaimsDeclaration {
    /// The claim key, e.g. `mailbox`.
    pub claim: String,
    /// `(username, value)` pairs in JSON key order (`preserve_order`).
    pub users: Vec<(String, String)>,
}

const CLIENT_KEYS: [&str; 16] = [
    "id",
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
    "federatedIdentities",
    "allowedUserGroups",
];

const ABSENT_KEYS: [&str; 2] = ["id", "name"];

const CLIENTS_MSG: &str =
    "oidc-clients.json must be an object with the arrays clients, absent and localUsers";
const CLAIMS_MSG: &str = "user-claims.json must be {claim, users: {username: non-empty value}}";

/// Load and validate both files. Every failure the shell rejected with exit 2
/// is an `Err` carrying the message; the caller exits 2.
pub fn load(dir: &Path) -> Result<(Declaration, ClaimsDeclaration), String> {
    let decl = load_clients(dir)?;
    let declc = load_claims(dir)?;
    Ok((decl, declc))
}

fn read_json(path: &Path, msg: &str) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|_| msg.to_owned())?;
    serde_json::from_str(&text).map_err(|_| msg.to_owned())
}

fn load_clients(dir: &Path) -> Result<Declaration, String> {
    let v = read_json(&dir.join("oidc-clients.json"), CLIENTS_MSG)?;
    let obj = v.as_object().ok_or(CLIENTS_MSG)?;
    let get_array = |k: &str| -> Result<Vec<Value>, String> {
        obj.get(k)
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| CLIENTS_MSG.to_owned())
    };
    let clients = get_array("clients")?;
    for c in &clients {
        check_client(c)?;
    }
    let absent = get_array("absent")?;
    let local_users = get_array("localUsers")?;
    for c in &clients {
        let o = c
            .as_object()
            .ok_or_else(|| "oidc-clients.json: each client must be a JSON object".to_owned())?;
        for k in o.keys() {
            if !CLIENT_KEYS.contains(&k.as_str()) {
                return Err(format!("oidc-clients.json: unknown key {k} on a client"));
            }
        }
    }
    for a in &absent {
        let o = a.as_object().ok_or_else(|| {
            "oidc-clients.json: each absent entry must be a JSON object".to_owned()
        })?;
        for k in o.keys() {
            if !ABSENT_KEYS.contains(&k.as_str()) {
                return Err(format!(
                    "oidc-clients.json: unknown key {k} on an absent entry"
                ));
            }
            if !o[k].is_string() {
                return Err(format!(
                    "oidc-clients.json: {k} of an absent entry must be a string"
                ));
            }
        }
    }
    Ok(Declaration {
        clients,
        absent,
        local_users,
    })
}

/// The id and the name, and everything that says who may sign in: a restricted client names its groups
/// (`[]` is none), and groups are named only for a restricted client.
fn check_client(client: &Value) -> Result<(), String> {
    let Some(o) = client.as_object() else {
        return Ok(()); // refused below with its own message
    };
    let text = |k: &str| o.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
    let (Some(id), Some(_)) = (text("id"), text("name")) else {
        return Err("oidc-clients.json: each client needs an id and a name".to_owned());
    };
    let refuse = |what: &str| Err(format!("oidc-clients.json: client {id} {what}"));
    let restricted = match o.get("isGroupRestricted") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return refuse("has an isGroupRestricted that is not true or false"),
    };
    match o.get("allowedUserGroups") {
        None if restricted => {
            refuse("is restricted and does not name allowedUserGroups ([] for no group)")
        }
        None => Ok(()),
        Some(Value::Array(groups)) if groups.iter().all(Value::is_string) => {
            if restricted || groups.is_empty() {
                Ok(())
            } else {
                refuse("names allowedUserGroups without isGroupRestricted true")
            }
        }
        Some(_) => refuse("has allowedUserGroups that are not a list of group names"),
    }
}

fn load_claims(dir: &Path) -> Result<ClaimsDeclaration, String> {
    let v = read_json(&dir.join("user-claims.json"), CLAIMS_MSG)?;
    let obj = v.as_object().ok_or(CLAIMS_MSG)?;
    let claim = obj
        .get("claim")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CLAIMS_MSG)?;
    let users_obj = obj
        .get("users")
        .and_then(Value::as_object)
        .ok_or(CLAIMS_MSG)?;
    let mut users = Vec::with_capacity(users_obj.len());
    for (k, val) in users_obj {
        let s = val.as_str().filter(|s| !s.is_empty()).ok_or(CLAIMS_MSG)?;
        users.push((k.clone(), s.to_owned()));
    }
    Ok(ClaimsDeclaration {
        claim: claim.to_owned(),
        users,
    })
}
