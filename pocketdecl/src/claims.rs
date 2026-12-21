//! The claims planner: `apply.sh`'s `claims_program` as a pure function.
//! For each declared `(username, value)`, preserving JSON key order: a
//! missing user is a problem, an already-matching claim emits nothing, and
//! otherwise the user's whole claim set is rewritten with every other claim
//! kept exactly and the declared key set. Claim values are never printed.

use serde_json::{json, Value};

use crate::declared::ClaimsDeclaration;
use crate::state::LiveState;

#[derive(Debug, Clone, PartialEq)]
pub enum ClaimOp {
    Problem {
        user: String,
        msg: String,
    },
    Set {
        user: String,
        id: String,
        body: Value,
    },
}

impl ClaimOp {
    pub fn is_problem(&self) -> bool {
        matches!(self, ClaimOp::Problem { .. })
    }
}

pub fn plan_claims(declc: &ClaimsDeclaration, live: &LiveState) -> Vec<ClaimOp> {
    let mut ops = Vec::new();
    for (username, want) in &declc.users {
        let u = live
            .users
            .iter()
            .find(|u| u.get("username").and_then(Value::as_str) == Some(username.as_str()));
        let Some(u) = u else {
            ops.push(ClaimOp::Problem {
                user: username.clone(),
                msg: "is not a Pocket ID user (declared in LLDAP and synced?)".to_owned(),
            });
            continue;
        };
        let cc: Vec<Value> = u
            .get("customClaims")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let already = cc.iter().any(|c| {
            c.get("key").and_then(Value::as_str) == Some(declc.claim.as_str())
                && c.get("value").and_then(Value::as_str) == Some(want.as_str())
        });
        if already {
            continue;
        }
        let mut body: Vec<Value> = cc
            .iter()
            .filter(|c| c.get("key").and_then(Value::as_str) != Some(declc.claim.as_str()))
            .map(|c| {
                json!({
                    "key": c.get("key").cloned().unwrap_or(Value::Null),
                    "value": c.get("value").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        body.push(json!({"key": declc.claim, "value": want}));
        let id = u.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
        ops.push(ClaimOp::Set {
            user: username.clone(),
            id,
            body: Value::Array(body),
        });
    }
    ops
}
