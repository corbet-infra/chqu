//! Post-apply verify findings and the sorted-unique `DRIFT:` detection,
//! in the shell's exact order: claim findings, client findings, guard
//! diffs; then drift lines sorted unique.

use std::collections::{BTreeMap, BTreeSet};

use driftreport::{Action, Drift};
use serde_json::Value;

use crate::claims::{plan_claims, ClaimOp};
use crate::declared::{ClaimsDeclaration, Declaration};
use crate::plan::{guard_snapshot, plan_clients};
use crate::state::LiveState;

fn interp(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "null".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// The verify APPLY findings (without guard diffs, which need the
/// before snapshot): claims first, then non-problem client lines.
pub fn verify_findings(
    decl: &Declaration,
    declc: &ClaimsDeclaration,
    live: &LiveState,
    guard_before: &BTreeMap<String, Value>,
) -> Vec<String> {
    let mut findings: Vec<String> = Vec::new();
    for op in plan_claims(declc, live) {
        match &op {
            ClaimOp::Problem { user, msg } => findings.push(format!("APPLY: user {user} {msg}")),
            ClaimOp::Set { user, .. } => findings.push(format!(
                "APPLY: user {user} still differs after the apply: the claim"
            )),
        }
    }
    for op in plan_clients(decl, live) {
        if op.is_problem() {
            continue;
        }
        let fields = op.fields();
        let suffix = if fields.is_empty() {
            String::new()
        } else {
            format!(" {}", fields.join(", "))
        };
        findings.push(format!(
            "APPLY: client {} ({}) still differs after the apply: {}{suffix}",
            op.name(),
            op.id(),
            op.op_name()
        ));
    }
    let guard_after = guard_snapshot(decl, live);
    for (id, before) in guard_before {
        if guard_after.get(id) != Some(before) {
            findings.push(format!(
                "APPLY: client {id} lost or changed its logo or secret list"
            ));
        }
    }
    findings
}

/// The sorted-unique DRIFT lines, exactly as the shell's drift jq emitted
/// them (collected, deduped and sorted).
pub fn drift_lines(decl: &Declaration, declc: &ClaimsDeclaration, live: &LiveState) -> Vec<String> {
    undeclared(decl, declc, live).into_keys().collect()
}

/// The same findings as entries of the report, in the order of their lines.
pub fn foreign(decl: &Declaration, declc: &ClaimsDeclaration, live: &LiveState) -> Vec<Drift> {
    undeclared(decl, declc, live)
        .into_values()
        .map(|object| Drift::new(object, Action::Foreign))
        .collect()
}

/// What is live and not declared: each line the program prints, with the object it names.
fn undeclared(
    decl: &Declaration,
    declc: &ClaimsDeclaration,
    live: &LiveState,
) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let declared: BTreeSet<String> = decl
        .clients
        .iter()
        .filter_map(|c| c.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let absent: BTreeSet<String> = decl
        .absent
        .iter()
        .filter_map(|c| c.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    for c in &live.clients {
        let id = interp(c.get("id"));
        if declared.contains(&id) || absent.contains(&id) {
            continue;
        }
        out.insert(
            format!(
                "DRIFT: client {} ({id}) exists in Pocket ID but is not declared",
                interp(c.get("name"))
            ),
            format!("client/{id}"),
        );
    }
    for g in &live.groups {
        let ldap = g.get("ldapId").and_then(Value::as_str).unwrap_or("");
        if ldap.is_empty() {
            let name = interp(g.get("name"));
            out.insert(
                format!("DRIFT: group {name} is local to Pocket ID (no LDAP origin): groups belong in LLDAP"),
                format!("group/{name}"),
            );
        }
    }
    let local_users: BTreeSet<String> = decl
        .local_users
        .iter()
        .filter_map(|u| u.as_str().map(str::to_owned))
        .collect();
    for u in &live.users {
        let ldap = u.get("ldapId").and_then(Value::as_str).unwrap_or("");
        let username = interp(u.get("username"));
        let first = u.get("firstName").and_then(Value::as_str).unwrap_or("");
        let static_api = first == "Static API User" && username.starts_with("static-api-user-");
        if ldap.is_empty() && !local_users.contains(&username) && !static_api {
            out.insert(
                format!("DRIFT: user {username} is local to Pocket ID (no LDAP origin) and not in localUsers"),
                format!("user/{username}"),
            );
        }
    }
    let declared_claim_users: BTreeSet<String> =
        declc.users.iter().map(|(u, _)| u.clone()).collect();
    for u in &live.users {
        let username = interp(u.get("username"));
        let has_claim = u
            .get("customClaims")
            .and_then(Value::as_array)
            .is_some_and(|cc| {
                cc.iter()
                    .any(|c| c.get("key").and_then(Value::as_str) == Some(declc.claim.as_str()))
            });
        if has_claim && !declared_claim_users.contains(&username) {
            out.insert(
                format!(
                    "DRIFT: user {username} holds the claim {} but no mailbox is declared for them",
                    declc.claim
                ),
                format!("user/{username}/claim/{}", declc.claim),
            );
        }
    }
    // Claims of another key stay as they are (the whole-set update keeps
    // them); the declaration does not name them, so they are reported.
    for u in &live.users {
        let username = interp(u.get("username"));
        for claim in u
            .get("customClaims")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let key = interp(claim.get("key"));
            if key != declc.claim {
                out.insert(
                    format!("DRIFT: user {username} holds the claim {key}, which is not declared"),
                    format!("user/{username}/claim/{key}"),
                );
            }
        }
    }
    out
}
