//! `DRY_RUN=1`: what a run would change, by the names of objects and fields. Nothing is written and no value is
//! printed.

use driftreport::{Action, Drift};
use serde_json::Value;

use crate::apply::{custom_attributes, GROUP_STANDARD, USER_STANDARD};
use crate::client::Client;
use crate::declared::{display_name, Declaration};
use crate::verify::Findings;
use crate::{prune, RunError};

pub struct Plan {
    /// One `WOULD:` line per change.
    pub would: Vec<String>,
    /// `APPLY:` lines for what a run could not carry out.
    pub problems: Vec<String>,
    /// The same changes, for the report.
    pub drift: Vec<Drift>,
}

/// The plan, from what the comparison found and, with `pruning`, from what the prune step would remove.
pub fn plan(
    client: &Client,
    decl: &Declaration,
    findings: &Findings,
    pruning: bool,
) -> Result<Plan, RunError> {
    // what would stop a run half way stops the dry run
    for (kind, key, objects, standard) in [
        ("group", "name", &decl.groups, GROUP_STANDARD),
        ("user", "id", &decl.users, USER_STANDARD),
    ] {
        for o in objects {
            custom_attributes(o, standard)
                .map_err(|e| RunError::Exit(2, format!("{kind} {}: {e}", display_name(o, key))))?;
        }
    }

    let mut plan = Plan {
        would: Vec::new(),
        problems: Vec::new(),
        drift: Vec::new(),
    };
    for (line, entry) in findings.apply_lines().chain(findings.implied()) {
        let parts: Vec<&str> = entry.object.splitn(4, '/').collect();
        let change = match parts[..] {
            // LLDAP cannot change a flag of a live attribute
            ["user-attribute" | "group-attribute", _, _] => {
                plan.problems.push(line.clone());
                continue;
            }
            ["user", id, "group", group]
                if !findings.has_group(group) && !decl.groups_by_name().contains_key(group) =>
            {
                plan.problems.push(format!(
                    "APPLY: user {id} is declared in group {group}, which is neither live nor declared"
                ));
                continue;
            }
            ["user-attribute", name] => format!("create user attribute {name}"),
            ["group-attribute", name] => format!("create group attribute {name}"),
            ["group", group] => format!("create group {group}"),
            ["group", group, "attribute", name] => format!("set group {group} attribute {name}"),
            // LLDAP refuses a new user without one
            ["user", id]
                if decl
                    .users_by_id()
                    .get(id)
                    .and_then(|u| u.get("email"))
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty) =>
            {
                plan.problems.push(format!(
                    "APPLY: user {id} is to be created and declares no email, which LLDAP requires"
                ));
                continue;
            }
            ["user", id] => format!("create user {id}"),
            ["user", id, "attribute", name] => format!("set user {id} attribute {name}"),
            ["user", id, "group", group] => format!("add user {id} to group {group}"),
            ["user", id, field] => format!("change user {id} field {field}"),
            _ => format!("change {}", entry.object),
        };
        plan.would.push(format!("WOULD: {change}"));
        plan.drift.push(entry.clone());
    }

    if pruning {
        for (mutation, what, object) in prune::plan(client, decl)? {
            prune::refuse_unsafe(&mutation, &what)?;
            let parts: Vec<&str> = object.splitn(4, '/').collect();
            let change = match parts[..] {
                ["user-attribute", name] => format!("delete user attribute {name} from the schema"),
                ["group-attribute", name] => {
                    format!("delete group attribute {name} from the schema")
                }
                [kind, id, "attribute", name] => {
                    format!("remove the value of {name} from {kind} {id}")
                }
                _ => format!("delete {object}"),
            };
            plan.would.push(format!("WOULD: {change}"));
            plan.drift.push(Drift::new(object, Action::Delete));
        }
    } else {
        // the apply sends a declared empty list, which the comparison counts as no value
        for object in findings.emptied() {
            plan.would.push(format!(
                "WOULD: send an empty list for {}",
                object.replacen('/', " ", 3)
            ));
            plan.drift.push(Drift::new(object.as_str(), Action::Update));
        }
    }
    Ok(plan)
}
