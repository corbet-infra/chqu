//! `--report FILE`: what the run found, as a drift report (the library `driftreport`). The entries are what differed
//! between the declaration and Pocket ID before the apply (in a dry run: what would be written), and what is live
//! but not declared (`foreign`). Values are never written: the object and the action say enough.

use std::path::Path;

use driftreport::{Action, Drift, Report};
use serde_json::Value;

use crate::claims::ClaimOp;
use crate::plan::PlanOp;
use crate::state::LiveState;
use crate::RunError;

/// The address as `compared` shows it: without a user, a password, a query or a fragment.
fn target(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let end = rest.find('/').unwrap_or(rest.len());
    let host = rest[..end].rfind('@').map_or(0, |at| at + 1);
    format!("{scheme}://{}", &rest[host..])
}

/// What the two plans are about to write. Problems are not in it: a run that has one fails and reports nothing.
pub fn planned(
    clients: &[PlanOp],
    claims: &[ClaimOp],
    claim: &str,
    live: &LiveState,
) -> Vec<Drift> {
    let mut drift = Vec::new();
    for op in clients {
        let object = format!("client/{}", op.id());
        match op {
            PlanOp::Problem { .. } => {}
            PlanOp::Create { restricted, .. } => {
                if *restricted {
                    drift.push(Drift::new(
                        format!("{object}/allowedUserGroups"),
                        Action::Update,
                    ));
                }
                drift.push(Drift::new(object, Action::Create));
            }
            PlanOp::Update { fields, .. } => {
                for field in fields {
                    drift.push(Drift::new(format!("{object}/{field}"), Action::Update));
                }
            }
            PlanOp::Groups { .. } => drift.push(Drift::new(
                format!("{object}/allowedUserGroups"),
                Action::Update,
            )),
            PlanOp::Delete { .. } => drift.push(Drift::new(object, Action::Delete)),
        }
    }
    for op in claims {
        if let ClaimOp::Set { user, .. } = op {
            let held = live
                .users
                .iter()
                .filter(|u| u.get("username").and_then(Value::as_str) == Some(user.as_str()))
                .filter_map(|u| u.get("customClaims").and_then(Value::as_array))
                .flatten()
                .any(|c| c.get("key").and_then(Value::as_str) == Some(claim));
            let action = if held { Action::Update } else { Action::Create };
            drift.push(Drift::new(format!("user/{user}/claim/{claim}"), action));
        }
    }
    drift
}

/// Write the report and answer its exit code: 0 when `applied` or nothing differs, else 3.
pub fn write(path: &Path, url: &str, applied: bool, drift: Vec<Drift>) -> Result<u8, RunError> {
    let mut report = Report::new("pocketdecl").compared(target(url));
    report.applied = applied;
    report.drift = drift;
    report.write(path).map_err(|e| {
        RunError::Exit(
            1,
            format!(
                "pocketdecl: cannot write the report {}: {e}",
                path.display()
            ),
        )
    })?;
    Ok(report.exit_code() as u8)
}

#[cfg(test)]
mod tests {
    use super::target;

    #[test]
    fn compared_holds_no_credential() {
        assert_eq!(
            target("https://admin:secret@id.example.org:1411/x?token=1"),
            "https://id.example.org:1411/x"
        );
        assert_eq!(target("http://id/a@b"), "http://id/a@b");
    }
}
