//! `--report FILE`: what the run found, as a drift report (the library `driftreport`). The entries are what the run
//! created or changed (declared but missing or different before the apply), what the prune removed, and what is
//! live but not declared (`foreign`). Values are never written: the object and the action say enough.

use std::path::Path;

use driftreport::{Drift, Report};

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

/// Write the report and answer its exit code: 0 when `applied` or nothing differs, else 3.
pub fn write(path: &Path, url: &str, applied: bool, drift: Vec<Drift>) -> Result<u8, RunError> {
    let mut report = Report::new("lldapdecl").compared(target(url));
    report.applied = applied;
    report.drift = drift;
    report.write(path).map_err(|e| {
        RunError::Exit(
            1,
            format!("lldapdecl: cannot write the report {}: {e}", path.display()),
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
            target("https://admin:secret@lldap.example.org:17170/x?token=1"),
            "https://lldap.example.org:17170/x"
        );
        assert_eq!(target("http://lldap/a@b"), "http://lldap/a@b");
    }
}
