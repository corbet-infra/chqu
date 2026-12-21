//! The verify step: one live query, then the APPLY (declared but missing or
//! different) and DRIFT (live but not declared) checks of the shell's jq
//! program, translated line for line. Findings are sorted (`sort -u`).

use std::collections::{BTreeMap, BTreeSet};

use driftreport::{Action, Drift};
use serde_json::Value;

use crate::client::Client;
use crate::declared::Declaration;
use crate::{RunError, PROTOCOL_EXIT};

pub const Q_VERIFY: &str = "{ users { id email displayName firstName lastName avatar groups { displayName } attributes { name value } } groups { displayName attributes { name value } } schema { userSchema { attributes { name attributeType isList isEditable isVisible isHardcoded } } groupSchema { attributes { name attributeType isList isEditable isVisible isHardcoded } } } }";

/// The flags of an attribute a declaration names; LLDAP cannot change them on a live one.
const FLAGS: [&str; 4] = ["attributeType", "isList", "isEditable", "isVisible"];

/// The groups LLDAP ships with.
const BUILT_IN: [&str; 3] = [
    "lldap_admin",
    "lldap_password_manager",
    "lldap_strict_readonly",
];

/// The live values of one attribute, sorted, `None` when the object has none
/// (the shell's `attr`: `[.attributes[]? | select(.name == $n) | .value |
/// select(length > 0) | sort] | first`). Only the first row of that name with
/// a non-empty value list counts, and a list holding an empty string is a
/// value like any other (`[""]` is not "no value").
fn attr(live_obj: &Value, name: &str) -> Option<Vec<String>> {
    let attrs = live_obj.get("attributes").and_then(Value::as_array)?;
    for a in attrs {
        if a.get("name").and_then(Value::as_str) != Some(name) {
            continue;
        }
        let Some(items) = a.get("value").and_then(Value::as_array) else {
            continue;
        };
        if items.is_empty() {
            continue;
        }
        let mut values: Vec<String> = items.iter().map(crate::apply::tostring).collect();
        values.sort();
        return Some(values);
    }
    None
}

/// The declared values of one attribute in the same shape (the shell's
/// `want`: a scalar is a one-element list, an array is sorted stringified
/// elements, null or [] is None).
fn want(declared: &Value, name: &str) -> Option<Vec<String>> {
    match declared.get(name) {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            if items.is_empty() {
                None
            } else {
                let mut v: Vec<String> = items.iter().map(crate::apply::tostring).collect();
                v.sort();
                Some(v)
            }
        }
        Some(other) => Some(vec![crate::apply::tostring(other)]),
    }
}

fn jvalue(v: Option<&Value>) -> String {
    // jq string interpolation of null is "null"; of a string the string itself.
    match v {
        None | Some(Value::Null) => "null".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// The findings of one comparison: the lines the program prints (sorted, each once) with what the report says of them.
#[derive(Default)]
pub struct Findings {
    lines: BTreeMap<String, Drift>,
    /// What a run also writes on an object it creates, by object: memberships and attributes. Not printed by the
    /// verify, which says the object is missing; a report and a dry run name them.
    implied: BTreeMap<String, Drift>,
    live_groups: BTreeSet<String>,
    emptied: Vec<String>,
    kept: Undeclared,
    users: usize,
    groups: usize,
}

impl Findings {
    fn apply(&mut self, line: String, object: String, action: Action) {
        self.lines.insert(line, Drift::new(object, action));
    }

    fn foreign(&mut self, line: String, object: String) {
        self.lines.insert(line, Drift::new(object, Action::Foreign));
    }

    fn starting(&self, prefix: &'static str) -> impl Iterator<Item = (&String, &Drift)> {
        self.lines
            .iter()
            .filter(move |(l, _)| l.starts_with(prefix))
    }

    pub fn apply_lines(&self) -> impl Iterator<Item = (&String, &Drift)> {
        self.starting("APPLY:")
    }

    pub fn drift_lines(&self) -> impl Iterator<Item = (&String, &Drift)> {
        self.starting("DRIFT:")
    }

    pub fn has_group(&self, name: &str) -> bool {
        self.live_groups.contains(name)
    }

    /// `KIND/NAME/attribute/A` of each attribute declared as an empty list that is live with a value.
    pub fn emptied(&self) -> &[String] {
        &self.emptied
    }

    /// Whether a run writes this object: it differs, comes with a new object, or (without a prune, which removes it
    /// itself) is declared as an empty list over a value.
    pub fn writes(&self, object: &str, pruning: bool) -> bool {
        self.implied.contains_key(object)
            || self.starting("APPLY:").any(|(_, d)| d.object == object)
            || (!pruning && self.emptied.iter().any(|o| o == object))
    }

    /// The values declared users hold in standard fields that the declaration does not name.
    pub fn undeclared_fields(&self) -> &Undeclared {
        &self.kept
    }

    /// The `declared: ...; live: ...` line.
    pub fn counts(&self, decl: &Declaration) -> String {
        format!(
            "declared: {} users, {} groups; live: {} users, {} groups (3 built in)",
            decl.users.len(),
            decl.groups.len(),
            self.users,
            self.groups
        )
    }

    pub fn implied(&self) -> impl Iterator<Item = (&String, &Drift)> {
        self.implied.iter()
    }

    fn implies(&mut self, object: String, action: Action) {
        self.implied
            .insert(object.clone(), Drift::new(object, action));
    }

    /// What is declared and not live as declared.
    pub fn to_apply(&self) -> Vec<Drift> {
        self.starting("APPLY:")
            .chain(self.implied())
            .map(|(_, d)| d.clone())
            .collect()
    }
}

/// `(user, field)` to the live value of a standard field the declaration does not name. Held in memory only.
pub type Undeclared = BTreeMap<(String, &'static str), String>;

pub struct Outcome {
    pub apply_problems: usize,
    pub drift: usize,
    /// What is live and not declared.
    pub foreign: Vec<Drift>,
}

/// Fetch the live directory and compare the declaration with it. An answer that lacks anything the comparison or an
/// update is built from is a failed read.
pub fn compare(
    client: &Client,
    decl: &Declaration,
    avatars_before: &BTreeMap<String, Vec<u8>>,
    fields_before: &Undeclared,
) -> Result<Findings, RunError> {
    let live = client
        .gql_query(Q_VERIFY)
        .map_err(|e| RunError::Exit(PROTOCOL_EXIT, e))?;
    let data = live.get("data");
    let (Some(users), Some(groups), Some(schema)) = (
        data.and_then(|d| d.get("users")).and_then(Value::as_array),
        data.and_then(|d| d.get("groups")).and_then(Value::as_array),
        data.and_then(|d| d.get("schema")),
    ) else {
        return Err(RunError::Exit(1, "the LLDAP query failed".into()));
    };
    if live.get("errors").is_some_and(|e| !e.is_null()) || !read_whole(users, groups, schema) {
        return Err(RunError::Exit(1, "the LLDAP query failed".into()));
    }

    let uattr = decl.user_attr_names();
    let gattr = decl.group_attr_names();
    let lu: BTreeMap<String, &Value> = users
        .iter()
        .filter_map(|u| {
            u.get("id")
                .and_then(Value::as_str)
                .map(|id| (id.to_owned(), u))
        })
        .collect();
    let lg: BTreeMap<String, &Value> = groups
        .iter()
        .filter_map(|g| {
            g.get("displayName")
                .and_then(Value::as_str)
                .map(|n| (n.to_owned(), g))
        })
        .collect();
    let du_by_id = decl.users_by_id();
    let dg_by_name = decl.groups_by_name();

    let mut findings = Findings::default();

    // ---- APPLY: declared, but missing or different in LLDAP
    for g in &decl.groups {
        let name = jvalue(g.get("name"));
        let live_g = lg.get(name.as_str());
        if live_g.is_none() {
            findings.apply(
                format!("APPLY: group {name} is declared but missing"),
                format!("group/{name}"),
                Action::Create,
            );
            for a in gattr.iter().filter(|a| want(g, a).is_some()) {
                findings.implies(format!("group/{name}/attribute/{a}"), Action::Update);
            }
            continue;
        }
        let live_g = live_g.unwrap();
        for a in &gattr {
            if let Some(w) = want(g, a) {
                if attr(live_g, a).as_ref() != Some(&w) {
                    findings.apply(
                        format!("APPLY: group {name} attribute {a} differs"),
                        format!("group/{name}/attribute/{a}"),
                        Action::Update,
                    );
                }
            }
        }
    }
    for u in &decl.users {
        let id = jvalue(u.get("id"));
        let Some(l) = lu.get(id.as_str()) else {
            findings.apply(
                format!("APPLY: user {id} is declared but missing"),
                format!("user/{id}"),
                Action::Create,
            );
            for g in u
                .get("groups")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let g = crate::apply::tostring(g);
                findings.implies(format!("user/{id}/group/{g}"), Action::Create);
            }
            for a in uattr.iter().filter(|a| want(u, a).is_some()) {
                findings.implies(format!("user/{id}/attribute/{a}"), Action::Update);
            }
            continue;
        };
        for f in ["email", "displayName", "firstName", "lastName"] {
            let declared = u.get(f);
            if declared.is_some_and(|v| !v.is_null()) && declared != l.get(f) {
                findings.apply(
                    format!("APPLY: user {id} field {f} differs"),
                    format!("user/{id}/{f}"),
                    Action::Update,
                );
            }
            let live_value = l.get(f).and_then(Value::as_str);
            if declared.is_none_or(Value::is_null) && live_value.is_some_and(|v| !v.is_empty()) {
                findings
                    .kept
                    .insert((id.clone(), f), live_value.unwrap_or_default().to_owned());
                findings.foreign(
                    format!("DRIFT: user {id} has {f} in LLDAP but it is not declared"),
                    format!("user/{id}/{f}"),
                );
            }
        }
        if let Some(groups_arr) = u.get("groups").and_then(Value::as_array) {
            let live_groups: Vec<String> = l
                .get("groups")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            x.get("displayName")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        })
                        .collect()
                })
                .unwrap_or_default();
            for g in groups_arr {
                let gname = crate::apply::tostring(g);
                if !live_groups.contains(&gname) {
                    findings.apply(
                        format!(
                            "APPLY: user {id} is declared in group {gname} but is not a member"
                        ),
                        format!("user/{id}/group/{gname}"),
                        Action::Create,
                    );
                }
            }
        }
        for a in &uattr {
            if let Some(w) = want(u, a) {
                if attr(l, a).as_ref() != Some(&w) {
                    findings.apply(
                        format!("APPLY: user {id} attribute {a} differs"),
                        format!("user/{id}/attribute/{a}"),
                        Action::Update,
                    );
                }
            }
        }
    }
    // Avatars: every user that had one before the apply must still have the
    // same one. The live avatar is the base64 string; compare decoded bytes
    // with the bytes read before.
    for (id, before) in avatars_before {
        if let Some(l) = lu.get(id) {
            let now_b64 = l.get("avatar").and_then(Value::as_str).unwrap_or("");
            let now = decode_b64(now_b64);
            if now.as_deref() != Some(before.as_slice()) {
                findings.apply(
                    format!("APPLY: user {id} lost or changed their avatar"),
                    format!("user/{id}/avatar"),
                    Action::Update,
                );
            }
        }
    }

    // A field the declaration does not name is left as it was.
    for ((id, f), before) in fields_before {
        if let Some(l) = lu.get(id) {
            if l.get(*f).and_then(Value::as_str) != Some(before.as_str()) {
                findings.apply(
                    format!("APPLY: user {id} lost or changed their undeclared field {f}"),
                    format!("user/{id}/{f}"),
                    Action::Update,
                );
            }
        }
    }

    // ---- DRIFT: in LLDAP, but not declared
    for l in groups {
        let Some(display) = l.get("displayName").and_then(Value::as_str) else {
            continue;
        };
        if BUILT_IN.contains(&display) {
            continue;
        }
        if !dg_by_name.contains_key(display) {
            findings.foreign(
                format!("DRIFT: group {display} exists in LLDAP but is not declared"),
                format!("group/{display}"),
            );
        }
    }
    for l in users {
        let Some(id) = l.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(declared) = du_by_id.get(id) else {
            findings.foreign(
                format!("DRIFT: user {id} exists in LLDAP but is not declared"),
                format!("user/{id}"),
            );
            continue;
        };
        let declared_groups: Vec<String> = declared
            .get("groups")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(crate::apply::tostring).collect())
            .unwrap_or_default();
        if let Some(lgroups) = l.get("groups").and_then(Value::as_array) {
            for g in lgroups {
                let Some(gname) = g.get("displayName").and_then(Value::as_str) else {
                    continue;
                };
                if !declared_groups.iter().any(|x| x == gname) {
                    findings.foreign(
                        format!("DRIFT: user {id} is a member of {gname} in LLDAP but not declared there"),
                        format!("user/{id}/group/{gname}"),
                    );
                }
            }
        }
        for a in &uattr {
            if attr(l, a).is_some() && want(declared, a).is_none() {
                findings.foreign(
                    format!("DRIFT: user {id} has attribute {a} in LLDAP but it is not declared"),
                    format!("user/{id}/attribute/{a}"),
                );
            }
        }
    }
    for l in groups {
        let Some(display) = l.get("displayName").and_then(Value::as_str) else {
            continue;
        };
        let Some(declared) = dg_by_name.get(display) else {
            continue;
        };
        for a in &gattr {
            if attr(l, a).is_some() && want(declared, a).is_none() {
                findings.foreign(
                    format!(
                        "DRIFT: group {display} has attribute {a} in LLDAP but it is not declared"
                    ),
                    format!("group/{display}/attribute/{a}"),
                );
            }
        }
    }
    for (section, declared_attributes, declared_names, label) in [
        ("userSchema", &decl.user_schema, &uattr, "user"),
        ("groupSchema", &decl.group_schema, &gattr, "group"),
    ] {
        let attrs = schema
            .get(section)
            .and_then(|s| s.get("attributes"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for declared in declared_attributes {
            let n = jvalue(declared.get("name"));
            let Some(live) = attrs
                .iter()
                .find(|a| a.get("name").and_then(Value::as_str) == Some(n.as_str()))
            else {
                findings.apply(
                    format!("APPLY: {label} attribute {n} is declared but missing"),
                    format!("{label}-attribute/{n}"),
                    Action::Create,
                );
                continue;
            };
            for flag in FLAGS {
                match declared.get(flag).filter(|v| !v.is_null()) {
                    Some(v) if crate::apply::tostring(v) != jvalue(live.get(flag)) => findings
                        .apply(
                            format!(
                                "APPLY: {label} attribute {n} has another {flag} than declared (LLDAP cannot change it)"
                            ),
                            format!("{label}-attribute/{n}/{flag}"),
                            Action::Update,
                        ),
                    Some(_) => {}
                    None => findings.foreign(
                        format!(
                            "DRIFT: {label} attribute {n} has {flag} in LLDAP but it is not declared"
                        ),
                        format!("{label}-attribute/{n}/{flag}"),
                    ),
                }
            }
        }
        for a in &attrs {
            let hardcoded = a
                .get("isHardcoded")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if hardcoded {
                continue;
            }
            let Some(n) = a.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !declared_names.iter().any(|x| x == n) {
                findings.foreign(
                    format!("DRIFT: {label} attribute {n} exists in the LLDAP schema but is not declared"),
                    format!("{label}-attribute/{n}"),
                );
            }
        }
    }

    for (kind, names, objects, live) in [
        ("group", &gattr, &dg_by_name, &lg),
        ("user", &uattr, &du_by_id, &lu),
    ] {
        for (name, declared) in objects {
            let Some(live) = live.get(name.as_str()) else {
                continue;
            };
            for a in names {
                let empty = declared
                    .get(a)
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty);
                if empty && attr(live, a).is_some() {
                    findings
                        .emptied
                        .push(format!("{kind}/{name}/attribute/{a}"));
                }
            }
        }
    }
    findings.live_groups = lg.keys().cloned().collect();

    findings.users = users.len();
    findings.groups = groups.len();
    Ok(findings)
}

/// Whether every row holds what was asked for.
fn read_whole(users: &[Value], groups: &[Value], schema: &Value) -> bool {
    let has = |o: &Value, keys: &[&str]| keys.iter().all(|k| o.get(k).is_some());
    let text = |o: &Value, k: &str| o.get(k).is_some_and(Value::is_string);
    let list = |o: &Value, k: &str| o.get(k).is_some_and(Value::is_array);
    users.iter().all(|u| {
        text(u, "id")
            && has(
                u,
                &["email", "displayName", "firstName", "lastName", "avatar"],
            )
            && list(u, "groups")
            && list(u, "attributes")
    }) && groups
        .iter()
        .all(|g| text(g, "displayName") && list(g, "attributes"))
        && ["userSchema", "groupSchema"].iter().all(|section| {
            schema
                .get(section)
                .and_then(|s| s.get("attributes"))
                .and_then(Value::as_array)
                .is_some_and(|attrs| {
                    attrs.iter().all(|a| {
                        text(a, "name")
                            && text(a, "attributeType")
                            && ["isList", "isEditable", "isVisible", "isHardcoded"]
                                .iter()
                                .all(|k| a.get(k).is_some_and(Value::is_boolean))
                    })
                })
        })
}

/// Run the verify: fetch the live directory, print the findings and the two
/// summary lines exactly as the shell did (`declared: ...` and `result: ...`),
/// and return the counts. Exit-code decisions stay with the caller.
pub fn verify(
    client: &Client,
    decl: &Declaration,
    avatars_before: &BTreeMap<String, Vec<u8>>,
    fields_before: &Undeclared,
) -> Result<Outcome, RunError> {
    let findings = compare(client, decl, avatars_before, fields_before)?;
    let apply_problems = findings.starting("APPLY:").count();
    let foreign: Vec<Drift> = findings
        .starting("DRIFT:")
        .map(|(_, d)| d.clone())
        .collect();
    for (line, _) in findings.starting("APPLY:") {
        println!("{line}");
    }
    for (line, _) in findings.starting("DRIFT:") {
        println!("{line}");
    }
    println!("{}", findings.counts(decl));
    Ok(Outcome {
        apply_problems,
        drift: foreign.len(),
        foreign,
    })
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn attr_takes_the_first_row_with_a_non_empty_list() {
        let o = json!({"attributes": [
            {"name": "x", "value": []},
            {"name": "y", "value": ["other"]},
            {"name": "x", "value": ["b", "a"]},
            {"name": "x", "value": ["c"]},
        ]});
        assert_eq!(attr(&o, "x"), Some(vec!["a".to_owned(), "b".to_owned()]));
        assert_eq!(attr(&o, "z"), None);
    }

    #[test]
    fn attr_keeps_a_list_holding_the_empty_string() {
        let o = json!({"attributes": [{"name": "x", "value": [""]}]});
        assert_eq!(attr(&o, "x"), Some(vec![String::new()]));
    }
}
