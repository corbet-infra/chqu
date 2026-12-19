# lldapdecl

Apply the declared users, groups and memberships to LLDAP additively, prune
undeclared custom attributes when asked, then verify the live directory and
report drift. A Rust rewrite of a shell program (bash + jq + jo + curl +
upstream `bootstrap.sh`); same environment contract, same messages, same exit
codes. No password is ever declared: a new user is created without one and
sets it through the LLDAP reset flow.

## What it does

1. Reads the declaration: `users.json`, `groups.json`, `user-schema.json` and
   `group-schema.json` in `DECLARED_DIR`. Each must be a JSON array; a user
   that declares `password` or `password_file` is refused (exit 2), as is a
   user id or group name that is not plain (`^[a-z0-9][a-z0-9._@-]*$`).
2. Waits for LLDAP (`GET /health`, up to 30 tries), logs in with
   `LLDAP_ADMIN_USERNAME` / `LLDAP_ADMIN_PASSWORD`, and reads the live avatars
   of the declared users. The upstream update would null an avatar it is not
   handed, so each live avatar is sent back with its user's mutation.
3. **Adds**: creates the schema attributes, groups and users the declaration
   names (in the upstream script's order: group schemas, user schemas,
   groups, users; within users and groups, sorted by id / name), updates the
   fields and custom attributes of what exists, and adds the declared
   memberships. It never deletes a user, a group or a membership.
4. With `PRUNE=true`, deletes custom schema attributes the declaration no
   longer declares and removes attribute values a declared object no longer
   declares, printing one `PRUNE:` line per action. Every name put into a
   mutation is checked against `^[A-Za-z0-9._-]+$` first.
5. **Verifies** against the live directory and prints `APPLY:` problems (a
   declared object, membership or field missing or different; exit 1) and
   `DRIFT:` lines (live but not declared; exit 3 in `DRIFT_MODE=fatal`, which
   is what production runs, 0 in `report`), then the
   `declared: ... users, ... groups; live: ...` line and
   `result: apply-problems=N drift=M mode=...`. Avatars are verified
   byte-for-byte, custom-attribute values are compared as sorted lists, and
   a declared empty list is the same as no value. The built-in groups
   `lldap_admin`, `lldap_password_manager` and `lldap_strict_readonly` are
   exempt from the group drift check.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `LLDAP_URL` | `https://lldap.lldap.svc.k8s.fra.brh.corbet.internal:17443` | the LLDAP front (verified TLS) |
| `LLDAP_CA_FILE` | `/ca/ca.crt` | PEM trust store for that front; an empty file trusts nothing |
| `LLDAP_ADMIN_USERNAME` | `admin` | the admin user |
| `LLDAP_ADMIN_PASSWORD` | *(required)* | held only in memory; sent only in the login body |
| `DECLARED_DIR` | `/declared` | where the four JSON files are |
| `DRIFT_MODE` | `report` | `report` or `fatal` |
| `PRUNE` | `false` | `true` or `false` |

No argument is taken. Nothing is written locally. All payloads go through the
request body as JSON, never through a command line, so a live directory with
large avatars has no size limit here.

Test-only (unset in production): `LLDAPDECL_HEALTH_TRIES` and
`LLDAPDECL_HEALTH_DELAY_MS` shorten the wait loop.

## Exit codes

0 ok (drift tolerated in report mode) · 1 apply problems, failed prune or
query check · 2 usage errors (password declared, unsafe name, bad
`DRIFT_MODE`/`PRUNE`, declaration not an array or unreadable) · 3 drift in
fatal mode · 4 protocol failures (LLDAP unreachable, login impossible, the
CA file unreadable) — the codes the shell surfaced only through a died
curl/jq pipeline.

## Tests

`cargo test` runs the crate's tests against a fake LLDAP in `tests/fake.rs`
(an HTTP server on 127.0.0.1:0 with an in-memory model answering the exact
GraphQL texts the shell and the upstream script sent). The committed fixture
declaration is synthetic (invented people and groups under example.org).

The byte-equal proof against the old shell program is a scratch script, not
committed: it runs the real `apply.sh` with the real upstream `bootstrap.sh`
(lldap v0.6.3, sha256 `ad5a4e86…`) against one fake, and `lldapdecl` against
a second fake started from the same state, then compares the output from
`=== verify ===` on, the exit code, the final state dumps and the multiset
of write mutations. The upstream script's own apply lines are the one
intentional difference.
