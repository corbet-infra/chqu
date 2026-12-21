# lldapdecl

Apply the declared users, groups and memberships to LLDAP additively, prune
undeclared custom attributes when asked, then verify the live directory and
report drift. A Rust rewrite of a shell program (bash + jq + jo + curl +
upstream `bootstrap.sh`); same environment contract, same messages, same exit
codes, stricter where the old one could call a declaration applied that was not
carried out, or wrote over what it does not name (below). No password is ever
declared: a new user is created without one and sets it through the LLDAP reset
flow.

## What it does

1. Reads the declaration: `users.json`, `groups.json`, `user-schema.json` and
   `group-schema.json` in `DECLARED_DIR`. Each must be a JSON array; a user
   that declares `password` or `password_file` or an avatar source
   (`avatar_file`, `avatar_url`, `gravatar_avatar`, `weserv_avatar`) is
   refused (exit 2), as is a user id or group name that is not plain
   (`^[a-z0-9][a-z0-9._@-]*$`). So is what the server would ignore: a user key
   that is neither `id`, `email`, `displayName`, `firstName`, `lastName`,
   `groups` nor an attribute of `user-schema.json`, a group key that is neither
   `name` nor an attribute of `group-schema.json`, an element without its `id` or
   `name`, and `groups` that are not a list of names.
2. Waits for LLDAP (`GET /health`, up to 30 tries), logs in with
   `LLDAP_ADMIN_USERNAME` / `LLDAP_ADMIN_PASSWORD`, and reads the live avatars
   of the declared users, which the verify wants unchanged. Before the
   first write the whole live directory is read once: an answer that carries
   errors or lacks a field stops the run and nothing is changed.
3. **Adds**: creates the schema attributes, groups and users the declaration
   names (in the upstream script's order: group schemas, user schemas,
   groups, users; within users and groups in the order of the shell's
   one-file-per-object split: `<id>.json` bytewise, a later duplicate id
   replacing the earlier), updates the declared fields and custom attributes
   that differ, and adds the missing memberships. What does not differ is not
   written: a run with nothing to change sends no mutation. An update leaves out
   `email`, `displayName`, `firstName` and `lastName` where the declaration does
   not name them (missing or `null`) and never sends an avatar; LLDAP 0.6.3
   keeps what an update does not name (tried against that server). A declared
   `""` is a value and is written. It never deletes a user, a group or a
   membership.
4. With `PRUNE=true`, deletes custom schema attributes the declaration no
   longer declares and removes attribute values a declared object no longer
   declares, printing one `PRUNE:` line per action. Every name put into a
   mutation is checked against `^[A-Za-z0-9._-]+$` first.
5. **Verifies** against the live directory and prints `APPLY:` problems (a
   declared object, schema attribute, membership or field missing or different,
   an avatar or a standard field the declaration does not name that is no longer
   what it was before the run,
   including a schema attribute the server refused, whether or not anything uses
   it, and a declared `attributeType`, `isList`, `isEditable` or `isVisible` that
   differs from the live one, which LLDAP cannot change; exit 1) and
   `DRIFT:` lines (live but not declared, including a standard field of a
   declared user and a flag of a declared attribute that the declaration does
   not name; exit 3 in `DRIFT_MODE=fatal`, which
   is what production runs, 0 in `report`), then the
   `declared: ... users, ... groups; live: ...` line and
   `result: apply-problems=N drift=M mode=...`. Avatars are verified
   byte-for-byte, custom-attribute values are compared as sorted lists, and
   a declared empty list is the same as no value. The built-in groups
   `lldap_admin`, `lldap_password_manager` and `lldap_strict_readonly` are
   exempt from the group drift check.

## Dry run

`DRY_RUN=1` reads the live directory and writes nothing. It prints what a run
would create, change or remove as `WOULD:` lines, by the names of objects and
fields and never a value, for a new user or group also its memberships and
attributes (with `PRUNE=true` also what would be removed), then the
`DRIFT:` lines and
`result: dry run, N change(s) planned, apply-problems=M drift=K mode=...`. It
exits 3 when there is something to change or drift (in either mode), 1 when a
run could not carry the declaration out (a flag LLDAP cannot change, a
membership of a group that is neither live nor declared, a new user without an
email), else 0. What only the server can refuse is not seen.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `LLDAP_URL` | *(required)* | the LLDAP front (verified TLS) |
| `LLDAP_CA_FILE` | *(required)* | PEM trust store for that front; an empty file trusts nothing |
| `LLDAP_ADMIN_USERNAME` | `admin` | the admin user |
| `LLDAP_ADMIN_PASSWORD` | *(required)* | held only in memory; sent only in the login body |
| `DECLARED_DIR` | *(required)* | where the four JSON files are |
| `DRY_RUN` | *(required)* | `0` writes, `1` only says what would be written; anything else, or none, exits 2 before any request |
| `DRIFT_MODE` | `report` | `report` or `fatal` |
| `PRUNE` | `false` | `true` or `false` |

A required variable that is unset or empty exits 1 before anything else
happens (the password first, then the URL, the CA file and the directory).
No default names a deployment. The first line of the output is `DRY RUN: nothing is written` or `REAL RUN: what
differs is written`, the last `DRY RUN ended with exit N` or `REAL RUN ended with
exit N`, also when the run fails after `DRY_RUN` was read.

The arguments are `--report FILE` or `--version`, which prints
the name and version and needs no variable (any other exits 2); without it nothing is written locally. All payloads go through the
request body as JSON, never through a command line, so a live directory with
large avatars has no size limit here.

Test-only (unset in production): `LLDAPDECL_HEALTH_TRIES` and
`LLDAPDECL_HEALTH_DELAY_MS` shorten the wait loop.

## Exit codes

0 ok (drift tolerated in report mode; a dry run with nothing to change and no drift) · 1 apply problems, failed prune, a
query answered with errors or without what was asked for, a required variable
missing · 2 usage errors (password or
avatar source declared, unsafe name, a key no schema file declares, bad
`DRIFT_MODE`/`PRUNE`/`DRY_RUN`, declaration
not an array or unreadable, a schema file with an element that is not an
object, a null attribute value next to another custom attribute) · 3 drift in
fatal mode, a dry run with something to change or drift · 4 protocol failures (LLDAP unreachable, login impossible, the
CA file unreadable, a query or a prune mutation answered with an HTTP error, the
avatar query answered without a list of users) — the codes the shell surfaced only through a died
curl/jq pipeline.

## The drift report

`lldapdecl --report FILE` also writes what the run found as a drift report
(the library `driftreport` of `corbet-infra/chqp`, schema `drift-report` there).
`compared` is the server's address without a user or a query; no entry carries a
value. `applied` is false with `DRY_RUN=1`, else true; the entries are what differed
before the apply and what is live but not declared.

| Found | Entry |
|---|---|
| a declared schema attribute, group, user or membership that was not there | `create` (`user-attribute/N`, `group/N`, `user/ID`, `user/ID/group/G`) |
| a declared field, attribute or flag that differed | `update` (`user/ID/FIELD`, `.../attribute/N`, `user-attribute/N/FLAG`) |
| what `PRUNE=true` removed | `delete` |
| live and not declared (the `DRIFT:` lines) | `foreign` |

With `--report` the exit codes are these, and the file is written with 0 and 3
only (after 1 or 2 it is as it was):

| Code | Meaning |
|---|---|
| 0 | nothing differs, or applied; drift may remain (`DRIFT_MODE=report`) |
| 3 | a dry run with any entry; applied, and drift in `DRIFT_MODE=fatal` |
| 1 | failed: everything that exits 1 or 4 without `--report`, or the report cannot be written |
| 2 | bad input |

## Before the first run

A declaration that the server carries out in full, that names all four flags of
each attribute and the four standard fields of each user, ends with exit 0 as
before. A run that was green with the shell program turns red (exit 1) where the
server refuses a declared attribute or holds it with other flags, and (exit 3 in
`fatal` mode) where a declared user has a standard field the declaration leaves
out. A declaration with a key no schema file declares is refused (exit 2).

## Differences from the shell program

For a declaration that is carried out in full and names what the live directory
holds, the `=== apply` / `=== prune` / `PRUNE:` lines, everything from
`=== verify ===` on and the exit codes are byte-identical to the shell program,
except where a pipeline stage dies (below). Known differences, all deliberate:

- The whole live directory is read before the first write, and an answer with
  errors stops the run there.
- Unknown keys are refused; the shell sent them and the server ignored them.
- A standard field the declaration does not name stays as it is; the shell wrote
  `""` over it.
- A missing declared attribute and a differing or undeclared flag are reported;
  the shell's verify did not look.
- Exactly the three built-in groups are exempt from the drift check, not every
  group whose name starts with `lldap_`.

- A pipeline stage that fails exits with the program's own codes, not with the
  status of the failed shell stage: an HTTP error on any query or prune
  mutation (the shell's `curl` 22 through `pipefail`), and an avatar read
  without `data.users` (the shell's `jq` 5), exit 4; the verify and prune reads
  without `data.users` exit 1, as the shell's `jq -e` checks did; a schema
  element that is not an object exits 2, and before any server contact, where
  the shell's verify `jq` failed with 5 after the bootstrap had already
  written. Every stage that failed the shell program still fails, never later
  than it did.

- The upstream script's own chatter while applying is not printed.
- The upstream sent its update mutations whatever the state, with every field
  and the live avatar; only what differs is written now.
- `DRY_RUN` has to be given, so a variable that is lost writes nothing.
- `LLDAP_URL`, `LLDAP_CA_FILE` and `DECLARED_DIR` have no default (the shell
  had the deployment's values); the caller passes them.
- Avatar sources in `users.json` (`avatar_file`, `avatar_url`,
  `gravatar_avatar`, `weserv_avatar`) are refused with exit 2. The shell
  honoured them; this tool only carries the live avatar over, and a silent
  drop would hide that.
- A declared `false` is a value. The shell's prune counted it as "no longer
  declared" and removed it on every run, after which the verify reported an
  APPLY problem on every run.
- A custom attribute is recognised as a standard field by exact name. The
  shell tested whether the key was a *substring* of the quoted list of
  standard field names, so a custom attribute named e.g. `mail` or `file`
  would have been silently dropped there.

Kept on purpose, because the old program behaved so: a null custom attribute
next to any other custom attribute is an error (exit 2, after the object was
created or updated, before its attributes are written); a lone null value is
skipped. A live list holding only an empty string counts as a value, and of
several live rows with one name only the first with a non-empty list counts.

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
of write mutations. It was run before writes were limited to what differs, so
the multiset of write mutations is no longer the upstream's.
