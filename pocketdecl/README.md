# pocketdecl

Apply the declared OIDC clients and per-user custom claims to Pocket ID,
then verify and report drift. A Rust rewrite of a shell program (bash +
jq + curl); same environment contract, same messages, same exit codes,
stricter where it decides who can sign in (below).
The client planner is a GET-merge-PUT: a declared field wins when present,
else the live value is kept; a client that already matches produces no
write at all. Client secrets and logos are never declared and never
touched — the run fails if a declared client's logo flags or secret list
differ after the apply.

## What it does

1. Reads the declaration: `oidc-clients.json` (an object with the arrays
   `clients`, `absent` and `localUsers`) and `user-claims.json`
   (`{claim, users: {username: non-empty value}}`) in `DECLARED_DIR`.
   Unknown keys on a client or an `absent` entry are refused (exit 2), so
   a typo or an accidentally declared secret or logo fails closed before
   any network contact. So are a client without a non-empty `id` and `name`, a
   restricted client (`isGroupRestricted: true`) without `allowedUserGroups`
   (`[]` means no group), and `allowedUserGroups` that name a group on a client
   that is not declared restricted.
2. Waits for Pocket ID (`GET /healthz`, up to 30 tries), then reads the
   live state: every client, group and user (paginated, 100 per page),
   and the detail of every declared or absent client that exists. A list
   without its page counts or with fewer entries than it counts, a user without
   `customClaims` and a client without one of the fields that are compared were
   not read: exit 4, nothing is written. A declared client that is restricted
   live and whose declaration names no groups ends the run here too (exit 2).
3. **Applies**: creates missing clients (setting their allowed groups
   when restricted), updates clients whose declared fields differ,
   resets a restricted client's allowed groups when they are stale,
   deletes an `absent` client only when the live client with that id
   still has the declared name, and sets each declared per-user custom
   claim via a whole-set write that keeps every other claim exactly. An update
   sends the live `backchannelLogoutURL` back, which no declaration names and the
   server would otherwise clear.
   A failed write prints the `HTTP ...` error and counts as an apply
   problem; the remaining operations still run.
4. **Verifies** against the live state and prints `APPLY:` problems (a
   declared client or claim still differs, a logo or secret list changed;
   exit 1) and `DRIFT:` lines (live but not declared: an undeclared
   client, a group without an LDAP origin, a user without one that is
   neither in `localUsers` nor the static API user, a user holding the
   declared claim key without a declaration, a user holding any other claim
   (it is kept); exit 3 in
   `DRIFT_MODE=fatal`, 0 in `report`), then the
   `declared: ... clients; live: ...` line and
   `result: apply-problems=N drift=M mode=...`.

With `DRY_RUN=1` nothing is written: the plan is printed as `WOULD:`
lines (the allowed groups of a client by name), then the `DRIFT:` lines, and the run ends with
`result: dry run, N write operation(s) planned, apply-problems=M drift=K mode=...`.
It exits 3 when there is something to change or drift (in either mode), 1 with
a problem, else 0.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `POCKET_ID_API_KEY` | *(required)* | the Pocket ID API key; held only in memory, sent only in the `X-API-KEY` header |
| `POCKET_ID_URL` | *(required)* | the Pocket ID front |
| `DECLARED_DIR` | *(required)* | where `oidc-clients.json` and `user-claims.json` are |
| `CA_FILE` | *(empty)* | PEM trust store for an HTTPS front; empty means the system roots (and plain HTTP works) |
| `DRIFT_MODE` | `report` | `report` or `fatal` |
| `DRY_RUN` | *(required)* | `0` writes, `1` prints the plan and writes nothing; anything else, or none, exits 2 before any request |

A required variable that is unset or empty exits 1 before anything else
happens (the API key first, then the URL and the directory). No default
names a deployment. The first line of the output is `DRY RUN: nothing is written` or `REAL RUN: what
differs is written`, the last `DRY RUN ended with exit N` or `REAL RUN ended with
exit N`, also when the run fails after `DRY_RUN` was read.

The arguments are `--report FILE` or `--version`, which prints the name and
version and needs no variable (any other exits 2);
without it nothing is written locally.
Claim values are never printed — only the user name.

Test-only (unset in production): `POCKETDECL_HEALTH_TRIES`,
`POCKETDECL_HEALTH_DELAY_MS` shorten the wait loop, and
`POCKETDECL_HTTP_TIMEOUT_SECS` sets the per-request timeout (default 60).

## Exit codes

0 ok (drift tolerated in report mode; a dry run with nothing to change and no
drift) · 1 apply problems (a problem line,
a failed write, a lost logo or secret list), a dry run with problems, or
a required variable missing · 2 usage errors (bad declaration, unknown
client key, a restricted client without `allowedUserGroups`, bad
`DRIFT_MODE`/`DRY_RUN`) · 3 drift in fatal mode, a dry run with something to
change or drift ·
4 protocol failures (Pocket ID unreachable, reading the live state
failed, the CA file unreadable).

## The drift report

`pocketdecl --report FILE` also writes what the run found as a drift report
(the library `driftreport` of `corbet-infra/chqp`, schema `drift-report` there).
`compared` is the server's address without a user or a query; no entry carries a
value. `applied` is false with `DRY_RUN=1`, else true and the entries are what differed
before the apply.

| Found | Entry |
|---|---|
| a declared client or claim that is not there | `create` (`client/ID`, `user/NAME/claim/KEY`) |
| a field, the allowed groups or a claim value that differs | `update` (`client/ID/FIELD`) |
| a client declared absent | `delete` |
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

A declaration that names the groups of every restricted client gives the same
result as before against a server that holds what is declared. A run that was
green with the shell program turns red (exit 3 in `fatal` mode) where a user
holds a claim other than the declared one.

## Differences from the shell program

- The rules of items 1 to 4 above on what is refused, what counts as read,
  `backchannelLogoutURL` and other claims: the shell took a missing answer for an
  empty one, let a restricted client without `allowedUserGroups` lose its groups
  and ignored groups on an unrestricted client.
- A dry run exits 3 when there is something to change or drift and prints the
  drift lines; the shell's ended with 0.
- `DRY_RUN` has to be given, so a variable that is lost writes nothing.
- `POCKET_ID_URL` and `DECLARED_DIR` have no default (the shell had the
  deployment's values); the caller passes them.
- `CA_FILE` empty selects the platform verifier (system roots) instead of
  curl's default bundle; a non-empty `CA_FILE` trusts only its
  certificates. Plain HTTP is unaffected either way.
- Unknown keys on a client or an `absent` entry are refused with exit 2
  before any server contact. The shell silently ignored them (a declared
  secret or logo would simply never be sent); failing closed is safer.
- An HTTP error on a read (the live state, a client detail, a list page)
  exits 4, where the shell's died through `set -e`/`pipefail` with curl's
  or jq's code. The error line printed is the shell's
  `HTTP <code> from <METHOD> <path>: <first 300 bytes>` in both.

## Tests

`cargo test` runs the crate's tests against a fake Pocket ID in
`tests/fake.rs` (an HTTP server on 127.0.0.1:0 with an in-memory model
answering the paginated list and client endpoints, with HTTP-error and
logo/secret-flip hooks). The committed fixture declarations are synthetic
(invented clients and people under example.org).

The byte-equal proof against the old shell program is a scratch script,
not committed: it runs the real `apply.sh` against one fake, and
`pocketdecl` against a second fake started from the same state, then
compares stdout, the exit code, the ordered write requests and the final
state dumps.
