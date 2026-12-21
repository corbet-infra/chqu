# pocketdecl

Apply the declared OIDC clients and per-user custom claims to Pocket ID,
then verify and report drift. A Rust rewrite of a shell program (bash +
jq + curl); same environment contract, same messages, same exit codes.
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
   any network contact.
2. Waits for Pocket ID (`GET /healthz`, up to 30 tries), then reads the
   live state: every client, group and user (paginated, 100 per page),
   and the detail of every declared or absent client that exists.
3. **Applies**: creates missing clients (setting their allowed groups
   when restricted), updates clients whose declared fields differ,
   resets a restricted client's allowed groups when they are stale,
   deletes an `absent` client only when the live client with that id
   still has the declared name, and sets each declared per-user custom
   claim via a whole-set write that keeps every other claim exactly.
   A failed write prints the `HTTP ...` error and counts as an apply
   problem; the remaining operations still run.
4. **Verifies** against the live state and prints `APPLY:` problems (a
   declared client or claim still differs, a logo or secret list changed;
   exit 1) and `DRIFT:` lines (live but not declared: an undeclared
   client, a group without an LDAP origin, a user without one that is
   neither in `localUsers` nor the static API user, a user holding the
   declared claim key without a declaration; exit 3 in
   `DRIFT_MODE=fatal`, 0 in `report`), then the
   `declared: ... clients; live: ...` line and
   `result: apply-problems=N drift=M mode=...`.

With `DRY_RUN=1` nothing is written: the plan is printed as `WOULD:`
lines and the run ends with
`result: dry run, N write operation(s) planned, apply-problems=M`.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `POCKET_ID_API_KEY` | *(required)* | the Pocket ID API key; held only in memory, sent only in the `X-API-KEY` header |
| `POCKET_ID_URL` | *(required)* | the Pocket ID front |
| `DECLARED_DIR` | *(required)* | where `oidc-clients.json` and `user-claims.json` are |
| `CA_FILE` | *(empty)* | PEM trust store for an HTTPS front; empty means the system roots (and plain HTTP works) |
| `DRIFT_MODE` | `report` | `report` or `fatal` |
| `DRY_RUN` | `0` | `1` prints the plan and writes nothing |

A required variable that is unset or empty exits 1 before anything else
happens (the API key first, then the URL and the directory). No default
names a deployment. No argument is taken. Nothing is written locally.
Claim values are never printed — only the user name.

Test-only (unset in production): `POCKETDECL_HEALTH_TRIES`,
`POCKETDECL_HEALTH_DELAY_MS` shorten the wait loop, and
`POCKETDECL_HTTP_TIMEOUT_SECS` sets the per-request timeout (default 60).

## Exit codes

0 ok (drift tolerated in report mode) · 1 apply problems (a problem line,
a failed write, a lost logo or secret list), a dry run with problems, or
a required variable missing · 2 usage errors (bad declaration, unknown
client key, bad `DRIFT_MODE`/`DRY_RUN`) · 3 drift in fatal mode ·
4 protocol failures (Pocket ID unreachable, reading the live state
failed, the CA file unreadable).

## Differences from the shell program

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
