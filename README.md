# chqu

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

Identities: every identity — people, groups, machines and workloads — and who
may read what. This repository is the letter `u` of the `chq` family (the
machines and what runs them). It holds packages; each keeps its own directory
and its own manifest. Today there are two.

| Package | Kind | What | Where | Consumer |
|---|---|---|---|---|
| `lldapdecl` | Rust crate: the command `lldapdecl` | Applies the declared users, groups, memberships and schema attributes to LLDAP additively (never deletes a user, a group or a membership), optionally prunes undeclared custom attributes, then verifies the live directory and reports drift (`APPLY:` / `DRIFT:` lines, exit 1 / 3). A rewrite of the shell program that applied a declaration to LLDAP (driving the upstream bootstrap of lldap v0.6.3) as one Rust binary with the same environment contract. | [`lldapdecl/`](lldapdecl/) (`src/`, `tests/`, `examples/`) | a Kubernetes Job in the deployment repository (see `lldapdecl/README.md` for the environment and exit codes) |
| `pocketdecl` | Rust crate: the command `pocketdecl` | Applies the declared OIDC clients and per-user custom claims to Pocket ID (GET-merge-PUT per client, deleting only name-verified `absent` entries), then verifies and reports drift (`APPLY:` / `DRIFT:` lines, exit 1 / 3). A rewrite of the shell program that applied a declaration to Pocket ID as one Rust binary with the same environment contract. | [`pocketdecl/`](pocketdecl/) (`src/`, `tests/`, `examples/`) | a Kubernetes Job in the deployment repository (see `pocketdecl/README.md` for the environment and exit codes) |
| `fwd-signin` | shell script | Signs the test user `testuser` in at one forward sign-in and writes only that host's session cookie, for tests (`FWD_SIGNIN_DOMAINS`, `FWD_SIGNIN_SOPS`, `FWD_SIGNIN_FORGE`) | [`fwd-signin/`](fwd-signin/) | browser and API test kits |

The packages are independent: each is its own Rust crate with its own
`Cargo.toml` and `Cargo.lock`, and there is no root workspace. Build and test
one with `cargo test --manifest-path lldapdecl/Cargo.toml`, or from inside its
directory.

## The declarations

The files the two programs read have their JSON Schemas in [`schemas/`](schemas/),
each with one valid and one invalid example in [`examples/`](examples/); the tests
of the crates run the programs on them.

| Schema | Files in `DECLARED_DIR` | Read by |
|---|---|---|
| `directory-declaration` | `users.json`, `groups.json`, `user-schema.json`, `group-schema.json` (joined in one object, keys `users`, `groups`, `user_schema`, `group_schema`) | `lldapdecl` |
| `oidc-declaration` | `oidc-clients.json` | `pocketdecl` |
| `user-claims` | `user-claims.json` | `pocketdecl` |

The tests change the valid examples one value at a time and require the schema and
the program to refuse the same documents. One rule a JSON Schema cannot say:
`lldapdecl` also refuses a user or group key that no schema file declares.

## The drift report

Both programs take `--report FILE` and then write what they found as a drift
report, the shape the reconcilers of the family share (library `driftreport` of
`corbet-infra/chqp`); each crate's README says which entries and exit codes.

Licence files are the owner's and are added by him; a new crate says
`publish = false` and carries no licence text.
