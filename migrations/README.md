# migrations

The tables of Heimdall. The `.sql` files are built into the program by `settings.go`.

| File | What it does |
|---|---|
| `0001_init.sql` | users, passwords, providers, identities, passkeys, time-based codes, groups, members, invitations, clients, consents, keys, signing keys; and the three first-party clients |
| `0002_clients.sql` | the allowed origins of a client, and switching a client off |
| `0003_client_scopes.sql` | the scopes a client may have |
| `0004_own_app.sql` | the mark of an application of the installation's own |
| `0005_manager.sql` | the role `manager` |
| `0006_key_clients.sql` | the clients of keys, and the client of a key |
| `0007_signin_changed.sql` | when an identity was last taken from a user, the password reset or the account claimed |
| `0008_given_password.sql` | the mark of a password that somebody else set |
| `0009_signers.sql` | signing keys: a secret sealed for the one service that may read it |
| `0010_auditor.sql` | the role auditor, which has an end, and what the owner gives to one auditor beside it |
| `0011_totp_off.sql` | a time-based code that waits to be taken off: when it goes, and who asked |
| `0012_provider_groups.sql` | groups from a provider's claim: the claim's name, the table of the provider (`heimdall_provider_group`), and where a membership came from (`source`) |
| `0013_run_grants.sql` | the grants of runs: for whom a run calls, and until when |
| `0014_bots.sql` | bots: the kind of a user, whose a bot is and what it may do, its public keys, and the codes with which a program registers one |
| `0015_request_key.sql` | the `Idempotency-Key` of each request that makes something, for a day |
| `0016_leaves.sql` | what a person allows a service or a bot to do for them while they are away |
| `0017_registrations.sql` | the outside systems whose jobs work as a bot |

## Use

```sh
go run ./cmd/heimdall migrate
```

It needs the boot settings (see [`cmd/heimdall`](../cmd/heimdall/README.md)). The integration tests run this command.

## Depends on

`odin/pkg/migrate` applies the files. [`internal/store`](../internal/store/README.md) reads and writes the tables.

## Rules

- A released file is not edited. A change is a new, higher-numbered file. `scripts/check-release.sh` checks this.
- The text `{tenant}` is replaced with the installation's tenant before a file runs.
- Every table is `STRICT`, begins with `heimdall_` and has `tenant_id`.
- The index `heimdall_member_one_owner` allows one owner only.
- The ids of the first-party clients are written in the code too (`cli_yggdrasil`, `cli_draupnir`).

## Test

```sh
go test -count=1 -tags=integration -run 'Migrate|OneOwner' ./internal/app
```

It needs a running stack.
