# internal/store

Every rqlite statement of Heimdall.

| File | What it does |
|---|---|
| `store.go` | `Store`, signing keys, accounts, clients |
| `account.go` | a user's own account, and deletion |
| `provider.go` | outside providers, users' identities at them, the table of a provider's groups, and `SyncGroups`, which sets the groups a user has from a provider anew |
| `signin.go` | users, passwords, invitations used, providers |
| `member.go` | members, the owner, invitations, the end of an auditor's role and the grants to one auditor |
| `key.go` | installation keys |
| `keyclient.go` | the key clients, which keys belong to |
| `totpoff.go` | a time-based code that waits to be taken off (`off_at`, `off_by` in `heimdall_totp`) |
| `signer.go` | signing keys (table `heimdall_signer`): the sealed secret, the owner, the end |
| `records.go` | what is published of the active users |
| `consent.go` | what a user allowed an application |
| `factor.go` | passkeys, the time-based code, the invitation of an address |

## Use

```go
db := store.Store{DB: conn, Tenant: tenant}
```

`conn` comes from `rq.Open`. `TestAccountAndClient_AreNotReadAtNone` shows it.

## Depends on

`domain`, `odin/pkg/rq`. `auth`, `members`, `keys`, `memstore` and `app` use it.

## Rules

- A read that decides who may do what is not read at level `None`. Only `Providers` is.
- A condition of a write (a role, a limit, an unused invitation) is part of the statement, not a check before it.
- A write sent twice changes no row the second time. Where the outcome matters, read it back.
- What a route with `httpx.Idempotent` makes is written with `makes`, which ties the key of the request to the id. What is deleted is told to `Kept` first.
- There is at most one owner. `TransferOwner` makes the old one admin first.
- `Rehash` replaces only the hash that was checked, so that it cannot undo a new password.
- Every row written carries the tenant.

## Test

```sh
go test -count=1 ./internal/store
go test -count=1 -tags=integration ./internal/app
```

The statements are tested by the second, which needs a running stack.
