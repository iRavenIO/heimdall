# internal/memstore

Stands in for the database and the key service in tests.

| File | What it does |
|---|---|
| `provider.go` | providers and identities |
| `memstore.go` | `Store` (keys, accounts, clients), `Sealer`, `Facts` (what a sign-in reads) |
| `users.go` | `Users`: `Facts` with the rows that signing in writes |
| `factor.go` | the same for passkeys and the time-based code |

## Use

```go
users := memstore.NewUsers(memstore.New())
```

`TestSignIn_PasswordToFinish` in [`auth`](../auth/README.md) runs on it.

## Depends on

`domain` and `store` (for `NewUser`). Only tests import it.

## Rules

- No code that ships imports it. `Sealer` does not protect anything.
- A method does what the one of the same name in [`store`](../store/README.md) does. Change both together: no test compares them.
- What the real statements do is tested against rqlite in [`app`](../app/README.md), not here.

## Test

It has no tests of its own. The tests that use it run with:

```sh
go test -count=1 ./internal/...
```

## Not finished

It covers only what the tests need. The `Store` of `members` and `keys` has no stand-in.
