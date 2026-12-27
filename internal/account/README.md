# internal/account

What `auth` and `members` both do to a user's account.

| Function | What it does |
|---|---|
| `Delete` | every step of a deletion after the row: links, keys, mail record, event, sessions last. The user's record goes before the row and after it |
| `Withdraw`, `WithdrawKeys` | takes keys out of the cache and marks them revoked |
| `Publish`, `Republish` | writes the records of keys that work, also after a suspension |

Depends on `domain`, `store`, `sess`, `txn`, `publish`. Test through `internal/app`:

```sh
go test -count=1 -tags=integration ./internal/app
```
