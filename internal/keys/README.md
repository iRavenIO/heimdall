# internal/keys

The service `keys`: it lists, makes and revokes installation keys for programs, and keeps their published records right.

| File | What it does |
|---|---|
| `routes.go` | `Handlers` and the four routes under `/heimdall/v1/keys` |
| `keys.go` | list, one key, create, revoke |
| `upkeep.go` | `Publish`, `Sweep`, `CopyUsed` |

## Use

`app` builds `Handlers` and calls `Register`. Its upkeep calls `Publish` every minute, and `Sweep` and `CopyUsed` every hour. `TestKey_PassesCredential` shows a key that is made and then accepted.

## Depends on

`store`, `publish`, `domain`, `sess` (for `Finish`). `app` imports it.

## Rules

- The secret is in the answer that makes the key, and nowhere else. Only its hash is kept.
- `POST` has no `httpx.Idempotent`: it would keep the answer, and the secret, in the cache.
- Only a signed-in person uses these routes, never a key.
- The row is written first, then the cache record.
- After a record is written, the row is read again. If the key no longer works, the record is taken back.
- A revocation that has begun is finished when the caller leaves.
- `Sweep` lists the records before it reads the rows.

## Test

```sh
go test -count=1 ./internal/keys
go test -count=1 -tags=integration -run 'Key|LastUsed' ./internal/app
```

The second needs a running stack.

## Not finished

A user's own keys are made by `auth` (`POST me/keys`); `members` lists and revokes them.
