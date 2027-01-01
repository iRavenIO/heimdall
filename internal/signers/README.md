# internal/signers

Signing keys: a secret that its owner signs with and never sends. This package makes, lists and ends them, seals each secret for the one service that may read it, and keeps the published records right. [`docs/signing-keys.md`](../../docs/signing-keys.md) tells a service how to use them.

| File | What it does |
|---|---|
| `signers.go` | `Handlers`, the routes under `/heimdall/v1/signing-keys` and `/heimdall/v1/signing-uses`, `Revoke` |
| `upkeep.go` | `Publish`, `Sweep`, `CopyUsed` |

## Use

`app` builds `Handlers` and registers the routes in the service `keys`. Its upkeep calls `Publish` every minute, and `Sweep` and `CopyUsed` every hour. `TestCreate_TheSecretIsInTheAnswerAndSealedForTheService` shows a key that is made and then opened with `odin/pkg/signing`.

## Depends on

`store`, `publish`, `domain`, `sess` (for `Finish` and `Giving`), and `odin/pkg/signing` for the forms. `app` imports it.

## Rules

- The secret is in the answer that makes the key, and nowhere else. Heimdall keeps it sealed and cannot open it: its role at the key service seals with `odin-<service>-signers` and does not open.
- `POST` has no `httpx.Idempotent`: it would keep the answer, and the secret, in the cache.
- Only a signed-in person in one of the platform's own pages uses these routes. No key and no other application does.
- No code here names a service or a use. Both come from the setting `heimdall.signing.uses`; an entry that is wrong is left out.
- The row is written first, then the record. After a record is written, the row is read again; if the key no longer works, the record is taken back.
- A revoke takes the record away before it answers, and a repeat takes it away again.
- `Sweep` lists the records before it reads the rows.
- An event holds the id of the key and of who did it, and nothing else.
- A signing key holds no scopes. What its owner may do is the service's decision at each call.

## Test

```sh
go test -count=1 ./internal/signers
go test -count=1 -tags=integration -run 'SigningKey' ./internal/app
```

The second needs a running stack. It opens a secret with the role of Muninn at the real key service, and is refused with the role of Heimdall.

## Not finished

- Every key belongs to a user. A bot has no user of its own yet, and a client has no identity that a service could decide by. The form has both kinds, and no key of them is made.
- The gateway of an installation must send `/heimdall/v1/signing-keys` and `/heimdall/v1/signing-uses` to the service `keys`.
