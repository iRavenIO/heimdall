# internal/keys

The service `keys`: it lists, makes and revokes installation keys for programs, and keeps their published records right.

| File | What it does |
|---|---|
| `routes.go` | `Handlers` and the routes under `/heimdall/v1/keys`, `/heimdall/v1/key-scopes` and `/heimdall/v1/key-clients` |
| `keys.go` | list, one key, create, revoke, the scopes a key may hold |
| `clients.go` | the key clients: what a new key may name, list, remove |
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

## Keys that offer at Brokkr

`brokkr.offer` lets a key offer a version of a skill for a user. The offer reaches nobody until a second person has checked it.

- Only a key that acts for a user can hold it. A key of the installation needs `act_for_user` beside it, so only an owner or an administrator makes one.
- A user's own key can hold it when the user may publish at Brokkr: an owner, an administrator, a developer, or a user whose attribute `brokkr_publish` is `true`. This counts at the moment the key is made. **A key that is there keeps the scope when the user loses the right, so Brokkr asks again at each offer.**
- The published record of every key says in `maker` who made it, and `credential.Caller.Maker` of odin gives it to a service. Heimdall writes it from the session of the person who made the key. No route sets or changes it, and no route changes a key. A record without `maker` is of an unknown maker, and Brokkr has to refuse its offers.

## Key clients

A key that acts for no person can belong to a key client: a schedule, a service or a CI job. The client stays the same when its key is replaced, so a service can keep what belongs to it.

- A key client is not a client that signs people in. It has its own table, ids (`kcl_...`) and routes, and signs nobody in.
- It gives no rights. The scopes stay with each key.
- **A key that joins a key client reaches everything that belongs to that client, in every service.** So only an owner or an administrator may put a key into one that is there, or remove one. A developer can make a new one with a key.
- A key names its client when it is made, and keeps it for life. A key without one never gets one. A user's own key has none.
- The published record of a key holds the id as `client`, only when there is one.
- A key client with a key that works cannot be removed. The id of a removed one is never used again.
- To replace a key: make the new one with the id of the client, give it to the program, then revoke the old one.
- Make key clients only when the upgrade to the release that brings them is finished. Until then a copy of the release before can write a record without `client`, for up to a minute.

| Event | `data` |
|---|---|
| `odin.heimdall.key_client.created` | `client`, `by` |
| `odin.heimdall.key_client.removed` | `client`, `by`; it can come twice |
| `odin.heimdall.key.created`, `.revoked` | `key`, `by`, and `client` when there is one |

## Test

```sh
go test -count=1 ./internal/keys
go test -count=1 -tags=integration -run 'Key|LastUsed' ./internal/app
```

The second needs a running stack.

## Not finished

A user's own keys are made by `auth` (`POST me/keys`); `members` lists and revokes them.
