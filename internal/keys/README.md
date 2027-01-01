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


## The name of a key, for a service

A service that keeps a record of who did something knows a key by its id. With a key of its own that holds `heimdall.keys.name.read` it reads the name: `GET /heimdall/v1/keys/{id}/name` answers `{"id","name"}` and nothing else.

- Only an owner or an administrator gives the scope. A user's own key cannot hold it, and no role holds it: a person reads a key with `heimdall.keys.read`.
- The scope opens no other route of the keys.
- Heimdall keeps the row of a revoked key, so its name is still answered. An id that never was a key answers `404`.
- The name is in no token, no published record, no log line and no event.

## The scopes of Bifröst

`bifrost.call` and `bifrost.catalogue.read` are scopes of a product: a key of the installation can hold them, an application can be allowed them, and the token of an application that holds one tells the groups of the person.

- An owner, an administrator and a developer give them to a key.
- A user's own key cannot hold them.
- The permissions of Bifröst (`bifrost.connections.own`, `bifrost.catalogue.write` and the others) are of a signed-in person. No key and no application holds one.
- **A deployment can now declare 10 scopes for applications in its file, not 12.** A token holds at most 20 scopes, and these two took two of the places.

## Keys of programs that start work

A program of the organisation, such as a build, has an installation key. Four scopes are for it. Only an owner or an administrator gives one, and a user's own key cannot hold any of them.

- `dagr.schedule.read` reads the schedules of Dagr. `dagr.schedule.run` starts a schedule that names the key, and gives no other permission of Dagr.
- **No key and no other application holds a permission of Dagr that writes.** Making, changing and confirming a schedule are a person's own acts. A key with `dagr.schedule.write`, `dagr.stop` or `dagr.setup` cannot be made, and the file of the deployment cannot declare one.
- `sleipnir.run` lets the key make runs of its own key client, read their state and stop them. It reads no content of a run. `huginn.ceiling.run` lets it set the ceiling of one run at Huginn.
- Neither gives `act_for_user`: such a key acts for no person. Reading every run, `sleipnir.run.read_all`, is a permission of an owner and an administrator, and no key holds it.
- Sleipnir, Huginn and Dagr decide what a scope opens. Heimdall only says who may make a key with it.

## Test

```sh
go test -count=1 ./internal/keys
go test -count=1 -tags=integration -run 'Key|LastUsed' ./internal/app
```

The second needs a running stack.

## Not finished

A user's own keys are made by `auth` (`POST me/keys`); `members` lists and revokes them.
