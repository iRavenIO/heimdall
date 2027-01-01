# internal/publish

Writes what other products read of Heimdall from the cache: a user's sealed mail address, a key's record, the record of an active user, the origins of the clients and the list of the groups.

| File | What it does |
|---|---|
| `mail.go` | records `heimdall:mail:<user id>`: `Put`, `Remove`, `Heal` |
| `key.go` | records `heimdall:key:<hash>` and the set of hashes: `Put`, `Remove`, `Hashes` |
| `run.go` | entries `heimdall:run:<service>:<run>`, the id of the grant of a run: `Put`, `Has`, `Remove` |
| `signing.go` | records `heimdall:signing:<service>:<public id>` of signing keys and the set of public ids of each service: `Put`, `Remove`, `PublicIDs` |
| `groups.go` | record `heimdall:groups`: `Refresh` |
| `names.go` | record `heimdall:names`, the names of groups and keys by id: `Refresh` |
| `user.go` | records `heimdall:user:<id>` and the split set of their ids: `Publish`, `Refresh`, `Remove`, `Pass` |

## Use

`app` builds `Mail` with the cache and the sealer, and `Key` with the cache. `TestMailRecord` shows the mail record. A handler gets `User` from `sess.Manager.Published`; `app` builds one for the upkeep.

## Depends on

`domain`, `mailreq` (the sealing key), `odin/pkg/cache`. `auth`, `keys` and `app` import it.

## Rules

- These records are read by other products. A change of their form is a change for them.
- The list of groups is read at strong consistency, written, and read again, until what was read is what was written.
- A mail address is stored only sealed, bound to its user by `AAD`.
- The records have no expiry, except the entry of a run, which ends with its last token. Whoever takes a user or key away removes the record.
- A key's hash goes into the set before its record is written, so that no record is outside the set.
- `Heal` writes only records that are missing.
- A user's record holds role, groups and the attributes a token carries: no name, no address.
- A user is read again after the record is written. A user who is not active, or cannot be read again, has no record.

## Test

```sh
go test -count=1 ./internal/publish
go test -count=1 -tags=integration -run KeyRecord ./internal/app
```

The second needs a running stack and tests the key records.
