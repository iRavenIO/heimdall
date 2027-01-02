# internal/runs

Makes and ends the credentials of runs: short tokens with which one run of an agent or a program acts for one user. It belongs to the service `auth`, which has the signing keys.

| File | What it does |
|---|---|
| `runs.go` | `Handlers`, the routes under `/heimdall/v1/run-credentials`, and `Upkeep` |
| `bot.go` | the credential of a bot that signed in, and of a job that works as one |
| `leave.go` | the credential of a run for a person who is away, by a leave that they gave |

## Use

`app` builds `Handlers` and calls `Register` in the service `auth`. The upkeep of the service `keys` calls `Upkeep` every minute. `TestRun_ACredentialForOneRun` shows a credential that is made and then accepted.

## Depends on

`store`, `publish`, `domain`, `sess` (for `Finish`), `odin/pkg/credential`, which checks the token. `app` imports it.

## Rules

- A grant is a row of `heimdall_run_grant`. A token names its row, and is good while the cache entry of the run names the same row. So the end of a run ends all its tokens, and a run that begins again takes none of the older ones.
- `POST` has no `httpx.Idempotent`: it would keep the token in the cache. A repeat finds the row that is there.
- The row is written first, then the entry, and then the row is read again. If the run was ended meanwhile, the entry is taken back.
- The limits of a run that was started by a run are part of the statement that writes its row, so many calls at once cannot pass them.
- The credential of a bot is that of a run whose service is the client id of the bot and whose run is its key with a count. The count goes up when all its credentials end, because a service remembers the grant of a run for some seconds.
- A run that came from the key of a bot, also one that a service began for the bot, names that key as its source. It ends with the key, and with a right that the bot loses.
- A run from a leave names the leave as its source, and ends with it. It is renewed by the leave alone. Two sources cannot share a run that is there: the second is refused with `in_use`.
- The user is read from the database at every token, not from the cache.
