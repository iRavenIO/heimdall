# internal/txn

Keeps the sign-in transaction, the authorization codes and the single-use tokens of mailed links, all in the cache.

| File | What it does |
|---|---|
| `txn.go` | `Manager`: the states of a transaction and the moves between them |
| `body.go` | `Answer`: what every transaction route answers |
| `links.go` | `Links`: codes, password reset and address verification |

## Use

`Start` makes a transaction. `Passed`, `SecondPassed`, `Verified` and `Allow` move it on to `ready`, and `Finish` ends it. `TestTransition_FirstToReady` shows the path.

## Depends on

`domain`, `odin/pkg`. `auth` and `app` import it.

## Rules

- A transaction lives 10 minutes (`Life`), however often it moves.
- `HeldBy` says who may act on a transaction. `Start` gives one of mode direct a secret and keeps only its hash. The moves do not check it: the caller does, first.
- Of two moves from the same step, one is taken. `Finish` gives a transaction to one caller only.
- `Body` holds nothing of the user or the address, so that a known and an unknown address look alike.
- A code works once. A second use names the session of the first, so that the caller can end it.
- Only the hash of a code or a link token is in a cache key.
- Of the verification tokens of one user and purpose, only the last one works.
- A registration that made no account looks like one that waits for its address, and never completes.

## Test

```sh
go test -count=1 ./internal/txn
```
