# internal/sess

Makes, renews and revokes sessions, their access and refresh tokens, and a browser's sign-in.

| File | What it does |
|---|---|
| `sess.go` | `Manager`: `Create`, `Open`, `Issue`, `Renew`, `Revoke`, `RevokeUser`, `Browser`, `Finish`, `Published` |

## Use

`app` builds a `Manager` for `auth` and for `members`. `Create` makes a session with tokens. `Open` then `Issue` is for a code that is exchanged later. `TestRenew_RotatesRefreshToken` in `auth` shows a renewal.

## Depends on

`domain`, `publish` (the records of users), `odin/pkg` (cache, queue). `auth`, `members`, `keys` and `app` import it.

## Rules

- No token is kept. The cache knows a refresh token and a cookie only by its hash.
- Every reason to refuse a renewal is the one error `invalid_grant`.
- What can fail for want of a store is read before the old token is taken.
- A renewal that has begun is finished when the caller leaves.
- Taking the old token is the one atomic step: of two renewals, one wins.
- A used token that comes again ends its session, except within 10 seconds (`retryWindow`).
- A revocation marks first and deletes second. `stillLive` looks for the mark after writing.
- A mark that cannot be read ends the session.
- A session begun after "sign out everywhere" is not touched by it.
- When a user's sessions were last ended is kept for as long as a session can live. `Create`, `Issue` and `Renew` look at it again, so a sign-in at the same moment is not missed.
- A token over 4096 bytes goes without `attrs`. If it is still too long, none is given.
- A session made `ByMark` has scopes that no user was asked about. `Create` looks for the mark again at its end, and `Renew` ends the session when the mark is gone.
- An event that cannot be published does not fail the call.

## Test

It has no test files. Its tests are in `auth`, `keys` and `members`.

```sh
go test -count=1 ./internal/auth ./internal/keys ./internal/members
```

`List` gives a user's sessions; `RevokeOthers` ends all but one, which `Kept` marks as outliving the ending.
