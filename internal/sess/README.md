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
- A token of the platform's own applications says in `identities_changed_at` since when somebody else may be able to sign in to the account. It is milliseconds since 1970, and 0 for never. **A token without it says that the time is not known, and a service that decides by the time has to refuse then.** It is not known in a token of an older release or of another application, and while the database has no leader.
  - The time rises when an identity of a provider is added or removed, when the password is reset by a mailed link, and when the account is claimed by whoever proved its address. No route lets an administrator set a password, a passkey or a second factor for an account that is there.
  - It does not rise when a person changes their own password, passkeys, second factor or address while signed in.
  - It does not rise when an administrator changes, switches or deletes a provider: that would end every confirmation at once. `odin.heimdall.config.changed` with the kind `provider` tells of it, with who did it, so a service can show that a provider was changed later.
  - **It does not rise when somebody who reads the person's mailbox signs in with a mailed code**, while `heimdall.signin.email_code.enabled` is on. A passkey or a provider on the account does not prevent this. The sign-in stands in the list of sessions, and the token and the event `odin.heimdall.user.signed_in` name it in `amr`: `otp`, and `mfa` beside it when a time-based code followed. That names one sign-in only and is no proof of who holds the account: whoever got in by a mailed code can add a passkey or a time-based code and come back with it, and the time does not rise then either.
  - Where a second person matters, leave mailed codes off, as they are by default, and let people sign in with a passkey or with a provider that asks for a second factor. If mailed codes must be on, each of these people needs a time-based code in Heimdall: it is asked for after a mailed code too.
  - It does not tell of an account that was made with a password. Who made it knows that password until the person changes it. Make the accounts of such people without a password: they get a link by mail and choose their own.
  - It does not tell of a removal or a reset before migration `0007`, or by a copy of the release before while an upgrade runs.
- A token of the platform's own applications says in `auth_time` when the person last proved who they are, in **seconds** since 1970. `identities_changed_at` is in milliseconds.
  - The time is the one that whoever checked the person states. For a password, a passkey, a mailed code and a time-based code that is Heimdall. For a provider it is the provider's own `auth_time` (up to a minute ahead of our clock counts as now, more is not known), unless a time-based code of Heimdall followed.
  - **`null` says that the time is not known, which is not the same as old.** A token without the claim is one of an older release, or of another application. A service that needs a recent sign-in refuses all of these, and can say which it was. It never takes `iat` in its place: that is the last renewal.
  - A renewal does not move it. A session made from the browser's kept sign-in has the time of that sign-in. The OpenID token of a session says the same time, and leaves the claim out when it is not known.
  - A service that wants a new sign-in refuses with `forbidden` and the reason `sign_in_again`. The page sends the person to `/heimdall/authorize` with `prompt=login`, which does not use the kept sign-in. Afterwards the page compares the user, since somebody else may have signed in.
- A token over 4096 bytes goes without `attrs`. If it is still too long, none is given.
- A session made `ByMark` has scopes that no user was asked about. `Create` looks for the mark again at its end, and `Renew` ends the session when the mark is gone.
- An event that cannot be published does not fail the call.

## Test

It has no test files. Its tests are in `auth`, `keys` and `members`.

```sh
go test -count=1 ./internal/auth ./internal/keys ./internal/members
```

`List` gives a user's sessions; `RevokeOthers` ends all but one, which `Kept` marks as outliving the ending.
