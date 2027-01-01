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
- A role with an end, and a grant to one member, are in the token only while they hold. The token ends with the first of them, so that none of them is used after its end.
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
  - **It also rises whenever a way to sign in is added by somebody of whom only the mailbox is proven.** That is a session with `otp` in `amr` and no `mfa`: it began with a mailed code and no time-based code followed. A way to sign in is a passkey, a time-based code when it is confirmed, a first password, and a new address when it is confirmed. For the address it counts how the session began that asked for it.
  - In every other session it does not rise when a person changes their own password, passkeys, second factor or address. A password that is changed with the old one never raises it.
  - It does not rise when an administrator changes, switches or deletes a provider: that would end every confirmation at once. `odin.heimdall.config.changed` with the kind `provider` tells of it, with who did it, so a service can show that a provider was changed later.
  - **It does not rise by a sign-in with a mailed code alone**, while `heimdall.signin.email_code.enabled` is on. Whoever reads the person's mailbox can sign in so, also when the account has a passkey or a provider. The sign-in stands in the list of sessions, and the token and the event `odin.heimdall.user.signed_in` name it in `amr`. So a service where a second person matters needs two checks: it refuses `otp` without `mfa`, and it refuses a confirmation that is older than the time.
  - Where a second person matters, better leave mailed codes off, as they are by default, and let people sign in with a passkey or with a provider that asks for a second factor. If mailed codes must be on, a time-based code in Heimdall helps: it is asked for after a mailed code too.
  - It rises when a person chooses their own password in place of one that somebody else set. It does not tell who chose: whoever made the account can do that too. Make the accounts of such people without a password: they get a link by mail and choose their own. Nor does it tell of an account that was made with a password before migration `0008`.
  - It does not tell of a removal or a reset before migration `0007`, or by a copy of the release before while an upgrade runs.
  - Nor does it tell of a way to sign in that was added after a mailed code before the release that brought this rule, or through a copy of the release before while an upgrade runs. That holds for a new address too when such a copy opens its link.
  - A link for a new address that the release before sent does not say how its session began. It raises the time in every case.
- A token of the platform's own applications says in `auth_time` when the person last proved who they are, in **seconds** since 1970. `identities_changed_at` is in milliseconds.
  - The time is the one that whoever checked the person states. For a password, a passkey, a mailed code and a time-based code that is Heimdall. For a provider it is the provider's own `auth_time` (up to a minute ahead of our clock counts as now, more is not known), unless a time-based code of Heimdall followed.
  - **`null` says that the time is not known, which is not the same as old.** A token without the claim is one of an older release, or of another application. A service that needs a recent sign-in refuses all of these, and can say which it was. It never takes `iat` in its place: that is the last renewal.
  - A renewal does not move it. A session made from the browser's kept sign-in has the time of that sign-in. The OpenID token of a session says the same time, and leaves the claim out when it is not known.
  - A signed-in person can prove who they are again without a new session: `POST /heimdall/v1/me/proof` with the password, or with a time-based code where the account has one. That moves the time for this session, for as long as the session lives, and `amr` gets `pwd` or `mfa` beside what it says. After `pwd` it no longer names `mfa` or `passkey` from before, since `auth_time` is then not theirs. The next renewal brings both into the token. `otp` stays, so "`otp` without `mfa`" still names a session whose person proved no second factor.
  - A service that wants a new proof refuses with `forbidden` and the reason `sign_in_again`. The page asks `GET /heimdall/v1/me/proof` what the person can prove themselves with. The act that was refused is then sent with a new `Idempotency-Key`, since the refusal is kept with the old one. The route is for the console and the portal; another application of the installation's own uses a new sign-in. For a passkey or a mailed code it sends the person to `/heimdall/authorize` with `prompt=login`, which does not use the kept sign-in. Afterwards the page compares the user, since somebody else may have signed in.
- `RenewFor` with an audience makes an access token for one product alone: `aud` holds that product and nothing else, and the token lives 5 minutes (`AudienceLife`). Its `cid`, `sub`, `sid` and `auth_time` are those of the session. The shared check of `odin/pkg/credential` refuses it at every other product, and takes it at that product only from a person in the console or the portal. The caller decides whether the client may ask for the audience; this package does not.
- A token over 4096 bytes goes without `attrs`. If it is still too long, none is given.
- A session made `ByMark` has scopes that no user was asked about. `Create` looks for the mark again at its end, and `Renew` ends the session when the mark is gone.
- An event that cannot be published does not fail the call.

## Test

It has no test files. Its tests are in `auth`, `keys` and `members`.

```sh
go test -count=1 ./internal/auth ./internal/keys ./internal/members
```

`List` gives a user's sessions; `RevokeOthers` ends all but one, which `Kept` marks as outliving the ending.
