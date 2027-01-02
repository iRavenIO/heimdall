# internal/auth

The service `auth`: sign-in, registration, password reset, the first owner and OpenID Connect.

| File | What it does |
|---|---|
| `routes.go` | `Handlers` and the routes |
| `signin.go` | start, read, consent and finish of a transaction; `own`; email code, passkey sign-in, second factor |
| `factor.go` | what the sealed time-based code holds and what passes it |
| `claim.go` | what goes when an address is proved for the first time |
| `sso.go` | signing in by an outside provider; which user that is |
| `bots.go` | the grant `client_credentials`, by which a bot signs in |
| `account.go` | a user's own account: profile, password, address, identities, sessions, keys, export, deletion |
| `ownapp.go` | what an application marked as the installation's own may do; the file that Apple asks for |
| `me.go` | a user's own passkeys and time-based code |
| `password.go` | password sign-in, forgotten and reset password |
| `register.go` | register, resend and verify |
| `authorize.go` | authorize and logout, the two cookies |
| `oidc.go` | token, userinfo, revoke, discovery, key list, `Wrap` |
| `install.go` | the first owner |
| `jobs.go` | work that goes on after an answer |

## Use

`app` builds `Handlers`, calls `Register` on the router and wraps the public handler in `Wrap`. See [`app`](../app/README.md). `TestSignIn_PasswordToFinish` shows a whole sign-in.

## Depends on

`domain`, `sso`, `sess`, `txn`, `token`, `throttle`, `publish`, `mailreq`, `store` (for `NewUser`). `app` imports it.

## Rules

- `register`, `resend` and `forgot` answer alike for every address. What depends on the account runs after the answer.
- A place in `Jobs` is taken before anything is changed. With no place the request is refused; no job is dropped.
- A wrong password, an unknown address and a suspended user take the same steps and get the same answer.
- A transaction is used only by whoever began it: the browser with its cookie (mode `oidc`), or the program with its `transaction_secret` (mode `direct`). A new route that takes a transaction embeds `proof` in its body and calls `own` before anything else. `TestSecret_EveryRouteOfTheRouter` fails until the route is listed there.
- The transaction secret is answered by `signin/start` only, and is in no log, event, error or address.
- `authorize` and `logout` send a browser only to a registered address.
- `authorize` takes `max_age=<seconds>` as OpenID Connect describes it. A kept sign-in that is older, or whose time is not known, is not used: the person signs in again before a code is given. `prompt=login` asks for that in every case.
- The token route takes `resource=<base>/bifrost` (RFC 8707) with a refresh token of the console or the portal. The access token is then for Bifröst alone. Every other value, client and grant is refused with `invalid_target` before the refresh token is taken, so the token can be used again. A request without `resource` is answered as before.
- A revoke or a logout that has arrived is finished when the caller leaves.
- A password reset writes the password and ends the sessions, even if the caller leaves.
- The key list is never answered empty: services would keep it.
- `email-code/send` answers and counts alike for every address. A code is kept as a hash, and its tries are counted before it is compared.
- A password that somebody else set gives no code, session or token. The sign-in takes a new one first (`new_password`), and getting in by another way removes the given one. A way to sign in by a password reads the mark and the hash together with `Users.Password`.
- A passkey challenge, a time-based step and a recovery code pass once.
- A confirmed time-based code is removed only with a code, or within 10 minutes of a sign-in, and is never written over.
- When somebody else asked to take the code off (see `members`), a proved code or recovery code stops that, and so does the person with `DELETE /heimdall/v1/me/totp/removal`. The account card shows the time in `totp_off_at`.
- The `me` routes refuse a key and a session that has ended.
- Another application reaches a `me` route only with the claim `own_app`, and only one registered with `withOwnApp`. That function goes when `authz.Rule` can say it.
- A sign-in with an application's own screens gives `openid email profile`; a client marked `own_app` gets its whole list. `/authorize` asks for consent, marked or not.
- What would let a stolen token keep or take an account, or lock its person out, asks for the password or a recent sign-in.
- A deletion ends the sessions last, so that it can be asked again. Every step is safe to repeat.
- A sign-in by a provider is finished only in the browser that began it, and its `state` is used once.
- The groups that a provider names are set (`SyncGroups`) after the user is known and before the sign-in passes, and only when the claim could be read. A change is followed by `account.Steps.GroupsChanged`, as a change by hand is.
- The provider and its subject say who a person is. An address joins an account only when the provider vouches for it.
- A way to sign in is added or removed only after a sign-in under 10 minutes old, or with a time-based code, and the person is mailed.
- An address proved for the first time by email code, reset link or a late registration link loses what was put on it. The address is marked verified last.

## Test

```sh
go test -count=1 ./internal/auth
```

It needs no running stack.
