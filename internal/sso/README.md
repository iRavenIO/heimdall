# internal/sso

The authorization code flow with outside providers, with PKCE and a nonce. It says who signed in; `auth` decides which user that is.

| Function | What it does |
|---|---|
| `New` | the flow of a running installation, through `netguard` |
| `Begin`, `Finish` | the way to the provider and back |
| `Test` | fetches the discovery document and the keys |

## Rules

- A token is taken only with a good signature by an asymmetric key of the provider, the right `iss`, `aud` (and `azp`), `exp` and `nonce`.
- An address is verified only when the provider vouches for it: Google for `@gmail.com` and hosted domains (`hd`), GitHub for its primary verified address, Apple and `oidc` by `email_verified`, Microsoft never.
- A private address only while `odin.net.allow_private` is on; never loopback, link-local or metadata; no redirect, ten seconds, one megabyte.
- Only the kind `oidc` with `Provider.GroupsClaim` reads the groups of the person, from the identity token alone: a list of strings, or one string. Empty names are dropped and equal names counted once. A claim that is missing, has another form, or names more than `MostGroups` (200) gives `GroupsKnown` false, and the sign-in goes on.
- `ErrUnavailable` is a provider that fails; `ErrRefused` is an answer that proves nothing.

## Not proven

Read from public documents: Google's rule for addresses, Microsoft's common issuer and its warning against the address claim, Apple's secret and form post. Not proven by a document read here: that Apple sends `email_verified` as a text or a boolean and the name only the first time, and that GitHub's numeric id is never given to another account. No real provider was called.

## Test

```sh
go test -count=1 ./internal/auth
```

`ssotest` is a fake issuer.
