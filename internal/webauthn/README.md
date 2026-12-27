# internal/webauthn

Passkeys (W3C WebAuthn). The checks are those of `github.com/go-webauthn/webauthn`; this package sets what is required.

| Function | What it does |
|---|---|
| `New` | the relying party of the base address |
| `CreationOptions`, `Register` | adding a passkey |
| `RequestOptions`, `Assert` | signing in with one |

## Rules

- The user is verified, and the passkey is one the authenticator finds by itself.
- A signature counter that did not move on is refused, unless it has always been 0.
- The user handle must name the owner of the credential.
- The algorithm is that of the kept key.
- Every refusal is `ErrRefused`. A panic in the parsing is one too.
- The caller keeps the challenge data, uses it once and binds it to a transaction or a session.

## Test

```sh
go test -count=1 ./internal/webauthn
go test -run '^$' -fuzz FuzzRegister -fuzztime 200000x ./internal/webauthn
```

The tests use a software authenticator, `webauthntest`.
