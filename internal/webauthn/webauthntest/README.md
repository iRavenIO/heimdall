# internal/webauthn/webauthntest

A passkey authenticator in software, for tests only. `New` makes one, `Register` and `Assert` answer the options of `webauthn`. Its fields let a test answer wrongly.

## Test

It has no tests of its own:

```sh
go test -count=1 ./internal/webauthn ./internal/auth
```
