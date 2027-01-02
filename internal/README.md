# internal

All Go code of Heimdall except the program and the settings. Go lets no other module import it.

| Directory | What it is for |
|---|---|
| [`app`](app/README.md) | starts the services and joins the parts |
| [`auth`](auth/README.md) | the routes of the service `auth`: sign-in, registration, OpenID Connect |
| [`bots`](bots/README.md) | the public keys of bots and the statements they sign |
| [`members`](members/README.md) | the routes of the service `members`: roles and invitations |
| [`keys`](keys/README.md) | the routes and upkeep of the service `keys` |
| [`signers`](signers/README.md) | signing keys: their routes and upkeep, in the service `keys` |
| [`sess`](sess/README.md) | sessions and their tokens |
| [`txn`](txn/README.md) | the sign-in transaction, codes and mailed links |
| [`token`](token/README.md) | signing keys |
| [`throttle`](throttle/README.md) | limits on tries |
| [`publish`](publish/README.md) | records that other products read from the cache |
| [`mailreq`](mailreq/README.md) | asks Odin's mail service for a mail |
| [`ledger`](ledger/README.md) | tells Vör, the ledger, of roles, keys, sign-ins and credentials |
| [`store`](store/README.md) | every rqlite statement |
| [`domain`](domain/README.md) | types and rules with no store and no HTTP |
| [`sso`](sso/README.md) | speaks to outside sign-in providers |
| [`account`](account/README.md) | what ends an account, and what brings its keys back |
| [`totp`](totp/README.md) | the time-based code and the recovery codes |
| [`webauthn`](webauthn/README.md) | passkeys |
| [`memstore`](memstore/README.md) | stands in for the database and the key service in tests |

## Use and test

```sh
go test ./internal/...
```

The tests that need a running stack have the tag `integration` and are in [`app`](app/README.md).

## Depends on

`github.com/iRavenIO/odin/pkg` and the root package (settings and migrations). `cmd/heimdall` imports `app`.

## Rules

- `domain` does no I/O.
- rqlite statements are only in `store`.
- No token, key or password is kept or logged in plain form.
