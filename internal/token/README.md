# internal/token

Holds Heimdall's signing keys, signs tokens with them and lists the public keys.

| File | What it does |
|---|---|
| `signer.go` | `Signer`: load, sign, list public keys, rotate |
| `rotate.go` | checks hourly, in one copy at a time, whether a new key is due |

## Use

`app` builds a `Signer` with a `Store`, a `Sealer` and a clock. In the service `auth` it runs `Load` and `Run`; in `keys` it runs `RunRotation`. `TestRotation_OldTokensStayValid` shows a rotation.

## Depends on

`domain`, `odin/pkg`. `auth` and `app` import it.

## Rules

- A private key is unsealed only in memory. Only the sealed form goes to a store.
- A public key comes from the opened private key, never from the row, so that a write to the table adds no trusted key.
- A sealed key is bound to its id. `SealingKey` and that binding stay as they are, or stored keys do not open.
- A new key is published 24 hours before it signs. An old one stays listed for 24 hours after it retires.
- A row that does not open does not take the other keys out of use.
- Of two copies that start together, only one first key is kept.

## Test

```sh
go test -count=1 ./internal/token
go test -count=1 -tags=integration -run 'FirstKey|Rotation' ./internal/app
```

The second needs a running stack.

## Not finished

No route or command rotates a key on demand.
