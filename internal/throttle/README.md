# internal/throttle

Limits how often something is tried: sign-in starts, registrations, mails and wrong passwords.

| File | What it does |
|---|---|
| `throttle.go` | the table of limits and `Limiter`, which counts in the cache |

## Use

```go
ok, retry, err := throttle.Limiter{Cache: client}.ResetMail(ctx, addressNorm)
```

For a password, `Password` gives a `Try`. Call `Failed` or `Succeeded` on it. A nil `Try` with no error means refused. `TestThrottle_WrongPasswords` shows it.

## Depends on

`odin/pkg/cache`. `auth` and `app` import it.

## Rules

- A cache key never holds an address, only its hash (`Address`).
- An IPv6 address counts by its first 64 bits (`Network`).
- If the cache does not answer, the caller gets an error and does not go on.
- Only failed password tries count. A try holds one of ten places while it runs, so that tries at the same moment cannot pass the limit.
- A count at the limit refuses even when the block entry is missing.
- Every count has a lifetime.

## Test

```sh
go test -count=1 ./internal/throttle
```
