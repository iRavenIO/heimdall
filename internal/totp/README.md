# internal/totp

The time-based code of RFC 6238 (SHA-1, six digits, 30 seconds) and the recovery codes, with the standard library.

| Function | What it does |
|---|---|
| `NewSecret`, `URI` | a secret of 20 bytes and its `otpauth://` address |
| `Match` | the step a code belongs to: the present one, or one before or after |
| `NewRecoveryCodes`, `RecoveryHash` | ten codes and their hashes |

## Rules

- The package keeps nothing. `auth` seals the secret, lets a step pass once and counts the tries.
- Only the hash of a recovery code is kept.

## Test

```sh
go test -count=1 ./internal/totp
```
