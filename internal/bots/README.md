# internal/bots

Checks the public keys of bots and the statements that they sign (RFC 7523). It keeps nothing.

| File | What it does |
|---|---|
| `bots.go` | `ParseKey` reads a public JWK, `Check` judges a statement, `Claimed` reads whom a statement names without a proof |

## Use

`auth` checks a sign-in with it, and `members` the registration of a key. `TestCheck_Refusals` lists what is refused and why.

## Depends on

`store`, `golang-jwt`. `auth` and `members` import it.

## Rules

- The kind of the key decides how a statement must be signed, never the statement.
- `Check` does not know whether a statement came before. Its caller must take `Once` with a write that only one can win.
- The reason of a refusal is for the owner of the bot. It never goes into an answer to the caller.
- `testdata/vectors.json` was made with another library. It holds public keys only.
