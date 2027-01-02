# internal/jobs

Checks the signed statement with which an outside system, such as GitHub Actions, says who a job of it is. [docs/jobs.md](../../docs/jobs.md) tells how it is used.

| File | What it does |
|---|---|
| `jobs.go` | `Issuers.Check` judges a statement for a registration and reads the keys of issuers. `Lacking` names the claim that a registration must have |

## Use

`auth` trades a statement for a credential with it, and `members` checks a registration. `TestCheck` lists what is refused and why.

## Depends on

`store`, `sso` (for `Bounded`), `odin/pkg/netguard`, `go-jose`, `golang-jwt`. `auth`, `members` and `app` import it.

## Rules

- What costs nothing is checked before the keys are read, so a statement for somebody else makes no request.
- The keys of an issuer are kept for an hour. For a key that is not there they are read again at most once a minute, and after a failure not for ten seconds.
- A request waits at most 5 seconds for an issuer. Nobody waits for the issuer of somebody else.
- `Check` does not know whether a statement came before. Its caller must take `Once` with a write that only one can win.
- The reason of a refusal is for the administrators. It never goes into an answer to the caller.
