# cmd/heimdall

The one program of Heimdall: its argument chooses a service (`auth`, `members`, `keys`), the migration, the version, or a link for somebody who cannot prove who they are.

| File | What it does |
|---|---|
| `main.go` | reads the argument, stops on SIGTERM or an interrupt, sets the exit code |

## Use

```sh
go run ./cmd/heimdall version
go run ./cmd/heimdall migrate
go run ./cmd/heimdall auth
```

All but `version` need the boot settings: `ODIN_NAME` (`dev` on a development stack), `ODIN_BASE_URL`, `ODIN_TENANT_ID`, `ODIN_HEIMDALL_DB_URL`, `ODIN_CACHE_URL`, `ODIN_QUEUE_URL`, `ODIN_KEYSERVICE_URL`, and `ODIN_KEYSERVICE_TOKEN_FILE` or `ODIN_KEYSERVICE_ROLE`. The test `TestAuth_StartsReadyAndStopsOnSIGTERM` shows `auth` running.

## Depends on

[`internal/app`](../../internal/app/README.md) and `odin/pkg/version`.

## Rules

- `password-link <address>` shows a link that sets the password of an account. Run it in the container of `auth`, with a terminal: `kubectl exec -it <pod> -- /heimdall password-link person@example.com`. The link goes to the terminal and into no log. It works once, for 15 minutes. Every use stands in the record as `odin.heimdall.user.password_link`. Give the link to nobody but the person of the account.
- `totp-off <address>` takes the time-based code off an account at once and ends its sessions. It is for an account that nobody else can ask for: the owner's. Run it as `password-link`, with a terminal; without one it does nothing.
- Exactly one argument, and one more for `password-link` and `totp-off`. Anything else prints the usage and exits with 2.
- A start that the installed release refuses exits with `version.ExitRefused`. Any other failure exits with 1.
- `version` needs no settings and no store.

## Test

```sh
go build ./...
go test -count=1 -tags=integration -run StartsReady ./internal/app
```

Run both from the root of the repository. The second needs a running stack.
