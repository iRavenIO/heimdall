# cmd

The programs of Heimdall. There is one.

| Directory | What it is for |
|---|---|
| [`heimdall`](heimdall/README.md) | the one program; its first argument chooses the service or the migration |

## Use and test

```sh
go run ./cmd/heimdall version
go build ./...
```

The integration tests in [`internal/app`](../internal/app/README.md) build the program and start it.

## Depends on

[`internal/app`](../internal/app/README.md) and `odin/pkg/version`. `make build` builds `bin/heimdall` from here.

## Rules

- A program here holds no logic. It reads its argument, calls `app.Run` and sets the exit code.
- The release number is set at build time, in `version.Release` (see the `Makefile`).
