# internal/app

Starts each service of Heimdall: it reads the boot settings, opens the stores and joins the parts.

| File | What it does |
|---|---|
| `app.go` | boot settings, roles and permissions, `migrate`, serving, upkeep of the published records, shutdown |
| `openapi_test.go` | holds `openapi.yaml` against the routes that are registered |
| `*_integration_test.go` | every test that needs tables |

## Use

`cmd/heimdall` calls `Run(ctx, service)` with `auth`, `members`, `keys` or `migrate`. A service answers on `ODIN_HTTP_ADDR` (`:8080`) and on `ODIN_INTERNAL_ADDR` (`:8081`), which has `/healthz`, `/readyz` and `/metrics`. Also read: `ODIN_TRUSTED_PROXIES` (1), `ODIN_LOG_LEVEL`, and the files that a deployment names: `ODIN_TOOL_CLIENTS_FILE` (`auth`), `ODIN_SIGNIN_PROVIDERS_FILE`, `ODIN_APP_CLIENTS_FILE` and `ODIN_USER_ATTRIBUTES_FILE` (`members`).

## Depends on

Every other package here but `memstore`, the root package and `odin/pkg`. `cmd/heimdall` imports it.

## Rules

- A new route goes into `openapi.yaml` too. `TestOpenAPI_AgreesWithRoutes` fails otherwise.
- `open` opens every store with the name of the installation (`ODIN_NAME`), and `odin/pkg` puts the name into each. No other code writes it or opens a store; `TestInstallation_OnePlaceOpensTheStores` fails on one that does.
- `migrate` makes the streams that are everybody's, never those of Saga.
- Heimdall is always on and does nothing else when a product is off (`TestInstallation_ProductsThatAreOff`).
- The tenant is put into the text of the migrations, so `ODIN_TENANT_ID` must match `tenantForm`.
- `auth` is ready only with a signing key loaded.
- The public handler of `auth` is wrapped in `auth.Wrap`.
- At shutdown `/readyz` fails first, then requests end, then `jobs.Wait` runs, then the queue and the cache close.
- Background work runs on its own context, so that it outlives the running requests.
- The tests that need tables stay in this package: they share the table names and must run one after another.

## Test

```sh
go test -count=1 ./internal/app
go test -count=1 -tags=integration ./internal/app
```

The second needs a running stack. It does not run if the database already holds tables of Heimdall.
