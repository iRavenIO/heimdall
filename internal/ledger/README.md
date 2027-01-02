# internal/ledger

Tells Vör of what Heimdall did. The acts are in the [README of the repository](../../README.md#what-goes-into-the-ledger).

| File | What it does |
|---|---|
| `ledger.go` | the names of the acts, sign-ins, sessions, credentials of runs |
| `store.go` | `Store`: the store of Heimdall with a record before and after each write of a role, a key or a sign-in setting |
| `ledgertest` | a ledger for tests, and the record that an event becomes |

A new write of the store that gives or takes access belongs in `store.go`. Without it there the write happens and nobody is told.

`go test ./internal/ledger` needs nothing else. The tests with a database are in `internal/app/ledger_integration_test.go`. There every other test checks too that each act it did makes a record, and that the record holds no address and no secret.
