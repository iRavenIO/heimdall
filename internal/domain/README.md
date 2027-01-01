# internal/domain

The types and rules of Heimdall that touch neither a store nor HTTP.

| File | What it does |
|---|---|
| `records.go` | the records that other packages pass around |
| `roles.go`, `scopes.go` | the roles, their rank, who may give a scope to a key, and what a role with an end and the grants beside it give at a moment (`Held`) |
| `declared.go` | the scopes that the deployment declares |
| `signing.go` | the setting `heimdall.signing.uses`: what an entry must be, and a new public id and secret of a use |
| `email.go` | reads and normalises an address |
| `attributes.go` | the attributes that a token and a user's record carry |
| `password.go` | password rules and Argon2id hashing |
| `errors.go`, `ids.go` | Heimdall's error codes and id prefixes |

## Use

```go
address, err := domain.ParseAddress("Ann@Example.com") // address.Norm is "ann@example.com"
```

`TestAddress_NormalForm` shows the normal forms.

## Depends on

`odin/pkg/errs`, `golang.org/x/crypto/argon2` and `golang.org/x/text`. Most packages here import it.

## Rules

- No I/O.
- A package that answers with one of these error codes imports this package: `init` registers them.
- `ErrAddress` never holds the text that was refused.
- `Check` does the same work with no stored hash, so that the time tells nothing.
- A stored hash may ask only for bounded memory and time (`maxMemory`, `maxTime`, `maxLanes`).
- At most `HashesAtOnce` passwords are hashed at once; the program makes one `Hasher`.
- `properties` in `attrs.go` holds what Heimdall knows of single attributes. One marked `byPerson` is written, changed and removed only by a signed-in owner or administrator, or by a manager with the right for exactly this attribute; never by a key. Mark every attribute that lets its holder do something in a product. `brokkr_publish`, a boolean, lets a person offer a skill at Brokkr.
- A token and the record of a user carry an attribute only when the setting `heimdall.token.attribute_names` names it. A product reads a missing one as no.
- The scopes of the products up to Brokkr are in `keyScopes`. A service after them brings its scopes in the file that `ODIN_KEY_SCOPES_FILE` names, and `declared.go` reads it. The file cannot change a scope of the code or name one of a product in it. No scope of members, configuration, keys or the owner goes there.

## Test

```sh
go test -count=1 ./internal/domain
```
