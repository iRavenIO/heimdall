# scripts

The release check of Heimdall and its tests.

| File | What it does |
|---|---|
| `check-release.sh` | refuses a tag whose number does not fit what the release does to stored forms |
| `check_release_test.go` | runs the script in a repository made for the test |

## Use

```sh
scripts/check-release.sh 0.2.1
```

Run it in the repository. If the tag does not exist yet, the present commit is checked. It exits with 0 if the number fits, 1 if not, and 2 if the tag has the wrong form.

## Depends on

`bash`, `git`, `awk` and a `sort` that has `-V`. It reads `migrations/` and `forms.txt`.

## Rules

- `migrations/released.txt` holds the checksum of every released migration. Before a tag, `scripts/check-release.sh --record` adds the new ones; it refuses when an old one has changed. Commit the file.
- A migration that was in an earlier tag never changes and is never removed.
- A patch release adds no migration and changes no line of `forms.txt`. Otherwise raise the minor number.
- The tests clear the machine's own git settings, so that they cannot affect the result.

## Test

```sh
go test -count=1 ./scripts
```

`TestPatch_WithANewMigrationFails` shows a refusal. Without `git` the tests are skipped.

## Before forms.txt

A release that had no `forms.txt` is compared by its migrations alone.
