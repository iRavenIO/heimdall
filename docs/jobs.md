# Jobs of other systems

GitHub Actions, GitLab and Kubernetes can give each job a signed statement of who it is (OpenID Connect). Heimdall trades such a statement for a credential of a bot. No key is stored at the other system.

1. An administrator makes a bot and gives it the scopes that the jobs need.
2. An administrator registers the other system at the bot, with a recent sign-in.
3. The job sends its statement and gets a credential for at most 60 minutes.

## Register a system

```http
POST /heimdall/v1/bots/{bot}/registrations
```

| Field | What it is |
|---|---|
| `name` | your own word for it |
| `issuer` | the address of the system, exactly as its statements write it |
| `audience` | a word of your own. The statement must be made for it. Use another one for each installation of Heimdall |
| `claims` | the claims that the statement must have, each with its exact value. There is no pattern and no wildcard |
| `scopes`, `minutes` | what a job gets, and for how long: 1 to 60 minutes, 15 if you leave it out |
| `private` | `true` when the issuer is inside a private network. Heimdall asks no private address without it |

- **Name the numbers, not the names.** A name can be given to somebody else later. The numeric ids of GitHub and GitLab cannot, and they stay when a repository gets another name.
- A bot can have several registrations, at most 20. So jobs of several repositories can work as one bot.
- To change a registration, send the whole of it with its `version` by `PUT`. A change, like an end by `DELETE`, ends every credential that came from it within 5 seconds.

## Get a credential

```http
POST /heimdall/v1/run-credentials/exchange
{"registration": "reg_...", "statement": "eyJ..."}
```

The answer holds `token`. Send it as `Authorization: Bearer <token>`.

- A statement is taken once, and not later than ten minutes after it was made. Ask for a new one each time.
- A refusal is always `401 invalid_grant`. Why it was refused stands at the registration, in `last_refusal`:

| Reason | What to do |
|---|---|
| `issuer`, `audience` | compare the field with `iss` and `aud` of the statement |
| `claim` | a registered claim is missing or has another value, for example another branch |
| `time` | the statement is over or older than ten minutes, or a clock is wrong |
| `used` | ask for a new statement |
| `unreachable` | Heimdall cannot read the keys of the issuer. It waits at most 5 seconds |
| `key`, `signature`, `form` | the statement does not come from this issuer, or is not signed with RS256 or ES256 |
| `suspended`, `scope` | the bot is suspended, or lost the scopes of the registration |

## GitHub Actions

`repository_owner_id`, `repository_id`, and `ref` or `environment` are required. Find the ids with `gh api repos/<owner>/<repository> --jq '.owner.id, .id'`.

```json
{
  "name": "Night build",
  "issuer": "https://token.actions.githubusercontent.com",
  "audience": "odin-production",
  "claims": {"repository_owner_id": "1234", "repository_id": "5678", "ref": "refs/heads/main"},
  "scopes": ["huginn.call"]
}
```

```yaml
permissions:
  id-token: write
steps:
  - run: |
      statement=$(curl -sSf -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=odin-production" | jq -r .value)
      token=$(jq -n --arg s "$statement" '{registration: "reg_...", statement: $s}' |
        curl -sSf -H 'Content-Type: application/json' -d @- https://odin.example.com/heimdall/v1/run-credentials/exchange | jq -r .token)
      echo "::add-mask::$token"
```

With `environment`, only jobs of that environment get in, so its reviewers decide.

## GitLab

`project_id` is required for gitlab.com. Add `ref` with `ref_type`, or `environment`.

```json
{
  "name": "Night build",
  "issuer": "https://gitlab.com",
  "audience": "odin-production",
  "claims": {"project_id": "5678", "ref_type": "branch", "ref": "main"},
  "scopes": ["huginn.call"]
}
```

```yaml
build:
  id_tokens:
    ODIN_STATEMENT:
      aud: odin-production
```

The job sends `$ODIN_STATEMENT`. GitLab makes it when the job starts, so send it within the first ten minutes.

## Kubernetes

The issuer is that of the cluster: `kubectl get --raw /.well-known/openid-configuration | jq -r .issuer`. Heimdall must be able to read that address and the keys that it names without a sign-in, over `https` with a certificate that Heimdall trusts. Set `private` when it is inside your network. Many clusters are not open like this until you set `--service-account-issuer` and allow the role `system:service-account-issuer-discovery`.

```json
{
  "name": "Worker",
  "issuer": "https://oidc.cluster.example.com",
  "audience": "odin-production",
  "claims": {"sub": "system:serviceaccount:work:night-build"},
  "scopes": ["huginn.call"],
  "minutes": 60
}
```

```yaml
volumes:
  - name: statement
    projected:
      sources:
        - serviceAccountToken: { audience: odin-production, expirationSeconds: 600, path: statement }
```

With 600 seconds the cluster writes a new statement before the old one is ten minutes old. Keep the credential for its whole time, because the same statement is not taken twice.
