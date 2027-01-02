# Heimdall

Sign-in for an Odin installation: accounts, OpenID Connect, members and their roles, and keys for programs.

Heimdall is the part of Odin that knows who somebody is. Odin is a self-hosted platform for one tenant that gives an application sign-in, a model gateway, traces, and each user's own encrypted data. This repository is for the people who run an installation and for the people who work on Heimdall. What Odin does and how to run it is on [odin.iraven.io](https://odin.iraven.io).

## What it does

- Sign-in with a password, a mailed code, a passkey or an outside provider (Google, GitHub, Apple, Microsoft, or any OpenID Connect provider), and a time-based code as the second factor.
- OpenID Connect for your own applications, with a page of consent for scopes.
- Sign-in with an application's own screens, for a client that the installation allows it.
- Members of the installation with roles, invitations, users, groups and attributes.
- [Signing keys](docs/signing-keys.md): a secret that a person signs with and never sends, which one named service can read.
- Keys for programs: of the installation, and of a user. A key of the installation can belong to a named [key client](internal/keys/README.md#key-clients) that outlives it.

There are no routes for devices. No real outside provider was called by a test: the tests use a provider of their own ([`internal/sso`](internal/sso/README.md) says what was read and what was not proven).

## What you need

- Go 1.27.
- `staticcheck`, for `make check`.
- To run the program: rqlite, Valkey, NATS with JetStream, a key service with the transit engine (OpenBao or Vault), and the program `odin` for settings and mail. The development stack in [`dev/` of `odin`](https://github.com/iRavenIO/odin/tree/main/dev) has the stores.

## Build and run

```sh
make build
./bin/heimdall version
```

To run it against the development stack, clone [`odin`](https://github.com/iRavenIO/odin) beside this repository and start the stack with `../odin/dev/up.sh` (it uses Docker Compose). Then:

```sh
set -a; . ../odin/dev/stack.env; set +a
bin/heimdall migrate
bin/heimdall auth
```

The program has three services, `auth`, `members` and `keys`; each is started on its own. [`cmd/heimdall`](cmd/heimdall/README.md) lists the settings they read.

The `Dockerfile` makes the container for amd64 and arm64; its first lines show the command. The image has no shell, runs as user 65532 and writes only into the folder of [the ledger](#what-goes-into-the-ledger).

## Accounts made for others

`POST /heimdall/v1/users` makes an account for a person.

- **Better without a password.** The person gets a link by mail and chooses their own. This needs a mail server.
- With a password, that password is good for one thing: choosing a new one at the first sign-in. Until then there is no session and no token. `sign_in.password_given` in `GET /heimdall/v1/users/{id}` says that it still waits. It is removed when the person first gets in by another way.
- **This does not prove who did the first sign-in.** Whoever made the account can do it and choose the password. The person then notices that the password they were given does not work. So ask the person before you confirm such an account.
- A script cannot sign in with such an account. A program uses a key.
- An application with its own sign-in screens sees the state `new_password`. One that does not know it and calls `signin/finish` gets `new_password_required`, with a sentence to show: the person chooses the password on the sign-in page of the installation, and then signs in to the application.
- Of an account from before migration `0008` it is not known who set the password. It is not touched.
- **While old and new copies run side by side** during an upgrade, an old copy lets a given password in, and an account that it makes gets no mark. A session that it began goes on until it ends by itself. Who chooses a password through an old copy is asked for another one later, or loses it when they next get in by another way; a link for a forgotten password helps. So make no accounts for others during an upgrade.

The first owner is asked for nothing: that password is their own.

## An auditor

An auditor is somebody from outside who reads for a time. `PUT /heimdall/v1/members/{id}` with the role `auditor` needs `expires_at`, at most 366 days ahead. From that moment on the role gives nothing: the token names a role only while it holds and never outlives it, and the row goes within a minute.

- The role opens no route of Heimdall. What an auditor reads is each product's to say: a product registers the permissions of the role `auditor` with `authz.RegisterRole`.
- The owner may let one auditor hold `vor.content.read` or `vor.identity.read` beside the role, each until an end of its own: `PUT` and `DELETE /heimdall/v1/members/{id}/grants/{permission}`. The token names such a grant in `rights`, and a product that registered it with `authz.RegisterGrant` lets that one auditor in. A grant never outlives the role.
- A grant or a role that is taken back, or whose end is moved earlier, ends the sessions of the auditor.
- An auditor makes no key of the installation, and an invitation cannot carry the role.

## Groups from the directory of the organisation

An organisation keeps who belongs to which team in its own directory. A provider of the kind `oidc` can carry that to Heimdall, so that no second list is kept by hand.

- An administrator names the claim of the identity token that holds the groups (`groups_claim`, often `groups`), and adds to `scopes` the scope that makes the provider send it. Off until the claim is named. Heimdall asks the provider for nothing beyond the token.
- The table of the provider (`groups`) says which outside group is which group of Heimdall. A name that the table does not hold gives nothing. A claim never makes a group and never gives a role.
- At each sign-in through the provider, the groups that came from it are set anew: what the claim no longer names goes, what it names and the table knows comes. The token of that sign-in has them already.
- A group given by hand stays, and a sign-in never changes it. When an administrator names the groups of a user (`PATCH /heimdall/v1/users/{id}` with `groups`), those are by hand from then on.
- `GET /heimdall/v1/users/{id}` answers `groups_from`: for each group that came from a provider, the id of that provider.
- A person who signs in another way keeps the groups from their last sign-in through the provider, until an administrator takes them away.
- A claim that is missing, is no list of names, or names more than 200 groups changes nothing, and the sign-in still works.
- A provider that is deleted takes its table and the memberships that came from it along. A group that is deleted goes out of every table.

## A lost time-based code

A person who lost the device of their time-based code, and the recovery codes, cannot sign in. Nobody takes the code off at once.

- An owner or an administrator asks: `POST /heimdall/v1/users/{id}/totp/removal`, after a sign-in less than 10 minutes old. Not for themselves, not for the owner, and not with a key.
- It waits 24 hours. The person gets a mail where mail is set up; the answer says whether it was sent, so that the one who asked tells them otherwise.
- In that time it stops when the person signs in with the code or a recovery code, when the person calls `DELETE /heimdall/v1/me/totp/removal`, or when the owner or an administrator calls `DELETE /heimdall/v1/users/{id}/totp/removal`.
- After the 24 hours the code and its recovery codes are gone and the sessions of the person end. The password, the passkeys and the role stay.
- For the owner's own account, whoever runs the installation uses the command: `kubectl exec -it <pod> -- /heimdall totp-off person@example.com`. It works at once, and only with a terminal.

## Strong keys

Products decide by group and by attribute who may do what. A key with `heimdall.users.write` changes the groups and attributes of people, and one with `heimdall.groups.write` makes and removes groups. **So a key with one of these scopes decides over access by group and attribute in every product, and is as strong as an administrator there.** This is meant so.

- Only an owner or an administrator can make such a key. Give it only to a program that must manage people, with a date on which it expires.
- The one exception is an attribute that only a person may write, such as `brokkr_publish`. No key sets, changes or removes it.
- `GET /heimdall/v1/key-scopes` marks these scopes with `strong`, so that a page can warn before such a key is made.

**A key for one thing.** Two scopes open a service for one thing only, which stands behind a colon. Only an owner or an administrator gives them, and only to a key of the installation. Without the thing they are refused.

| Scope | What it opens | What may stand behind the colon |
|---|---|---|
| `odin.settings.read:huginn` | which settings of this product changed | a product |
| `forseti.kinds.write:run` | the schema and the keys of this kind of document | a small letter, then small letters, digits and `_`, 32 in all |

### Jobs without a key

A job of GitHub Actions or GitLab, or a pod of Kubernetes, can work as a bot with the signed statement that its system gives it, and no key is stored there. See [Jobs of other systems](docs/jobs.md).

## While you are away

A service gets the credential of a run with your access token. A run that starts by the clock has none. For that you give the service a leave:

```http
POST /heimdall/v1/me/leaves
{"client": "kcl_...", "name": "sort-mail", "scopes": ["huginn.call", "muninn.user"], "until": "2027-06-30T00:00:00Z"}
```

- `client` is the service, or the id of a [bot](#bots). `name` says what may run, and `digest`, when you send it, in which version alone. `until` is at most a year ahead.
- Only you make it, in an application of the installation and with a recent sign-in. Nobody makes one for somebody else.
- The service sends the id as `leave` in place of `subject_token`, with the same `name` and `digest`, to `POST /heimdall/v1/run-credentials`. It gets the least of what it asks, what the leave holds and what its key may pass on. For a bot the last does not count. A leave never holds a right of your role.
- `GET /heimdall/v1/me/leaves` shows each leave and when it was last used. `DELETE` ends it, and every credential from it within 5 seconds. An administrator does the same at `/heimdall/v1/users/{id}/leaves`.
- When you are suspended or deleted, your leaves and your runs end. An account that is active again starts without leaves.

A program that does not need your own things works better as a bot.

## Sending a request twice

An answer can be lost on its way. Send the header `Idempotency-Key` with a word of your own, and send the same request again with the same word: within 24 hours nothing is made twice. It is for the routes that make an invitation, a key, a client or its secret, a provider, a user, a group, a leave, a bot or the key of a bot, and for the two that move the role of the owner.

- **The same answer** comes back, also when Heimdall stopped before it could answer.
- **A secret is shown once.** For a key, a client and a new secret, the repeat gets `409 idempotency_conflict` with the reason `answer_shown_once` and the id of what is there. Remove that and make a new one with a new word.
- **An invitation** whose first request broke off is mailed again. Only the link of the last mail works.

## Bots

A bot is a user that is a program: it has a name and a sentence that says what it is for, and no address, password, session or role. It is in groups, and the products keep things for it, as for everybody. Lists of users leave bots out unless `kind=bot` asks for them.

- **It belongs to somebody**: to the person who made it, or to the administrators. Only they see it, change it and end it. When its owner is deleted it works on and comes to the administrators, who see since when.
- **Who makes one.** Owners and administrators do. Other people may when `heimdall.bots.people` is on, each at most `heimdall.bots.per_person`, 20 when nothing is set.
- **What it may do** are its scopes, those that the credential of a run can have. A person without a role cannot give `heimdall.run.issue` or `huginn.ceiling.run`, nor a group in which they are not.
- **It signs in with a key pair.** Heimdall has the public key only, Ed25519 or ECDSA P-256, and at most two, so that a program can change its key without a stop. A key comes in through `POST /heimdall/v1/bots/{id}/keys`, or from the program itself with a code that works once and for an hour: `POST /heimdall/v1/bots/register`.
- **The token.** The program sends a statement that it signed to `POST /heimdall/token`, with `grant_type=client_credentials` (RFC 7523). It gets an access token of 15 minutes, and signs in again for the next. To every product it is the credential of a run, so a route takes it only when its rule takes runs.

```
header   {"alg": "EdDSA"}
payload  {"iss": "<id of the bot>", "sub": "<id of the bot>", "aud": "<base address>/heimdall/token",
          "iat": <now>, "exp": <at most 60 seconds later>, "jti": "<never used before>"}
```

- **Ending.** A key that is taken back, a scope that is taken away, a suspended and a deleted bot: each ends the tokens within 5 seconds.
- **A refused statement** tells the program nothing. The owner sees the last reason at the bot, as `last_refusal`. `heimdall.bots.addresses` also keeps from where each key was last used.

## Credentials for runs

A run of an agent or a program on a server goes on after the access token of the user who started it has ended. The service that runs it asks for a token for that one run with `POST /heimdall/v1/run-credentials`, and ends it with `DELETE /heimdall/v1/run-credentials/{run}`.

- **The key of the service** belongs to a key client, holds `heimdall.run.issue`, and for each scope that its runs may have `run:<scope>`, for example `run:huginn.call`. It cannot use such a scope itself. Only an owner or an administrator makes such a key.
- **The token** names the user and the run, lasts at most 60 minutes, and holds the least of what was asked, what the key may pass on, and what the token of the user covers. A scope may name one thing, as `<scope>:<id>`; the product that owns the scope compares the id.
- **A route takes it only when its rule says so.** No route of Heimdall does, except the two above.
- **Renewal.** The service shows the token that the run has. After 24 hours without a token of the user it is refused.
- **The end.** A run that is ended, and a user who is suspended or deleted, are refused everywhere within 5 seconds.
- **A run may start runs** when its token holds `heimdall.run.issue`. Such a run never gets more or lasts longer than the one that started it, ends with it, and starts none itself. At most `heimdall.run.max_children` of them (100) live at once.

## Events

Heimdall publishes these on the queue, for other products and for the audit log. They hold ids and roles, never an address or a name. An event can come twice.

| Subject | When | Data |
|---|---|---|
| `odin.heimdall.user.created`, `.deleted` | an account is made or deleted; the first owner is told by the two events of a role alone | `user`; when made also `kind`, `person` or `bot` |
| `odin.heimdall.user.updated` | the name, status, groups or attributes of a user change | `user`, `fields` |
| `odin.heimdall.user.signed_in` | a session is made | `user`, `session`, `client`, `amr` |
| `odin.heimdall.signin.failed` | a password is wrong, or a code at a renewed proof | `reason`, and `user` when known |
| `odin.heimdall.user.signin_changed` | a way to get into an account is added, changed or removed | `user`, `what` |
| `odin.heimdall.user.proved` | a signed-in person proves again who they are | `user`, `session`, `with` |
| `odin.heimdall.user.not_proven` | an act is allowed although the person could not prove who they are | `user`, `session`, `act` |
| `odin.heimdall.user.password_link` | whoever runs the installation makes a link that sets a password | `user` |
| `odin.heimdall.session.revoked` | sessions of a user end | `user`, `sessions` |
| `odin.heimdall.member.changed` | a role is given, changed or lost | `user`, `role`, `by`; `by` is empty when the role of an auditor ended by itself |
| `odin.heimdall.user.totp_off_asked`, `.totp_off_stopped`, `.totp_off_done` | somebody asked to take a time-based code off another account; it was stopped; it was taken off | `user`, `by`, `how` (`member`, `person`, `code`, `waited` or `command`) |
| `odin.heimdall.member.grant_changed` | the owner gave one auditor a permission, or took it back | `user`, `permission`, `change` (`given` or `taken`), `by` |
| `odin.heimdall.member.role_changed` | the same, and a role that goes with a deleted account | `user`, `before`, `after`; the empty text is no role |
| `odin.heimdall.owner.changed` | the owner gives the installation to another, once for each transfer. Not for the first owner | `before`, `after`: the users |
| `odin.heimdall.identity.joined` | the first sign-in with a provider joins an account that was there, by its verified address | `user`, `provider`, and `role`, empty for one who is no member |
| `odin.heimdall.group.deleted` | a group is removed | `group` |
| `odin.heimdall.key.created`, `.revoked` | a key is made or revoked | `key`, `by`, and `client` when it has one |
| `odin.heimdall.signing_key.created`, `.ended` | a [signing key](docs/signing-keys.md) is made or ended | `key`, `by` |
| `odin.heimdall.key_client.created`, `.removed` | a [key client](internal/keys/README.md#key-clients) is made or removed | `client`, `by` |
| `odin.heimdall.leave.created`, `.used`, `.ended` | a person gives a [leave](#while-you-are-away); a service uses it for the first time; it is taken back. Not told when it ends with its time or with the account | `user`, `leave`; `client` when made, `service` when used, `by` when ended |
| `odin.heimdall.registration.created`, `.changed`, `.ended` | an administrator lets an [outside system](docs/jobs.md) in, changes that or ends it | `registration`, `user` (the bot), `by` |
| `odin.heimdall.config.changed` | a provider or an application changes | `kind`, `id`; `by`, unless the file of the deployment did it; `scopes` and `own_app` when they change |
| `odin.heimdall.token.attrs_dropped` | a token is too long for the attributes | `user` |

An identity that a signed-in user adds to their own account is not told as joined.

## What goes into the ledger

[Vör](https://github.com/iRavenIO/vor) keeps sealed records of who did what. Where it is installed, Heimdall tells it of the acts below. Where it is not, Heimdall keeps nothing in its place.

| Act | When | What it says |
|---|---|---|
| `signin.ok` | before and after | the session, the user, the application, how they signed in |
| `signin.failed` | after | the reason, and the user when known |
| `session.ended` | after | the session and the user |
| `member.changed` | before and after; after only when the role of an auditor ended by itself | the user, the old and the new role, the keys that were revoked with it |
| `grant.given`, `grant.ended` | before and after | the auditor and the permission |
| `user.changed` | before and after | the status and the groups of a user whom a manager made, changed or deleted, or who deleted themselves |
| `key.created`, `key.revoked` | before and after | the key, its scopes, its end |
| `signin_setting.changed` | before and after | the provider or the application, and what was done to it |
| `credential.given` | before and after | the run, for whom, by which service, the scopes, the end |
| `credential.ended` | after | the run and the user |
| `registration.given`, `registration.changed`, `registration.ended` | before and after | the [outside system](docs/jobs.md), the bot, the address of the issuer, the scopes |
| `leave.given` | before and after | the leave, the person, for whom, the scopes, the end |
| `leave.used`, `leave.ended` | after; `leave.used` for the first time only | the leave and the person |
| `signing_key.created`, `signing_key.ended` | before and after | the key, its owner, its use, its end |

- No record holds an address, a name of a person, a password, a token or a secret. A list of more than 64 entries is told by its length.
- **An act that is told before it happens is refused when it cannot be recorded**: `503 act_not_recorded`. While Vör is away the records wait on the disk, up to `heimdall.ledger.waiting` (100,000).
- **An end is never refused for the ledger** when somebody signs out or a run is over: access that should be gone must go. Such an act is told after it happened.
- A first record without a second means that nobody knows how the act ended.
- Not told: a user's own password, passkeys and codes, tool clients from `ODIN_TOOL_CLIENTS_FILE`, and the groups from a directory. Settings such as `heimdall.signin.passkey.enabled` are told by Odin, which keeps them.

Each copy of `auth`, `members` and `keys` is a sender of its own and needs:

1. a folder of its own that outlives it and that the user 65532 can write: `ODIN_VOR_DIR`, or `/var/lib/odin/vor`;
2. a key with the scope `vor.send` in a file: `ODIN_VOR_TOKEN_FILE`, or `/var/run/odin/vor.token`;
3. `ODIN_VOR_URL`, when Vör is not reached at `ODIN_BASE_URL`;
4. somebody who approves the sender `heimdall` in Vör.

## Test

```sh
make check
make test
make itest
```

`make check` formats, vets and runs `staticcheck`. `make test` needs nothing else. `make itest` needs the development stack, with no tables of Heimdall in it: the tests make them and remove them.

## Directories

| Path | What it is |
|---|---|
| [`cmd/`](cmd/README.md) | The program `heimdall` |
| [`internal/`](internal/README.md) | All the code, with one README for each package |
| [`migrations/`](migrations/README.md) | The files that make the tables |
| [`docs/`](docs/signing-keys.md) | Signing keys: what they are and how a service uses them |
| [`scripts/`](scripts/README.md) | The check of a release's number |

Files: `settings.go` holds Heimdall's own settings and carries the migrations; `openapi.yaml` describes every route; `forms.txt` lists the forms of what other products read; `Makefile` holds the commands; `Dockerfile` makes the container.

## Depends on

The shared library of [`odin`](https://github.com/iRavenIO/odin) and the Go libraries in `go.mod`.

## Rules

- A route that is registered is described in `openapi.yaml`, and the other way round. `make openapi` checks it.
- A migration that was released never changes. `scripts/check-release.sh` refuses such a release.
- No token, key or password is kept or logged in plain form.

## Report a fault in the protection

Please do not open an issue for it. Use "Report a vulnerability" on the page [Security](https://github.com/iRavenIO/heimdall/security) of this repository.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
