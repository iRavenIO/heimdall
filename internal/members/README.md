# internal/members

The service `members`: the roles of the panel's members, the transfer of the owner, invitations, and the outside sign-in providers. Also users, groups, and a user's sessions and keys.

| File | What it does |
|---|---|
| `routes.go` | `Handlers` and the routes under `/heimdall/v1/members` and `/heimdall/v1/invites` |
| `members.go` | list, set and remove a role, transfer the owner, the card of a member |
| `invites.go` | list, make and delete invitations |
| `auditor.go` | the grants to one auditor, and `EndRoles`, which takes ended roles away |
| `totpoff.go` | a lost time-based code: ask, stop, `TakeTOTPOff` after the waiting time, `TakeTOTPOffNow` for the command |
| `users.go`, `groups.go` | users, their sessions and keys, groups, the keys a member made |
| `bots.go` | bots: their rights, keys and codes, and the route with which a program registers its key |
| `clients.go` | clients: their addresses, origins and secrets |
| `providers.go` | list, add, change, test and delete outside providers |
| `named.go` | make the outside providers that the deployment names in the file `ODIN_SIGNIN_PROVIDERS_FILE` |
| `named_clients.go` | make the public clients of apps that the deployment names in the file `ODIN_APP_CLIENTS_FILE` |

## Use

`app` builds `Handlers` and calls `Register`. `TestInvite_TokenMailedOnceAndOnlyItsHashKept` shows an invitation.

## Depends on

`store`, `sess`, `mailreq`, `domain`, `account`, `keys`, `publish`, `txn`, `bots`, `runs`. `app` imports it.

## Rules

- The role of the one who acts is checked in the statement that writes, not taken from the token.
- A bot is written only by the routes for bots. Those for users answer 404 for it.
- The owner's role moves only by a transfer. No invitation and no `PUT` gives it.
- A lowered or removed role ends the user's sessions before the write and again after it.
- A change of a role or a transfer that has begun is finished when the caller leaves.
- A transfer needs a sign-in newer than `freshSignin` (10 minutes).
- The token of an invitation leaves only in the mail. If the mail cannot be asked for, the invitation is deleted.
- Without `odin.resource.mail.host` no invitation is made.
- A provider's secret is sealed and never answered. Its kind and issuer never change.
- A provider that is somebody's last way to sign in is neither disabled nor deleted.
- Only a provider of the kind `oidc` takes `groups_claim` and `groups` (its table, at most 500 names, each group there). A change that names `groups` replaces the table; one that does not leaves it.
- A deleted provider takes its table and the memberships that came from it, and the records of those users are brought up to date. A deleted group goes out of every table.
- The routes of users and groups take a key with the permission. Only the owner changes the owner. Nobody suspends or deletes themself.
- An attribute that only a person may write (`domain.ByPerson`) is refused to every key with `forbidden`, reason `attribute_by_person`, also when an account is made or the attribute is left out. For a manager `heimdall.users.write` is not enough: the right for this attribute is needed.
- A suspended user has no mail record and no key record.
- Keys named in `revoke_keys` are revoked in the transaction of the change of role or removal.
- A client marked `own_app` is changed by the owner only, in the handler and in the statement. Its sessions end after the mark is off. If they cannot be ended, the client is put back as it was.
- A provider or a client that the deployment names is made once. After that it belongs to the console. One that is deleted there comes back while the file names it.
- A first-party or tool client is never changed. A client's secret is answered once. A disabled or deleted client loses its sessions, consents and origins.
- A key may invite without a role. A role needs a person who holds `heimdall.members.write`.

## A lost time-based code

- Only a signed-in owner or administrator asks or stops, never for themselves; `store` refuses the owner's account. A key never does.
- Asking goes through `Giving`: it needs a recent proof. Stopping needs none.
- Nothing is taken off before `account.TOTPOffWait` (24 hours) is over. The time lives in the database, so a restart loses nothing.
- Taking it off ends the sessions before the write, raises the time of a changed sign-in, and tells the person by mail.
- The upkeep calls `TakeTOTPOff` every minute. What was stopped meanwhile stays.

## An auditor

- The role `auditor` has an end (`expires_at`), and no other role has one. `store` reads a role only while it holds, so nothing here waits for `EndRoles`: the pass tidies the rows and tells the others.
- Only the owner gives a grant, only to an auditor, only from `domain.AuditorGrants`, and never past the end of the role. Giving one asks for a recent proof.
- An earlier end, of the role or of a grant, and a grant taken back end the sessions of the auditor before the write.
- The upkeep of the service `keys` calls `EndRoles` every minute.

## Test

```sh
go test -count=1 ./internal/members
go test -count=1 -tags=integration -run 'Role|Transfer|Invite|Member|Owner|User|Group|Suspend|Attrs|Patch|MadeKeys' ./internal/app
```

The second needs a running stack.
