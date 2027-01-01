# Signing keys

A signing key is a secret that its owner signs with and never sends. Heimdall makes it, seals it for one service, lists it and ends it. That one service reads the secret and checks the signature. This page tells a service how to use signing keys without reading Heimdall's code.

## When to use one

| The protocol | Use | Why |
|---|---|---|
| The caller sends the secret with each request (a bearer value) | a key (`/heimdall/v1/keys`) | The side that checks needs only a hash of the secret. Heimdall keeps no secret that can be read. |
| The caller signs the request with the secret and sends only the signature | a signing key | The side that checks must compute the same signature, so it must read the secret. |

A signing key is **no credential**. No route of any service takes it as a bearer value, and `odin/pkg/credential` refuses its public id and its secret by name.

## Who can read what

| Who | The public id | The sealed secret | The secret |
|---|---|---|---|
| The owner | yes | no | once, in the answer that makes the key |
| Heimdall | yes | yes, it keeps it | **no**: its role at the key service seals and cannot open |
| The service of the use | yes | yes, from the published record | yes: its role opens and cannot seal |
| Every other service | yes, if it looks | yes, if it looks | no: the key service refuses its role |

Heimdall keeps the sealed value and no hash. The secret is in no log, no event, no error and no cache entry but the sealed record.

## What a key is

| Field | Meaning |
|---|---|
| `id` | `sgk_` and 26 characters. The name of the key in Heimdall. |
| `public_id` | What the caller sends with a signature: `ODSK` and a fixed number of capital letters and digits. It is no secret. |
| `secret` | `odss_` and 22 to 86 characters. Shown once. |
| `service`, `use` | The one service that reads the secret, and that service's word for what the key is for. |
| `owner`, `owner_kind` | Whose key it is. Today every key belongs to a user (`user`). The kinds `bot` and `client` are in the form; no key of those kinds is made yet. |
| `name` | The owner's word for it, up to 100 characters. |
| `expires_at` | The end. Every key has one, at most `max_days` of its use after the create, and never more than 366 days. |
| `last_used_on` | The day the service last reported a use. |

One owner has at most 20 keys that work.

## The routes

All are for a signed-in person in the console or the portal. No key and no other application reaches one.

| Route | What it does |
|---|---|
| `GET /heimdall/v1/signing-uses` | What the setting offers: `service`, `use`, `max_days`, `text`. |
| `POST /heimdall/v1/signing-keys` | `{service, use, name, expires_at}` makes a key of the caller's own. The answer holds `secret`, this once. The person must have proved who they are in the last 10 minutes. |
| `GET /heimdall/v1/signing-keys` | The caller's own keys. With `owner=all` an owner or an administrator sees those of everybody. |
| `GET /heimdall/v1/signing-keys/{id}` | One key, without its secret. |
| `DELETE /heimdall/v1/signing-keys/{id}` | Ends the key. Safe to repeat. The owner of the key, or an owner or an administrator of the installation. |

Events: `odin.heimdall.signing_key.created` and `odin.heimdall.signing_key.ended`, each with `key` and `by`. They hold ids only.

## How a service adds a use

Four things. None is code of Heimdall.

1. **A line in the setting `heimdall.signing.uses`.** The owner of the installation writes it. Each entry is one JSON object:

   ```json
   {"service":"muninn","use":"s3","id_form":"ODSK[0-9A-Z]{16}","secret_bytes":30,"max_days":365,"text":"Signs the requests of S3 tools to the files of Muninn."}
   ```

   | Field | Rule |
   |---|---|
   | `service` | The name of the product: 1 to 32 small letters. |
   | `use` | A small letter, then up to 31 small letters, digits and underscores. |
   | `id_form` | `ODSK[0-9A-Z]{n}` with `n` from 12 to 60. The public id is `ODSK` and `n` characters. S3 tools want 20 characters in all, so `n` is 16. |
   | `secret_bytes` | 16 to 64 random bytes. The secret is `odss_` and those bytes in URL-safe base64. |
   | `max_days` | 1 to 366. |
   | `text` | One sentence for the page, up to 200 characters. |

   An entry that is wrong, or that names a service and a use a second time, is left out; the others keep working. The log says once an hour how many were left out (`signing_uses.left_out`).

2. **A key at the key service**, `odin-<service>-signers`.
3. **Two rules at the key service.** Heimdall's role may encrypt with that key and not decrypt. The service's role may decrypt and not encrypt. In Odin's table of products the service's role gets the word `OpensSigners`; the lists of keys and rules are made from that table. The chart of an installation must carry the same two rules.
4. **The helper** `odin/pkg/signing` in the service:

   ```go
   keys, err := signing.Open(cache, sealer, "muninn") // the sealer has the role of the service
   key, err := keys.Key(ctx, publicID)
   if errors.Is(err, signing.ErrNoKey) {
       return refused // the same answer as for a wrong signature
   }
   defer key.Wipe()
   if key.Use != "s3" || !rightSignature(request, key.Secret()) {
       return refused
   }
   keys.Used(ctx, publicID)
   caller, err := key.Identity(ctx) // decide rights as for any caller
   ```

When the setting offers a use and the key service has no key that Heimdall may seal with, the create answers `400 invalid_request` with `field: service` and `reason: not_set_up`, and nothing is written.

## The published record

Heimdall writes one entry for each key that works, with no expiry of its own:

```
heimdall:signing:<service>:<public id>
```

```json
{"v":1,"id":"sgk_...","owner":"usr_...","owner_kind":"user","use":"s3","expires_at":1806580800000,"sealed":"..."}
```

| Field | Meaning |
|---|---|
| `v` | The form, 1. A reader refuses another number. |
| `id` | The id of the key. |
| `owner`, `owner_kind` | Whose key it is. |
| `use` | The service checks that the key is for the use at hand. |
| `expires_at` | Milliseconds since 1970. The reader refuses a key past it, whatever the cache says. |
| `sealed` | The secret, sealed with `odin-<service>-signers` for the place `heimdall_signing_key/<id>/sealed_secret/<owner>/<use>`. A sealed value that was moved to another key, owner or use does not open. |

Beside the records, the set `heimdall:signing_index:<service>` holds the public ids of that service. Heimdall uses it to find records that should not be there. The service notes the day of a use at `heimdall:signing_used:<id>`, and Heimdall copies it into `last_used_on` once an hour.

## What ends a key, and how fast

| What happens | The record is gone |
|---|---|
| The owner, or an administrator, ends the key | within the same request |
| The owner is suspended or removed | within that request; if the cache failed then, within a minute |
| The key passes its end | the reader refuses it at once by `expires_at`; the record goes within the hour |
| A cache lost a record of a key that works | it is written again within a minute |

The helper keeps a record in the memory of the service for at most 60 seconds. So a key that ended is refused within a minute at the latest.

**What the owner may do is decided at each call, by the service, from the owner's own record.** A signing key holds no scopes. A right that the owner lost is refused within a minute, with no work in Heimdall.

## Three worked examples

**1. S3 tools (Signature Version 4).** The use is `{muninn, s3}`. A person makes a key and puts `public_id` and `secret` into the tool as access key and secret key. The tool signs each request. Muninn reads the access key from the `Authorization` header, asks the helper for the key, computes the signature with `key.Secret()` and compares. Then it asks `key.Identity` who the owner is, and decides as for any caller.

**2. A program outside signs the body of an event (HMAC).** A service that takes events adds a use, for example `{dagr, hook}`. A person makes a key and gives the secret to the program outside. The program sends the `public_id` in a header and an HMAC of the body in another. The service asks the helper for the key and compares the HMAC in constant time.

**3. A link that must work without a header.** A service that gives downloads adds a use, for example `{brokkr, link}`. The service itself makes the link for a person who asked for one: it reads that person's key with the helper and puts `public_id`, an end and the signature into the address. When the link is opened, the service reads the key again and checks the signature and the end. Ending the key ends every link made with it.

## What it does not protect from

- **The service can read the secrets of its own uses.** A service that is taken over gives away the signing keys made for it, and only those: the key service refuses it the keys of other services.
- A person who holds a secret can sign until the key ends. End a key that may have been copied.
- Heimdall checks no signature and knows no protocol. A weak way of signing is the service's fault to fix.
- Whoever may write the setting `heimdall.signing.uses` says which service reads new secrets. Only the owner of the installation may write it.
