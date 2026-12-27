# internal/mailreq

Asks Odin's mail service for a mail, on the subject `odin.cmd.mail.send`.

| File | What it does |
|---|---|
| `mailreq.go` | the templates, their variables and lifetimes, and `Sender.Send` |

## Use

```go
err := sender.Send(ctx, queue.Actor{}, mailreq.Mail{Template: mailreq.VerifyEmail, User: "usr_1",
	Data: map[string]string{"link": link}})
```

`TestMailRequest_HoldsNoPlainAddress` shows both kinds of recipient.

## Depends on

`odin/pkg` only. `auth`, `members`, `publish` and `app` import it.

## Rules

- No message holds a plain address. A user is named by id; any other address is sealed with `SealKey` and `SealAAD`.
- The mail service opens with the same `SealAAD`. Do not change one side alone.
- Exactly one of `User` and `Address` is set.
- `Data` holds exactly the variables of the template, and not the address.
- A mail is worth sending only as long as what it holds works. Keep a template's lifetime in step with that.

## Test

```sh
go test -count=1 ./internal/mailreq
```
