//go:build integration

package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/odin/pkg/rq"
)

// loseAnswers empties the cache of the Idempotency-Keys.
func (w *world) loseAnswers() {
	w.t.Helper()
	keys, err := w.cache.Keys(w.t.Context(), "heimdall:idem:")
	require.NoError(w.t, err)
	for _, key := range keys {
		require.NoError(w.t, w.cache.Del(w.t.Context(), key))
	}
}

// breakOff leaves things as a service does that stopped after its write and before its answer, a minute later.
func (w *world) breakOff(id string) {
	w.t.Helper()
	w.loseAnswers()
	res, err := w.db.Exec(context.Background(), rq.Stmt{SQL: `UPDATE heimdall_request_key SET answer = NULL, claimed_until = 0 WHERE made = ?`, Args: []any{id}})
	require.NoError(w.t, err)
	require.EqualValues(w.t, 1, res[0].RowsAffected)
}

func TestRepeat_NothingIsMadeTwice(t *testing.T) {
	w := newRuns(t)
	at, second := w.signIn(w.owner), w.signIn(w.person("admin"))
	client := w.call("POST", "/heimdall/v1/clients", at, `{"name":"Own","kind":"confidential","redirect_uris":["https://own.test.invalid/a"]}`)
	require.Equal(t, 201, client.status, client.raw)
	confidential := client.body["id"].(string)
	bot := w.bot(at, "")
	for _, c := range []struct {
		name, path, table string
		body              func(n string) string
		secret            bool // the answer is shown once
		status            int
		id                func(reply) string
	}{
		{name: "invites", path: invitesPath, table: "heimdall_invite", body: func(n string) string { return `{"email":"i` + n + `@test.invalid","role":"reader"}` }},
		{name: "keys", path: "/heimdall/v1/keys", table: "heimdall_key", secret: true,
			body: func(n string) string {
				return `{"name":"k` + n + `","client":{"name":"c` + n + `"},"scopes":["huginn.call"]}`
			}},
		{name: "clients", path: "/heimdall/v1/clients", table: "heimdall_client", secret: true,
			body: func(n string) string {
				return `{"name":"c` + n + `","kind":"confidential","redirect_uris":["https://own.test.invalid/a"]}`
			}},
		{name: "providers", path: providers, table: "heimdall_provider", body: func(n string) string { return strings.Replace(google, `"Google"`, `"G`+n+`"`, 1) }},
		{name: "users", path: usersPath, table: "heimdall_user", body: func(n string) string { return `{"email":"u` + n + `@test.invalid","display_name":"U"}` }},
		{name: "groups", path: "/heimdall/v1/groups", table: "heimdall_group", body: func(n string) string { return `{"name":"g` + n + `"}` }},
		{name: "bots", path: botsPath, table: "heimdall_user", body: func(n string) string { return `{"name":"b` + n + `","purpose":"p"}` }},
		{name: "keys of a bot", path: botsPath + "/" + bot + "/keys", table: "heimdall_bot_key", body: func(string) string { return `{"key":` + jwkOf(pair(t)) + `}` }},
		{name: "secret", path: "/heimdall/v1/clients/" + confidential + "/secret", secret: true, status: 200, body: func(string) string { return "" },
			id: func(reply) string { return confidential }},
	} {
		t.Run(c.name, func(t *testing.T) {
			outer := w.t
			w.t = t
			defer func() { w.t = outer }()
			if c.status == 0 {
				c.status = 201
			}
			if c.id == nil {
				c.id = func(r reply) string { id, _ := r.body["id"].(string); return id }
			}
			count := func() int64 {
				if c.table == "" {
					return w.count(`SELECT version FROM heimdall_client WHERE id = ?`, confidential)
				}
				return w.count(`SELECT COUNT(*) FROM ` + c.table)
			}
			for n, lose := range map[string]func(id string){"1": func(string) { w.loseAnswers() }, "2": w.breakOff} {
				body := c.body(n)
				send := func(who string) reply {
					return w.call("POST", c.path, who, body, "Idempotency-Key", strings.ReplaceAll(c.name, " ", "-")+n)
				}
				before := count()
				first := send(at)
				require.Equal(t, c.status, first.status, first.raw)
				id := c.id(first)
				require.NotEmpty(t, id)
				require.Equal(t, before+1, count())
				if secret, _ := first.body["secret"].(string); c.secret {
					require.NotEmpty(t, secret)
					require.NotContains(t, strings.Join(read(t, w.db, `SELECT place || user || request || made || COALESCE(answer, '') FROM heimdall_request_key`), "\n"), secret)
				}
				lose(id)
				again := send(at)
				if c.secret {
					w.refused(again, 409, "idempotency_conflict")
					details, _ := again.body["error"].(map[string]any)["details"].(map[string]any)
					require.Equal(t, map[string]any{"reason": "answer_shown_once", "id": id}, details)
				} else {
					require.Equal(t, c.status, again.status, again.raw)
					require.Equal(t, id, c.id(again))
				}
				require.Equal(t, before+1, count(), "nothing twice")
				// Somebody else with the same key and the same words hears nothing of it.
				if c.table != "" {
					require.NotContains(t, send(second).raw, id)
				}
			}
		})
	}
	// Without the header all is as before.
	require.Equal(t, 201, w.call("POST", usersPath, at, `{"email":"plain@test.invalid","display_name":"U"}`).status)
	w.refused(w.call("POST", usersPath, at, `{"email":"plain@test.invalid","display_name":"U"}`), 409, "email_taken")
}

func TestRepeat_AnInvitationAndItsMail(t *testing.T) {
	w := newWorld(t)
	at := w.signIn(w.person("owner"))
	send := func(key, email string) reply {
		return w.call("POST", invitesPath, at, `{"email":"`+email+`"}`, "Idempotency-Key", key)
	}
	links := func() (out []string) {
		for _, m := range w.queue.Sent(mailreq.Subject) {
			var mail struct{ Data map[string]string }
			require.NoError(t, json.Unmarshal(m.Data, &mail))
			_, token, _ := strings.Cut(mail.Data["link"], "invite=")
			out = append(out, token)
		}
		return out
	}
	first := send("one", "a@test.invalid")
	require.Equal(t, 201, first.status, first.raw)
	w.breakOff(first.body["id"].(string))
	require.Equal(t, 201, send("one", "a@test.invalid").status)
	got := links()
	require.Len(t, got, 2, "the first mail may not have gone out")
	require.Equal(t, []string{codeHashOf(got[1])}, read(t, w.db, `SELECT token_hash FROM heimdall_invite`), "the last link works")
	require.NotContains(t, w.everything(), got[1])

	// Somebody took it: it is told as it is, and no other link goes out.
	w.exec(`UPDATE heimdall_invite SET used_at = 1`)
	w.breakOff(first.body["id"].(string))
	require.Equal(t, 201, send("one", "a@test.invalid").status)
	require.Len(t, links(), 2)

	// Its mail cannot be asked for: nothing is left, and the same request makes it anew.
	w.queue.SetDown(true)
	require.Equal(t, 503, send("two", "b@test.invalid").status)
	w.queue.SetDown(false)
	require.EqualValues(t, 1, w.count(`SELECT COUNT(*) FROM heimdall_invite`))
	require.Equal(t, 201, send("two", "b@test.invalid").status)
	require.EqualValues(t, 2, w.count(`SELECT COUNT(*) FROM heimdall_invite`))
}

func TestRepeat_ForgetsWithTheThing(t *testing.T) {
	w := newWorld(t)
	at := w.signIn(w.person("owner"))
	made := func(path, body, key string) string {
		t.Helper()
		got := w.call("POST", path, at, body, "Idempotency-Key", key)
		require.Equal(t, 201, got.status, got.raw)
		return got.body["id"].(string)
	}
	user := made(usersPath, `{"email":"gone@test.invalid","display_name":"Gonzalo","email_verified":true}`, "u")
	made(invitesPath, `{"email":"gone@test.invalid"}`, "i")
	invite := made(invitesPath, `{"email":"other@test.invalid"}`, "o")
	require.Contains(t, w.everything(), "gone@test.invalid")
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+user, at, "").status)
	require.Equal(t, 204, w.call("DELETE", invitesPath+"/"+invite, at, "").status)
	for _, never := range []string{"gone@test.invalid", "Gonzalo", "other@test.invalid"} {
		require.NotContains(t, w.everything(), never)
	}
	w.loseAnswers()
	w.refused(w.call("POST", usersPath, at, `{"email":"gone@test.invalid","display_name":"Gonzalo","email_verified":true}`, "Idempotency-Key", "u"), 404, "not_found")
}

func TestRepeat_TheOwner(t *testing.T) {
	w := newWorld(t)
	w.fresh("fresh", setupCode)
	body := firstBody(setupCode, "first@test.invalid")
	send := func() reply {
		got, err := w.send("POST", firstPath, "", body, "Origin", w.base, "X-Forwarded-For", "10.4.4.4", "Idempotency-Key", "first")
		require.NoError(t, err)
		return got
	}
	first := send()
	require.Equal(t, 201, first.status, first.raw)
	id := first.body["user"].(string)
	w.loseAnswers()
	require.Equal(t, id, send().body["user"])
	w.breakOff(id)
	require.Equal(t, id, send().body["user"])
	require.Equal(t, []string{id}, w.owners())

	// There is one owner, and who made the transfer is no longer that: a repeat moves nothing.
	next := w.person("admin")
	at := w.signIn(id)
	move := func() reply { return w.call("POST", movePath, at, `{"user":"`+next+`"}`, "Idempotency-Key", "move") }
	require.Less(t, move().status, 300)
	w.loseAnswers()
	require.Less(t, move().status, 300, "the answer of the first")
	w.exec(`UPDATE heimdall_request_key SET answer = NULL, claimed_until = 0`)
	w.loseAnswers()
	require.GreaterOrEqual(t, move().status, 400)
	require.Equal(t, []string{next}, w.owners())
	// To a bot it goes never, and nothing ends before that is known.
	at = w.signIn(next)
	bot := w.call("POST", botsPath, at, `{"name":"b","purpose":"p"}`).body["id"].(string)
	w.refused(w.call("POST", movePath, at, `{"user":"`+bot+`"}`), 404, "not_found")
	w.clk.Add(6e9)
	require.Equal(t, 200, w.call("GET", membersPath, at, "").status)
}
