//go:build integration

package app

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/rq"
)

const (
	leavesPath = "/heimdall/v1/me/leaves"
	someDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
)

// leave asks for a leave of 30 days.
func (w *runWorld) leave(token, client, more string) reply {
	w.t.Helper()
	return w.call("POST", leavesPath, token, fmt.Sprintf(`{"client":%q,"name":"sort-mail","scopes":["huginn.call","muninn.user"],"until":%q%s}`,
		client, w.clk.Now().AddDate(0, 0, 30).Format(time.RFC3339), more))
}

func (w *runWorld) given(token, client, more string) string {
	w.t.Helper()
	got := w.leave(token, client, more)
	require.Equal(w.t, http.StatusCreated, got.status, got.raw)
	return got.body["id"].(string)
}

// by asks for a credential with a leave.
func (w *runWorld) by(key, leave, run, more string, scopes ...string) reply {
	w.t.Helper()
	return w.call("POST", runsPath, key, fmt.Sprintf(`{"run":%q,"leave":%q,"name":"sort-mail","minutes":30,"scopes":["%s"]%s}`, run, leave, strings.Join(scopes, `","`), more))
}

func TestLeave_ACredentialWhileThePersonIsAway(t *testing.T) {
	w := newRuns(t)
	w.refused(w.ask(w.service, "", "run_1", 30, "huginn.call"), 400, "invalid_request")
	id := w.given(w.token, w.client, "")
	// Nobody is signed in any more.
	w.clk.Add(26 * time.Hour)
	w.publish(w.user)
	from := len(w.book.Acts())
	got := w.by(w.service, id, "run_1", "", "huginn.call", "muninn.user")
	caller, status := check(w.verifier, w.made(got))
	require.Equal(t, 200, status)
	require.Equal(t, []any{credential.Run, w.user, "run_1", w.client, "sort-mail", "huginn.call muninn.user"},
		[]any{caller.Kind, caller.User, caller.Run.ID, caller.Run.Service, caller.Run.Name, strings.Join(caller.Scopes, " ")})
	w.made(w.by(w.service, id, "run_2", "", "huginn.call"))
	var acts []string
	for _, a := range w.book.Acts()[from:] {
		acts = append(acts, a.Event.Action)
	}
	require.Equal(t, 1, strings.Count(strings.Join(acts, " "), "leave.used"), acts)
	require.Len(t, w.messages("odin.heimdall.leave.created"), 1)
	require.Equal(t, []map[string]string{{"user": w.user, "leave": id, "service": w.client}}, w.messages("odin.heimdall.leave.used"))

	// Anybody else, anything else, hears the same.
	other := w.serviceKey("other", "heimdall.run.issue", "run:huginn.call")
	for _, got := range []reply{
		w.by(other, id, "run_3", "", "huginn.call"),
		w.by(w.service, "lev_01JZZZZZZZZZZZZZZZZZZZZZZZ", "run_3", "", "huginn.call"),
		w.by(w.service, "usr_x", "run_3", "", "huginn.call"),
		w.call("POST", runsPath, w.service, `{"run":"run_3","leave":"`+id+`","name":"other","minutes":30,"scopes":["huginn.call"]}`),
		w.call("POST", runsPath, w.service, `{"run":"run_3","leave":"`+id+`","minutes":30,"scopes":["huginn.call"]}`),
	} {
		w.refused(got, 401, "invalid_grant")
	}
	w.refused(w.by(w.service, id, "run_3", `,"subject_token":"x"`, "huginn.call"), 400, "invalid_request")
	// A run that came from a leave is renewed by the leave alone, and nobody takes its name over while it is there.
	w.refused(w.ask(w.service, got.body["token"].(string), "run_1", 30, "huginn.call"), 401, "invalid_grant")
	w.made(w.by(w.service, id, "run_1", "", "huginn.call"))
	w.refused(w.ask(w.service, w.signIn(w.user), "run_1", 30, "huginn.call"), 409, "in_use")
}

func TestLeave_TheLeastOfAll(t *testing.T) {
	w := newRuns(t)
	scopes := func(got reply) string {
		t.Helper()
		caller, status := check(w.verifier, w.made(got))
		require.Equal(t, 200, status)
		return strings.Join(caller.Scopes, " ")
	}
	narrow := w.call("POST", leavesPath, w.token, fmt.Sprintf(`{"client":%q,"name":"sort-mail","digest":%q,"scopes":["huginn.call"],"until":%q}`,
		w.client, someDigest, w.clk.Now().Add(20*time.Minute).Format(time.RFC3339)))
	require.Equal(t, 201, narrow.status, narrow.raw)
	id := narrow.body["id"].(string)
	w.refused(w.by(w.service, id, "run_1", "", "huginn.call"), 401, "invalid_grant")
	w.refused(w.by(w.service, id, "run_1", `,"digest":"`+strings.Replace(someDigest, "1", "2", 1)+`"`, "huginn.call"), 401, "invalid_grant")
	got := w.by(w.service, id, "run_1", `,"digest":"`+someDigest+`"`, "huginn.call", "muninn.user")
	require.Equal(t, "huginn.call", scopes(got), "no more than the leave")
	require.InDelta(t, 1200, got.body["expires_in"], 1, "no longer than the leave")
	w.refused(w.by(w.service, id, "run_2", `,"digest":"`+someDigest+`"`, "muninn.user"), 403, "forbidden")
	w.clk.Add(20 * time.Minute)
	w.refused(w.by(w.service, id, "run_1", `,"digest":"`+someDigest+`"`, "huginn.call"), 401, "invalid_grant")

	// No more than the key of the service may pass on.
	small := w.serviceKey("small", "heimdall.run.issue", "run:huginn.call")
	caller, _ := check(w.verifier, small)
	require.Equal(t, "huginn.call", scopes(w.by(small, w.given(w.signIn(w.user), caller.Client, ""), "run_1", "", "huginn.call", "muninn.user")))
}

func TestLeave_WhoGivesOne(t *testing.T) {
	w := newRuns(t)
	year := w.clk.Now().AddDate(1, 0, 0)
	for name, body := range map[string]string{
		"more than a year":  `{"client":"` + w.client + `","name":"a","scopes":["huginn.call"],"until":"` + year.Add(time.Minute).Format(time.RFC3339) + `"}`,
		"past":              `{"client":"` + w.client + `","name":"a","scopes":["huginn.call"],"until":"` + w.clk.Now().Format(time.RFC3339) + `"}`,
		"no end":            `{"client":"` + w.client + `","name":"a","scopes":["huginn.call"]}`,
		"no name":           `{"client":"` + w.client + `","scopes":["huginn.call"],"until":"` + year.Format(time.RFC3339) + `"}`,
		"no scope":          `{"client":"` + w.client + `","name":"a","scopes":[],"until":"` + year.Format(time.RFC3339) + `"}`,
		"a right of a role": `{"client":"` + w.client + `","name":"a","scopes":["heimdall.users.read"],"until":"` + year.Format(time.RFC3339) + `"}`,
		"an offer":          `{"client":"` + w.client + `","name":"a","scopes":["brokkr.offer"],"until":"` + year.Format(time.RFC3339) + `"}`,
		"acting for users":  `{"client":"` + w.client + `","name":"a","scopes":["act_for_user"],"until":"` + year.Format(time.RFC3339) + `"}`,
		"no such client":    `{"client":"kcl_01JZZZZZZZZZZZZZZZZZZZZZZZ","name":"a","scopes":["huginn.call"],"until":"` + year.Format(time.RFC3339) + `"}`,
		"a person":          `{"client":"` + w.owner + `","name":"a","scopes":["huginn.call"],"until":"` + year.Format(time.RFC3339) + `"}`,
	} {
		got := w.call("POST", leavesPath, w.token, body)
		require.Equal(t, 400, got.status, name+" "+got.raw)
	}
	w.refused(w.leave(w.service, w.client, ""), 403, "forbidden")
	w.refused(w.leave(w.made(w.ask(w.service, w.token, "run_1", 30, "huginn.call")), w.client, ""), 403, "forbidden")
	// A repeat makes no second one.
	body := fmt.Sprintf(`{"client":%q,"name":"a","scopes":["huginn.call"],"until":%q}`, w.client, year.Format(time.RFC3339))
	first := w.call("POST", leavesPath, w.token, body, "Idempotency-Key", "one")
	require.Equal(t, 201, first.status, first.raw)
	w.breakOff(first.body["id"].(string))
	again := w.call("POST", leavesPath, w.token, body, "Idempotency-Key", "one")
	require.Equal(t, []any{201, first.body["id"]}, []any{again.status, again.body["id"]})
	require.EqualValues(t, 1, w.count(`SELECT COUNT(*) FROM heimdall_leave`))
	// An old sign-in is not enough.
	w.clk.Add(50 * time.Minute)
	late := w.call("POST", leavesPath, w.token, body)
	require.Equal(t, 403, late.status, late.raw)
	require.Contains(t, late.raw, "sign_in_again")
	// So many and no more.
	w.exec(`INSERT INTO heimdall_leave SELECT 'lev_' || value, tenant_id, user_id, client_id, name, digest, scopes, created_at, until_at, NULL, NULL, NULL
		FROM heimdall_leave, json_each('[` + numbers(49) + `]')`)
	w.refused(w.leave(w.signIn(w.user), w.client, ""), 400, "invalid_request")
}

func numbers(n int) string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprint(i+1))
	}
	return strings.Join(out, ",")
}

func TestLeave_EndsWithinFiveSeconds(t *testing.T) {
	w := newRuns(t)
	admin := w.signIn(w.person("admin"))
	begin := func(run string) (id, token string) {
		t.Helper()
		id = w.given(w.signIn(w.user), w.client, "")
		token = w.made(w.by(w.service, id, run, "", "huginn.call"))
		_, status := check(w.verifier, token)
		require.Equal(t, 200, status)
		return id, token
	}
	id, token := begin("run_1")
	stays := w.made(w.ask(w.service, w.signIn(w.user), "run_own", 60, "huginn.call"))
	// Another person neither sees nor ends it.
	stranger := w.signIn(w.person(""))
	w.refused(w.call("GET", leavesPath+"/"+id, stranger, ""), 404, "not_found")
	w.refused(w.call("DELETE", leavesPath+"/"+id, stranger, ""), 404, "not_found")
	shown := w.call("GET", leavesPath+"/"+id, w.signIn(w.user), "")
	require.Equal(t, []any{200, "sleipnir", "sort-mail"}, []any{shown.status, shown.body["client_name"], shown.body["name"]})
	require.NotNil(t, shown.body["last_used_at"])
	for range 2 {
		require.Equal(t, 204, w.call("DELETE", leavesPath+"/"+id, w.signIn(w.user), "").status)
	}
	w.dead(token)
	_, status := check(w.verifier, stays)
	require.Equal(t, 200, status, "a run of the person's own goes on")
	w.refused(w.by(w.service, id, "run_1", "", "huginn.call"), 401, "invalid_grant")
	w.refused(w.call("GET", leavesPath+"/"+id, w.signIn(w.user), ""), 404, "not_found")
	require.Contains(t, w.messages("odin.heimdall.leave.ended"), map[string]string{"user": w.user, "leave": id, "by": w.user})

	// An administrator lists and ends them, and has no route to make one.
	id, token = begin("run_2")
	path := usersPath + "/" + w.user + "/leaves"
	require.Contains(t, w.call("GET", path, admin, "").raw, id)
	w.refused(w.call("GET", path, stranger, ""), 403, "forbidden")
	require.Contains(t, []int{404, 405}, w.call("POST", path, admin, `{}`).status)
	require.Equal(t, 204, w.call("DELETE", path+"/"+id, admin, "").status)
	w.dead(token)

	// Suspended, and active again: what was allowed before is not.
	id, token = begin("run_3")
	require.Equal(t, 200, w.patch(admin, w.user, `"status":"suspended"`).status)
	w.dead(token, stays)
	w.refused(w.by(w.service, id, "run_3", "", "huginn.call"), 401, "invalid_grant")
	require.Equal(t, 200, w.patch(admin, w.user, `"status":"active"`).status)
	w.refused(w.by(w.service, id, "run_3", "", "huginn.call"), 401, "invalid_grant")

	id, token = begin("run_4")
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+w.user, admin, "").status)
	w.dead(token)
	w.refused(w.by(w.service, id, "run_4", "", "huginn.call"), 401, "invalid_grant")
	require.Zero(t, w.count(`SELECT COUNT(*) FROM heimdall_leave`))
}

func TestLeave_OfABot(t *testing.T) {
	w := newRuns(t)
	admin := w.signIn(w.person("admin"))
	r, key := w.robot(admin, `,"scopes":["heimdall.run.issue","huginn.call"]`)
	id := w.given(w.token, r.id, "")
	got := w.by(r.in(), id, "mail", "", "muninn.user")
	token := w.made(got)
	caller, status := check(w.verifier, token)
	require.Equal(t, []any{200, w.user, "muninn.user"}, []any{status, caller.User, strings.Join(caller.Scopes, " ")}, "what the person allowed, not what the bot may do")
	// A run of a person, and another bot, cannot use it.
	w.refused(w.by(w.made(w.ask(w.service, w.token, "slr_1", 30, "heimdall.run.issue", "huginn.call")), id, "mail2", "", "huginn.call"), 403, "forbidden")
	other, _ := w.robot(admin, `,"scopes":["heimdall.run.issue"]`)
	w.refused(w.by(other.in(), id, "mail2", "", "huginn.call"), 401, "invalid_grant")
	// With the key of the bot all ends that it began.
	require.Equal(t, 204, w.call("DELETE", botsPath+"/"+r.id+"/keys/"+key, admin, "").status)
	w.dead(token)
}

// A leave that ends while a credential is made from it leaves no living one behind.
func TestLeave_EndsWhileItIsUsed(t *testing.T) {
	w := newRuns(t)
	id := w.given(w.token, w.client, "")
	w.runs.Store.DB = endsLeave{Database: w.store.DB, end: func() {
		_, err := w.store.EndLeave(t.Context(), w.user, id, w.clk.Now())
		require.NoError(t, err)
	}}
	w.refused(w.by(w.service, id, "run_1", "", "huginn.call"), 401, "invalid_grant")
	require.Zero(t, w.count(`SELECT COUNT(*) FROM heimdall_run_grant WHERE ended_at IS NULL`))
}

// endsLeave ends the leave right before a run is written.
type endsLeave struct {
	store.Database
	end func()
}

func (d endsLeave) Exec(ctx context.Context, stmts ...rq.Stmt) ([]rq.Result, error) {
	for _, s := range stmts {
		if strings.Contains(s.SQL, "INSERT INTO heimdall_run_grant") {
			d.end()
		}
	}
	return d.Database.Exec(ctx, stmts...)
}
