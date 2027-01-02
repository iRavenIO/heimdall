//go:build integration

// The credentials of runs, over the stack's database. See members_integration_test.go for what is real and what is a fake.
package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/ids"
)

const runsPath = "/heimdall/v1/run-credentials"

// runWorld has a service with a key for its runs, and a signed-in user with the record that services read.
type runWorld struct {
	*world
	owner, user, token, service, client string
}

func newRuns(t *testing.T) *runWorld {
	w := newWorld(t)
	w.clk.Add(1234567 * time.Nanosecond) // a real clock is finer than the milliseconds of a row
	r := &runWorld{world: w, owner: w.person("owner"), user: w.person("")}
	r.publish(r.user)
	r.token = w.signIn(r.user)
	r.service = r.serviceKey("sleipnir", "heimdall.run.issue", "run:huginn.call", "run:muninn.user", "run:heimdall.run.issue")
	caller, _ := check(w.verifier, r.service)
	r.client = caller.Client
	return r
}

func (w *runWorld) publish(user string) {
	w.t.Helper()
	require.NoError(w.t, publish.User{Cache: w.cache, Accounts: w.store, Names: func() []string { return nil }}.Publish(w.t.Context(), user))
}

func (w *runWorld) serviceKey(name string, scopes ...string) string {
	w.t.Helper()
	list, err := json.Marshal(scopes)
	require.NoError(w.t, err)
	_, secret := w.makeKey(w.signIn(w.owner), fmt.Sprintf(`{"name":%q,"client":{"name":%q},"scopes":%s}`, name, name, list))
	return secret
}

func (w *runWorld) ask(key, subject, run string, minutes int, scopes ...string) reply {
	w.t.Helper()
	body, err := json.Marshal(map[string]any{"run": run, "scopes": scopes, "minutes": minutes, "subject_token": subject})
	require.NoError(w.t, err)
	return w.call("POST", runsPath, key, string(body))
}

func (w *runWorld) made(got reply) string {
	w.t.Helper()
	require.Equal(w.t, http.StatusCreated, got.status, got.raw)
	token, _ := got.body["token"].(string)
	return token
}

// dead asserts that a token is refused once the services have forgotten what they remember.
func (w *runWorld) dead(tokens ...string) {
	w.t.Helper()
	w.clk.Add(5 * time.Second)
	for _, token := range tokens {
		_, status := check(w.verifier, token)
		require.Equal(w.t, http.StatusUnauthorized, status)
	}
}

func TestRun_ACredentialForOneRun(t *testing.T) {
	w := newRuns(t)
	got := w.ask(w.service, w.token, "slr_1", 30, "huginn.call")
	token := w.made(got)
	require.EqualValues(t, 1800, got.body["expires_in"])
	caller, status := check(w.verifier, token)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, []any{credential.Run, w.user, "slr_1", w.client, "huginn.call"},
		[]any{caller.Kind, caller.User, caller.Run.ID, caller.Run.Service, strings.Join(caller.Scopes, " ")})
	w.clk.Add(30*time.Minute - time.Second)
	_, status = check(w.verifier, token)
	require.Equal(t, http.StatusOK, status)
	w.clk.Add(time.Second)
	_, status = check(w.verifier, token)
	require.Equal(t, http.StatusUnauthorized, status)

	// It opens nothing of Heimdall, and the log holds none of the tokens.
	w.token = w.signIn(w.user)
	token = w.made(w.ask(w.service, w.token, "slr_1", 30, "huginn.call"))
	w.refused(w.call("GET", "/heimdall/v1/users", token, ""), http.StatusForbidden, "forbidden")
	w.refused(w.ask(token, "", "slr_2", 5, "huginn.call"), http.StatusForbidden, "forbidden") // it may start no run
	require.NotContains(t, w.logs.String(), token)
	require.NotContains(t, w.logs.String(), w.token)
}

func TestRun_TheLeastOfThree(t *testing.T) {
	w := newRuns(t)
	// The key does not pass saga.ingest on, so it is cut.
	require.Equal(t, []any{"huginn.call"}, w.ask(w.service, w.token, "slr_1", 5, "saga.ingest", "huginn.call").body["scopes"])
	w.refused(w.ask(w.service, w.token, "slr_2", 5, "saga.ingest"), http.StatusForbidden, "forbidden")
	// A scope for one thing is less than the whole one.
	require.Equal(t, []any{"muninn.user:spc_1"}, w.ask(w.service, w.token, "slr_3", 5, "muninn.user:spc_1").body["scopes"])
	for _, scope := range []string{"heimdall.users.write", "act_for_user", "vor.send", "brokkr.offer", "nothing", "a b"} {
		w.refused(w.ask(w.service, w.token, "slr_4", 5, scope), http.StatusBadRequest, "invalid_request")
	}
	for _, minutes := range []int{0, 61, -1} {
		w.refused(w.ask(w.service, w.token, "slr_4", minutes, "huginn.call"), http.StatusBadRequest, "invalid_request")
	}
	w.refused(w.ask(w.service, w.token, "a b", 5, "huginn.call"), http.StatusBadRequest, "invalid_request")
}

func TestRun_WhoMayAsk(t *testing.T) {
	w := newRuns(t)
	weak := w.serviceKey("weak", "run:huginn.call")
	_, alone := w.makeKey(w.signIn(w.owner), `{"name":"alone","scopes":["heimdall.run.issue","run:huginn.call"]}`)
	for what, key := range map[string]string{"no right to ask": weak, "no client": alone, "a person": w.token, "an owner": w.signIn(w.owner)} {
		got := w.ask(key, w.token, "slr_1", 5, "huginn.call")
		require.Equal(t, "forbidden", got.code(), what)
	}
	w.refused(w.ask(w.service, "", "slr_1", 5, "huginn.call"), http.StatusBadRequest, "invalid_request")
	for what, subject := range map[string]string{"nonsense": "x", "a key": w.service, "another run": w.made(w.ask(w.service, w.token, "slr_9", 5, "huginn.call"))} {
		require.Equal(t, "invalid_grant", w.ask(w.service, subject, "slr_1", 5, "huginn.call").code(), what)
	}
	w.clk.Add(time.Hour) // the token of the person has ended
	require.Equal(t, "invalid_grant", w.ask(w.service, w.token, "slr_1", 5, "huginn.call").code())
}

func TestRun_Renewed(t *testing.T) {
	w := newRuns(t)
	first := w.made(w.ask(w.service, w.token, "slr_1", 60, "huginn.call"))
	w.clk.Add(50 * time.Minute)
	// It is not made wider, and not by another service.
	w.refused(w.ask(w.service, first, "slr_1", 60, "muninn.user"), http.StatusForbidden, "forbidden")
	other := w.serviceKey("other", "heimdall.run.issue", "run:huginn.call")
	require.Equal(t, "invalid_grant", w.ask(other, first, "slr_1", 60, "huginn.call").code())
	second := w.made(w.ask(w.service, first, "slr_1", 60, "huginn.call"))
	w.clk.Add(20 * time.Minute)
	_, status := check(w.verifier, second)
	require.Equal(t, http.StatusOK, status)

	// Not for ever: after a day the user has to come back.
	last := second
	for w.clk.Add(30 * time.Minute); ; w.clk.Add(50 * time.Minute) { // the second one is 20 minutes old
		got := w.ask(w.service, last, "slr_1", 60, "huginn.call")
		if got.status != http.StatusCreated {
			require.Equal(t, "invalid_grant", got.code())
			break
		}
		last = w.made(got)
		require.Less(t, len(read(t, w.db, "SELECT id FROM heimdall_run_grant")), 2)
	}
	require.NotEqual(t, second, last)
}

func TestRun_Ended(t *testing.T) {
	w := newRuns(t)
	first := w.made(w.ask(w.service, w.token, "slr_1", 30, "huginn.call"))
	other := w.serviceKey("other", "heimdall.run.issue", "run:huginn.call")
	require.Equal(t, http.StatusNoContent, w.call("DELETE", runsPath+"/slr_1", other, "").status)
	_, status := check(w.verifier, first)
	require.Equal(t, http.StatusOK, status, "another service ended it")

	for range 2 { // it can be sent twice
		require.Equal(t, http.StatusNoContent, w.call("DELETE", runsPath+"/slr_1", w.service, "").status)
	}
	w.dead(first)
	require.Equal(t, "invalid_grant", w.ask(w.service, first, "slr_1", 30, "huginn.call").code())

	// A run that was ended and begun again does not wake its older token.
	second := w.made(w.ask(w.service, w.token, "slr_1", 30, "huginn.call"))
	w.clk.Add(5 * time.Second) // a service remembers the end for that long
	_, status = check(w.verifier, second)
	require.Equal(t, http.StatusOK, status)
	w.dead(first)

	// The cache forgets everything that it knew of the runs. The upkeep puts the living one back, and not the ended.
	gone := w.made(w.ask(w.service, w.token, "slr_2", 30, "huginn.call"))
	require.Equal(t, http.StatusNoContent, w.call("DELETE", runsPath+"/slr_2", w.service, "").status)
	require.NoError(t, w.cache.Set(t.Context(), credential.RunEntry(w.client, "slr_2"), "rgr_0", 0))
	require.NoError(t, w.cache.Del(t.Context(), credential.RunEntry(w.client, "slr_1")))
	w.dead(second)
	require.NoError(t, w.runs.Upkeep(t.Context()))
	w.dead(gone)
	_, status = check(w.verifier, second)
	require.Equal(t, http.StatusOK, status)
	require.False(t, w.has(credential.RunEntry(w.client, "slr_2")))

	w.clk.Add(48 * time.Hour)
	require.NoError(t, w.runs.Upkeep(t.Context()))
	require.Empty(t, read(t, w.db, "SELECT id FROM heimdall_run_grant"))
}

func TestRun_EndsWithTheUser(t *testing.T) {
	w := newRuns(t)
	token := w.made(w.ask(w.service, w.token, "slr_1", 30, "huginn.call"))
	w.exec(`UPDATE heimdall_user SET status = 'suspended' WHERE id = ?`, w.user)
	// The row is read, not the cache, which still has the record of the user.
	w.refused(w.ask(w.service, token, "slr_1", 30, "huginn.call"), http.StatusForbidden, "forbidden")
	w.publish(w.user)
	w.dead(token)
}

func TestRun_ForOneUser(t *testing.T) {
	w := newRuns(t)
	w.made(w.ask(w.service, w.token, "slr_1", 5, "huginn.call"))
	other := w.person("")
	w.publish(other)
	w.refused(w.ask(w.service, w.signIn(other), "slr_1", 5, "huginn.call"), http.StatusConflict, "in_use")
	w.clk.Add(6 * time.Minute)
	caller, _ := check(w.verifier, w.made(w.ask(w.service, w.signIn(other), "slr_1", 5, "huginn.call")))
	require.Equal(t, other, caller.User)
}

func TestRun_StartedByARun(t *testing.T) {
	w := newRuns(t)
	parent := w.made(w.ask(w.service, w.token, "slr_1", 30, "huginn.call", "heimdall.run.issue"))
	child := w.made(w.ask(parent, "", "slr_2", 20, "huginn.call"))
	caller, _ := check(w.verifier, child)
	require.Equal(t, []string{w.user, "slr_2", "slr_1", w.client}, []string{caller.User, caller.Run.ID, caller.Run.Parent, caller.Run.Service})

	w.refused(w.ask(parent, "", "slr_3", 20, "huginn.call", "muninn.user"), http.StatusForbidden, "forbidden") // wider
	w.refused(w.ask(parent, "", "slr_3", 31, "huginn.call"), http.StatusBadRequest, "invalid_request")         // longer
	w.refused(w.ask(parent, "", "slr_3", 5, "heimdall.run.issue"), http.StatusForbidden, "forbidden")
	w.refused(w.ask(child, "", "slr_3", 5, "huginn.call"), http.StatusForbidden, "forbidden")
	w.refused(w.ask(parent, w.token, "slr_3", 5, "huginn.call"), http.StatusBadRequest, "invalid_request")
	w.refused(w.ask(parent, "", "slr_1", 5, "huginn.call"), http.StatusForbidden, "forbidden")

	// The run ends its child and no other run. The end of the child leaves the parent.
	w.made(w.ask(w.service, w.token, "slr_8", 30, "huginn.call"))
	third := w.made(w.ask(parent, "", "slr_3", 20, "huginn.call"))
	for _, run := range []string{"slr_2", "slr_8", "slr_1"} {
		require.Equal(t, http.StatusNoContent, w.call("DELETE", runsPath+"/"+run, parent, "").status)
	}
	w.dead(child)
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_run_grant WHERE ended_at IS NULL"), 3)

	// The end of the parent ends the child.
	require.Equal(t, http.StatusNoContent, w.call("DELETE", runsPath+"/slr_1", w.service, "").status)
	w.dead(parent, third)
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_run_grant WHERE ended_at IS NULL"), 1)
}

func TestRun_MostChildren(t *testing.T) {
	w := newRuns(t)
	parent := w.made(w.ask(w.service, w.token, "slr_0", 30, "huginn.call", "heimdall.run.issue"))
	w.exec(`INSERT INTO heimdall_run_grant (id, tenant_id, service, run, user_id, parent_id, shown_at, expires_at)
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 95)
		SELECT 'x' || i, ?, ?, 'old_' || i, ?, (SELECT id FROM heimdall_run_grant WHERE run = 'slr_0'), 1, ? FROM n`,
		w.stack.Tenant, w.client, w.user, w.clk.Now().Add(time.Minute).UnixMilli())
	var (
		all    sync.WaitGroup
		mu     sync.Mutex
		status = map[int]int{}
	)
	for i := range 20 {
		all.Go(func() {
			got, err := w.send("POST", runsPath, parent, fmt.Sprintf(`{"run":"slr_c%d","scopes":["huginn.call"],"minutes":5}`, i))
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			status[got.status]++
		})
	}
	all.Wait()
	require.Equal(t, map[int]int{http.StatusCreated: 5, http.StatusBadRequest: 15}, status)
	w.clk.Add(2 * time.Minute) // the old ones have ended, so there is room again
	w.made(w.ask(parent, "", "slr_more", 5, "huginn.call"))
}

func TestRun_RightsOfTheKey(t *testing.T) {
	w := newRuns(t)
	developer := w.person("developer")
	for _, scope := range []string{"heimdall.run.issue", "run:huginn.call", "huginn.ceiling.run"} {
		w.refused(w.call("POST", "/heimdall/v1/keys", w.signIn(developer), `{"name":"n","scopes":["`+scope+`"]}`), http.StatusForbidden, "forbidden")
		w.refused(w.call("POST", "/heimdall/v1/me/keys", w.signIn(w.owner), `{"name":"n","scopes":["`+scope+`"]}`), http.StatusBadRequest, "invalid_request")
	}
	for _, scope := range []string{"run:heimdall.users.write", "run:act_for_user", "run:", "run:run:huginn.call"} {
		w.refused(w.call("POST", "/heimdall/v1/keys", w.signIn(w.owner), `{"name":"n","scopes":["`+scope+`"]}`), http.StatusBadRequest, "invalid_request")
	}
	_, secret := w.makeKey(w.signIn(w.owner), `{"name":"ceiling","client":{"name":"dagr"},"scopes":["huginn.ceiling.run"]}`)
	caller, _ := check(w.verifier, secret)
	require.Equal(t, []string{"huginn.ceiling.run"}, caller.Scopes)
	require.True(t, ids.Valid(caller.Client, "kcl"))
	// What a key passes on, it cannot use itself.
	caller, _ = check(w.verifier, w.service)
	require.NotContains(t, caller.Scopes, "huginn.call")
}
