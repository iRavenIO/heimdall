//go:build integration

package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/rq"
)

const botsPath = "/heimdall/v1/bots"

// robot is a program with its own key.
type robot struct {
	*runWorld
	id      string
	private ed25519.PrivateKey
}

func jwkOf(private ed25519.PrivateKey) string {
	return `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)) + `"}`
}

func pair(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return private
}

func (w *runWorld) bot(token, fields string) string {
	w.t.Helper()
	got := w.call("POST", botsPath, token, `{"name":"Night build","purpose":"Builds at night."`+fields+`}`)
	require.Equal(w.t, 201, got.status, got.raw)
	return got.body["id"].(string)
}

func (w *runWorld) addKey(token, bot string, private ed25519.PrivateKey) string {
	w.t.Helper()
	got := w.call("POST", botsPath+"/"+bot+"/keys", token, `{"name":"one","key":`+jwkOf(private)+`}`)
	require.Equal(w.t, 201, got.status, got.raw)
	return got.body["id"].(string)
}

func (w *runWorld) robot(token, fields string) (robot, string) {
	w.t.Helper()
	r := robot{runWorld: w, id: w.bot(token, fields), private: pair(w.t)}
	return r, w.addKey(token, r.id, r.private)
}

var statements atomic.Int64

func (r robot) says(audience string, change jwt.MapClaims) string {
	r.t.Helper()
	at := r.clk.Now()
	c := jwt.MapClaims{"iss": r.id, "sub": r.id, "aud": audience, "iat": at.Unix(), "exp": at.Add(time.Minute).Unix(), "jti": fmt.Sprint("s", statements.Add(1))}
	maps.Copy(c, change)
	text, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c).SignedString(r.private)
	require.NoError(r.t, err)
	return text
}

// shows sends a statement to the token address.
func (w *runWorld) shows(statement string, more ...string) (int, map[string]any) {
	w.t.Helper()
	f := url.Values{"grant_type": {"client_credentials"}, "client_assertion": {statement},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}}
	for i := 0; i < len(more); i += 2 {
		f.Set(more[i], more[i+1])
	}
	got := w.call("POST", "/heimdall/token", "", f.Encode(), "Content-Type", "application/x-www-form-urlencoded", "X-Forwarded-For", "10.9.9.1")
	return got.status, got.body
}

func (r robot) in(more ...string) string {
	r.t.Helper()
	status, body := r.shows(r.says(r.base+"/heimdall/token", nil), more...)
	require.Equal(r.t, 200, status, body)
	return body["access_token"].(string)
}

func (w *runWorld) shown(token, bot string) map[string]any {
	w.t.Helper()
	got := w.call("GET", botsPath+"/"+bot, token, "")
	require.Equal(w.t, 200, got.status, got.raw)
	return got.body
}

func (w *runWorld) change(token, bot, fields string) reply {
	w.t.Helper()
	return w.call("PATCH", botsPath+"/"+bot, token, fmt.Sprintf(`{"version":%v,%s}`, w.shown(token, bot)["version"], fields))
}

func (w *world) count(sql string, args ...any) int64 {
	w.t.Helper()
	rows, err := w.db.Query(context.Background(), rq.Strong, rq.Stmt{SQL: sql, Args: args})
	require.NoError(w.t, err)
	require.True(w.t, rows.Next())
	var n int64
	require.NoError(w.t, rows.Scan(&n))
	return n
}

func TestBots_WhoMakesOne(t *testing.T) {
	w := newRuns(t)
	body := `{"name":"a","purpose":"b"}`
	w.refused(w.call("POST", botsPath, w.token, body), 403, "forbidden") // the setting is off
	w.set.bots.Store(true)
	for name, bad := range map[string]string{
		"no purpose": `{"name":"a"}`, "no name": `{"purpose":"a"}`, "a scope of no run": `{"name":"a","purpose":"b","scopes":["heimdall.users.write"]}`,
		"an address": `{"name":"a","purpose":"b","email":"a@test.invalid"}`, "no such group": `{"name":"a","purpose":"b","groups":["grp_x"]}`,
	} {
		require.Equal(t, 400, w.call("POST", botsPath, w.token, bad).status, name)
	}
	for _, more := range []string{`"shared":true`, `"scopes":["heimdall.run.issue"]`, `"scopes":["huginn.ceiling.run"]`} {
		w.refused(w.call("POST", botsPath, w.token, `{"name":"a","purpose":"b",`+more+`}`), 403, "forbidden")
	}
	group := w.group(w.signIn(w.owner), "Night")
	w.refused(w.call("POST", botsPath, w.token, `{"name":"a","purpose":"b","groups":["`+group+`"]}`), 403, "forbidden")
	w.exec(`INSERT INTO heimdall_group_member (user_id, group_id, tenant_id, added_at) VALUES (?, ?, ?, 1)`, w.user, group, w.stack.Tenant)
	first := w.shown(w.token, w.bot(w.token, `,"scopes":["huginn.call","huginn.call"],"groups":["`+group+`"]`))
	require.Equal(t, w.user, first["owner"])
	require.Equal(t, []any{"huginn.call"}, first["scopes"])
	require.Equal(t, []any{group}, first["groups"])
	// At most three here, also when they are asked for at once.
	var made atomic.Int64
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			if got, err := w.send("POST", botsPath, w.token, body); err == nil && got.status == 201 {
				made.Add(1)
			}
		})
	}
	all.Wait()
	require.EqualValues(t, 2, made.Load())
	// The limit is not of an administrator, and neither is the setting.
	w.set.bots.Store(false)
	at := w.signIn(w.owner)
	for range 4 {
		require.Nil(t, w.shown(at, w.bot(at, `,"shared":true`))["owner"])
	}
	// No key and no run makes one.
	w.refused(w.call("POST", botsPath, w.key("heimdall.users.write"), body), 403, "forbidden")
}

func TestBots_IsAUserWithoutAWayIn(t *testing.T) {
	w := newRuns(t)
	at := w.signIn(w.owner)
	r, _ := w.robot(at, `,"scopes":["huginn.call"]`)
	require.Equal(t, []string{`{"kind":"bot","user":"` + r.id + `"}`}, func() (out []string) {
		for _, m := range w.messages("odin.heimdall.user.created") {
			if m["user"] == r.id {
				b, _ := json.Marshal(m)
				out = append(out, string(b))
			}
		}
		return out
	}())
	_, err := w.sessions.Create(context.Background(), sess.New{User: r.id, Client: "cli_yggdrasil", AuthTime: w.clk.Now()})
	require.Error(t, err)
	// Neither a role nor a way in, whoever writes it.
	w.exec(`INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at) VALUES (?, ?, 'x', 1)`, r.id, w.stack.Tenant)
	require.Zero(t, w.count(`SELECT COUNT(*) FROM heimdall_password WHERE user_id = ?`, r.id))
	require.NotEqual(t, 200, w.call("PUT", membersPath+"/"+r.id, at, `{"role":"admin"}`).status)
	require.Empty(t, w.role(r.id))
	require.NotEqual(t, 200, w.call("POST", movePath, at, `{"user":"`+r.id+`"}`).status)
	// The routes of people do not write it, and lists leave it out unless they are asked.
	w.refused(w.patch(at, r.id, `"display_name":"x"`), 404, "not_found")
	w.refused(w.call("DELETE", usersPath+"/"+r.id, at, ""), 404, "not_found")
	require.NotContains(t, listed(w.call("GET", usersPath, at, "")), r.id)
	require.NotContains(t, listed(w.call("GET", usersPath+"?q=Night", at, "")), r.id)
	require.Equal(t, []string{r.id}, listed(w.call("GET", usersPath+"?kind=bot", at, "")))
	require.Equal(t, 400, w.call("GET", usersPath+"?kind=dog", at, "").status)
	got := w.call("GET", usersPath+"/"+r.id, at, "")
	require.Equal(t, []any{"bot", ""}, []any{got.body["kind"], got.body["email"]}, got.raw)
	require.Equal(t, "person", w.call("GET", usersPath+"/"+w.user, at, "").body["kind"])
	// No row can be half of one.
	_, err = w.db.Exec(context.Background(), rq.Stmt{SQL: `UPDATE heimdall_user SET kind = 'person' WHERE id = ?`, Args: []any{r.id}})
	require.Error(t, err)
}

func TestBots_OwnerAndAdministrators(t *testing.T) {
	w := newRuns(t)
	w.set.bots.Store(true)
	id := w.bot(w.token, "")
	at, other := w.signIn(w.owner), w.signIn(w.person("manager"))
	for _, call := range [][2]string{{"GET", ""}, {"PATCH", `{"version":1}`}, {"DELETE", ""}} {
		w.refused(w.call(call[0], botsPath+"/"+id, other, call[1]), 404, "not_found")
	}
	w.refused(w.call("POST", botsPath+"/"+id+"/code", other, ""), 404, "not_found")
	w.refused(w.call("GET", botsPath+"?of=all", other, ""), 403, "forbidden")
	list := func(token, of string) (out []string) {
		got := w.call("GET", botsPath+of, token, "")
		require.Equal(t, 200, got.status, got.raw)
		for _, b := range got.body["bots"].([]any) {
			out = append(out, b.(map[string]any)["id"].(string))
		}
		return out
	}
	require.Equal(t, []string{id}, list(w.token, ""))
	require.Empty(t, list(at, ""))
	require.Equal(t, []string{id}, list(at, "?of=all"))

	require.Equal(t, 200, w.change(w.token, id, `"name":"Day build","purpose":"By day.","scopes":["huginn.call"]`).status)
	require.Equal(t, "Day build", w.shown(w.token, id)["name"])
	w.refused(w.change(w.token, id, `"owner":""`), 403, "forbidden")
	w.refused(w.change(w.token, id, `"attributes":{"a":"b"}`), 403, "forbidden")
	w.refused(w.change(w.token, id, `"scopes":["huginn.ceiling.run"]`), 403, "forbidden")
	w.refused(w.call("PATCH", botsPath+"/"+id, w.token, `{"version":1,"name":"x"}`), 409, "version_conflict")
	// What an administrator gave, the owner may leave.
	require.Equal(t, 200, w.change(at, id, `"scopes":["huginn.ceiling.run"],"attributes":{"a":"b"}`).status)
	require.Equal(t, 200, w.change(w.token, id, `"scopes":["huginn.ceiling.run","huginn.call"]`).status)
	require.Equal(t, 400, w.change(at, id, `"owner":"`+id+`"`).status)
	require.Equal(t, 200, w.change(at, id, `"owner":""`).status)
	w.refused(w.call("GET", botsPath+"/"+id, w.token, ""), 404, "not_found")
	require.Equal(t, 200, w.change(at, id, `"owner":"`+w.user+`"`).status)

	// Its owner goes: it works on, and the administrators see why it is theirs.
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+w.user, at, "").status)
	require.Equal(t, []string{id}, list(at, "?of=administrators"))
	left := w.shown(at, id)
	require.Equal(t, []any{nil, "active"}, []any{left["owner"], left["status"]})
	require.NotEmpty(t, left["left_at"])
}

func TestBots_SignsIn(t *testing.T) {
	w := newRuns(t)
	w.set.bots.Store(true)
	r, key := w.robot(w.token, `,"scopes":["huginn.call","muninn.user"]`)
	token := r.in()
	caller, status := check(w.verifier, token)
	require.Equal(t, 200, status)
	require.Equal(t, []any{credential.Run, r.id, key + "-0", "huginn.call muninn.user"}, []any{caller.Kind, caller.User, caller.Run.ID, strings.Join(caller.Scopes, " ")})
	require.NotEmpty(t, w.shown(w.token, r.id)["keys"].([]any)[0].(map[string]any)["last_used_at"])
	require.NotContains(t, w.logs.String(), token)

	less, _ := check(w.verifier, r.in("scope", "muninn.user:spc_1"))
	require.Equal(t, []string{"muninn.user:spc_1"}, less.Scopes)
	status, body := w.shows(r.says(w.base+"/heimdall/token", nil), "scope", "saga.ingest")
	require.Equal(t, []any{400, "invalid_scope"}, []any{status, body["error"]})

	// Of what is refused the program learns nothing, and its owner learns why.
	address := w.base + "/heimdall/token"
	used := r.says(address, nil)
	status, _ = w.shows(used)
	require.Equal(t, 200, status)
	stranger := robot{runWorld: w, id: r.id, private: pair(t)}
	second, _ := w.robot(w.token, `,"scopes":["huginn.call"]`)
	for _, c := range []struct{ statement, why string }{
		{used, "used"}, {stranger.says(address, nil), "signature"}, {robot{runWorld: w, id: r.id, private: second.private}.says(address, nil), "signature"},
		{r.says(w.base+botsPath+"/register", nil), "audience"}, {r.says(address, jwt.MapClaims{"iat": 1, "exp": 2}), "time"},
	} {
		status, body := w.shows(c.statement)
		require.Equal(t, []any{401, "invalid_client", "The client is unknown or its statement is not good."}, []any{status, body["error"], body["error_description"]}, c.why)
		require.Equal(t, c.why, w.shown(w.token, r.id)["last_refusal"].(map[string]any)["reason"])
	}
	status, body = w.shows(robot{runWorld: w, id: w.user, private: r.private}.says(address, nil))
	require.Equal(t, []any{401, "The client is unknown or its statement is not good."}, []any{status, body["error_description"]})
	// Somebody who tries many times is slowed. The bot, from the same network, is not.
	for range 12 {
		status, _ = w.shows(stranger.says(address, nil))
	}
	require.Equal(t, 429, status)
	r.in()
}

func TestBots_EndsWithinFiveSeconds(t *testing.T) {
	w := newRuns(t)
	w.set.bots.Store(true)
	r, key := w.robot(w.token, `,"scopes":["huginn.call","muninn.user"]`)
	good := func(token string) {
		t.Helper()
		_, status := check(w.verifier, token)
		require.Equal(t, 200, status)
	}
	// A right that is taken away.
	old := r.in()
	good(old)
	require.Equal(t, 200, w.change(w.token, r.id, `"scopes":["huginn.call"]`).status)
	w.dead(old)
	// Suspended, and back.
	old = r.in()
	good(old)
	require.Equal(t, 200, w.change(w.token, r.id, `"status":"suspended"`).status)
	w.dead(old)
	status, _ := w.shows(r.says(w.base+"/heimdall/token", nil))
	require.Equal(t, 401, status)
	require.Equal(t, "suspended", w.shown(w.token, r.id)["last_refusal"].(map[string]any)["reason"])
	require.Equal(t, 200, w.change(w.token, r.id, `"status":"active"`).status)
	w.clk.Add(6 * time.Second)

	// A change of its key without a request that is refused: both are good until the old one is taken back.
	before := r.in()
	next := robot{runWorld: w, id: r.id, private: pair(t)}
	w.addKey(w.token, r.id, next.private)
	w.refused(w.call("POST", botsPath+"/"+r.id+"/keys", w.token, `{"key":`+jwkOf(pair(t))+`}`), 409, "in_use")
	after := next.in()
	good(before)
	good(after)
	// A run that the old credential started goes with it.
	child := w.made(w.ask(w.service, r.in(), "slr_child", 5, "huginn.call"))
	good(child)
	require.Equal(t, 204, w.call("DELETE", botsPath+"/"+r.id+"/keys/"+key, w.token, "").status)
	require.Equal(t, 204, w.call("DELETE", botsPath+"/"+r.id+"/keys/"+key, w.token, "").status)
	w.dead(before, child)
	good(next.in())
	good(after)
	status, _ = w.shows(r.says(w.base+"/heimdall/token", nil))
	require.Equal(t, 401, status)
	require.NotEqual(t, 201, w.call("POST", botsPath+"/"+r.id+"/keys", w.token, `{"key":`+jwkOf(r.private)+`}`).status, "a key that was taken back")

	// Deleted, with all that there was of it.
	require.Equal(t, 204, w.call("DELETE", botsPath+"/"+r.id, w.token, "").status)
	w.dead(after)
	require.Equal(t, 204, w.call("DELETE", botsPath+"/"+r.id, w.token, "").status)
	w.refused(w.call("GET", botsPath+"/"+r.id, w.token, ""), 404, "not_found")
	require.Len(t, w.queue.Sent("odin.heimdall.user.deleted"), 1)
	require.Zero(t, w.count(`SELECT COUNT(*) FROM heimdall_bot_key WHERE user_id = ?`, r.id))
	require.NotContains(t, w.everything(), "Builds at night.")
	status, _ = w.shows(next.says(w.base+"/heimdall/token", nil))
	require.Equal(t, 401, status)
}

func TestBots_ARunOfItsOwn(t *testing.T) {
	w := newRuns(t)
	w.set.bots.Store(true)
	r, _ := w.robot(w.token, `,"scopes":["huginn.call"]`)
	got := w.ask(w.service, r.in(), "slr_bot", 30, "huginn.call", "muninn.user")
	caller, status := check(w.verifier, w.made(got))
	require.Equal(t, 200, status)
	require.Equal(t, []any{r.id, "slr_bot", "huginn.call"}, []any{caller.User, caller.Run.ID, strings.Join(caller.Scopes, " ")}, "no more than the bot holds")
	// A right that the bot loses is not renewed, and ends the run.
	token := w.made(got)
	require.Equal(t, 200, w.change(w.token, r.id, `"scopes":["muninn.user"]`).status)
	w.dead(token)
	w.refused(w.ask(w.service, token, "slr_bot", 30, "huginn.call"), 401, "invalid_grant")
	_, status = check(w.verifier, w.made(w.ask(w.service, r.in(), "slr_bot2", 30, "huginn.call", "muninn.user")))
	require.Equal(t, 200, status)
}

func TestBots_RegistersWithACode(t *testing.T) {
	w := newRuns(t)
	w.set.bots.Store(true)
	id := w.bot(w.token, `,"scopes":["huginn.call"]`)
	code := func() string {
		t.Helper()
		got := w.call("POST", botsPath+"/"+id+"/code", w.token, "")
		require.Equal(t, 201, got.status, got.raw)
		require.Equal(t, w.base+botsPath+"/register", got.body["register"])
		return got.body["code"].(string)
	}
	body := func(r robot, code, statement string) string {
		b, err := json.Marshal(map[string]any{"code": code, "key": json.RawMessage(jwkOf(r.private)), "statement": statement, "name": "laptop"})
		require.NoError(t, err)
		return string(b)
	}
	send := func(r robot, code, statement string) reply {
		got, err := w.send("POST", botsPath+"/register", "", body(r, code, statement))
		require.NoError(t, err)
		return got
	}
	address := w.base + botsPath + "/register"
	r := robot{runWorld: w, id: id, private: pair(t)}
	first := code()
	w.refused(send(r, "wrong", r.says(address, nil)), 401, "invalid_credentials")
	w.refused(send(r, first, robot{runWorld: w, id: id, private: pair(t)}.says(address, nil)), 401, "invalid_credentials")
	w.refused(send(r, first, r.says(w.base+"/heimdall/token", nil)), 401, "invalid_credentials")
	second := code() // it takes the place of the first
	w.refused(send(r, first, r.says(address, nil)), 401, "invalid_credentials")
	w.clk.Add(time.Hour)
	w.refused(send(r, second, r.says(address, nil)), 401, "invalid_credentials")
	w.token = w.signIn(w.user)

	// Of fifty who come with one code, one gets in.
	third, bodies := code(), make([]string, 50)
	for i := range bodies {
		one := robot{runWorld: w, id: id, private: pair(t)}
		bodies[i] = body(one, third, one.says(address, nil))
	}
	var made atomic.Int64
	var all sync.WaitGroup
	for _, b := range bodies {
		all.Go(func() {
			if got, err := w.send("POST", botsPath+"/register", "", b); err == nil && got.status == 201 {
				made.Add(1)
			}
		})
	}
	all.Wait()
	require.EqualValues(t, 1, made.Load())
	require.Len(t, w.shown(w.token, id)["keys"], 1)

	got := send(r, code(), "x")
	w.refused(got, 401, "invalid_credentials")
	got = send(r, code(), r.says(address, nil))
	require.Equal(t, 201, got.status, got.raw)
	require.Equal(t, id, got.body["bot"])
	r.in()
	require.NotContains(t, w.everything(), third)
	require.NotContains(t, w.logs.String(), third)
}

// A right that is taken away while the bot signs in is not in what it gets.
func TestBots_ChangedWhileItSignsIn(t *testing.T) {
	w := newRuns(t)
	w.set.bots.Store(true)
	r, key := w.robot(w.token, `,"scopes":["huginn.call"]`)
	stale, found, err := w.store.Bot(t.Context(), r.id)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, 200, w.change(w.token, r.id, `"scopes":[]`).status)
	_, _, err = w.runs.ForBot(t.Context(), stale, key, stale.Scopes)
	require.Error(t, err)
	require.Zero(t, w.count(`SELECT COUNT(*) FROM heimdall_run_grant WHERE user_id = ? AND ended_at IS NULL`, r.id))
	// And what a person who has lost the right writes is not written.
	w.exec(`UPDATE heimdall_bot SET owner_id = NULL WHERE user_id = ?`, r.id)
	stale, _, err = w.store.Bot(t.Context(), r.id)
	require.NoError(t, err)
	written, err := w.store.ChangeBot(t.Context(), stale, w.user, w.clk.Now())
	require.NoError(t, err)
	require.False(t, written)
	written, err = w.store.AddBotKey(t.Context(), r.id, store.BotKey{ID: "bky_x", JWK: "{}", Thumbprint: "x", CreatedAt: w.clk.Now()}, w.user)
	require.NoError(t, err)
	require.False(t, written)
	written, err = w.store.RevokeBotKey(t.Context(), r.id, key, w.user, w.clk.Now())
	require.NoError(t, err)
	require.False(t, written)
	require.Equal(t, domain.StatusActive, stale.Status)
}

func codeHashOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
