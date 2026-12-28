//go:build integration

package app

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/token"
	"github.com/iRavenIO/heimdall/internal/txn"
)

const direct = `{"name":"Direct","kind":"public","redirect_uris":[],"direct_signin":true,"scopes":["openid","email","profile","muninn.user"]`

const allOfDirect = "openid email profile muninn.user"

// inApp signs the person in with the application's own screens. An app is no browser: it sends no Origin and no cookie.
func (w *world) inApp(client string, a account) (access, refresh string) {
	w.t.Helper()
	post := func(path, body string) reply { return w.call("POST", path, "", body) }
	begun := post("/heimdall/v1/signin/start", `{"client_id":"`+client+`"}`)
	require.Equal(w.t, 200, begun.status, begun.raw)
	of := `{"transaction":"` + begun.body["transaction"].(string) + `","transaction_secret":"` + begun.body["transaction_secret"].(string) + `"`
	passed := post("/heimdall/v1/signin/password", of+`,"email":"`+a.email+`","password":"`+passWord+`"}`)
	require.Equal(w.t, "ready", passed.body["state"], passed.raw)
	done := post("/heimdall/v1/signin/finish", of+`}`)
	require.Equal(w.t, 200, done.status, done.raw)
	access = done.body["access_token"].(string)
	require.Equal(w.t, claimsOf(w.t, access)["scope"], done.body["scope"])
	return access, done.body["refresh_token"].(string)
}

// renewed answers a renewal at the client.
func (w *world) renewed(client, refresh string) reply {
	w.t.Helper()
	res, raw := w.form("/heimdall/token", refreshForm(client, "", refresh), "")
	out := reply{status: res.StatusCode, raw: raw}
	require.NoError(w.t, json.Unmarshal([]byte(raw), &out.body))
	return out
}

func (w *world) mark(client string) string {
	w.t.Helper()
	return read(w.t, w.db, `SELECT name || '|' || kind || '|' || direct_signin || '|' || own_app || '|' || disabled || '|' || scopes || '|' || version
		FROM heimdall_client WHERE id = '`+client+`'`)[0]
}

func TestOwnApp_OnlyTheOwnerChangesIt(t *testing.T) {
	w := accounts(t)
	owner := w.signIn(w.person("owner"))
	person := w.person("admin")
	admin := w.signIn(person)
	refused := func(got reply) {
		t.Helper()
		w.refused(got, 403, "forbidden")
		require.Contains(t, got.raw, `"reason":"own_app"`)
	}

	// An admin neither makes a marked client nor marks one.
	refused(w.call("POST", clientsPath, admin, direct+`,"own_app":true}`))
	plain := w.application(admin, direct+`}`)
	was := w.mark(plain)
	refused(w.patchClient(admin, plain, `"own_app":true`))
	require.Equal(t, was, w.mark(plain))
	// The mark needs a public client with its own screens.
	for _, body := range []string{`{"name":"n","kind":"confidential","redirect_uris":[],"direct_signin":true,"own_app":true}`,
		`{"name":"n","kind":"public","redirect_uris":[],"own_app":true}`} {
		w.refused(w.call("POST", clientsPath, owner, body), 400, "invalid_request")
	}

	id := w.application(owner, direct+`,"own_app":true}`)
	sent := w.queue.Sent("odin.heimdall.config.changed")
	require.Contains(t, string(sent[len(sent)-1].Data), `"own_app":true`)
	was = w.mark(id)
	for _, fields := range []string{`"own_app":false`, `"redirect_uris":["https://admin.test/cb"]`, `"allowed_origins":["https://admin.test"]`,
		`"scopes":["openid","huginn.call"]`, `"enabled":false`, `"name":"x"`, `"kind":"confidential","own_app":false`} {
		refused(w.patchClient(admin, id, fields))
	}
	refused(w.call("POST", clientsPath+"/"+id+"/secret", admin, ""))
	refused(w.call("DELETE", clientsPath+"/"+id, admin, ""))
	require.Contains(t, w.call("GET", clientsPath, admin, "").raw, `"own_app":true`)

	// Nor by a statement that a handler could send, when the mark was set after the handler read the client.
	ctx, now := context.Background(), w.clk.Now()
	off, err := w.store.SwitchOffClient(ctx, person, id, now)
	require.NoError(t, err)
	require.False(t, off)
	w.exec("UPDATE heimdall_client SET disabled = 1 WHERE id = ?", id)
	require.NoError(t, w.store.DeleteClient(ctx, person, id))
	w.exec("UPDATE heimdall_client SET disabled = 0 WHERE id = ?", id)
	for client, marked := range map[string]bool{id: false, plain: true} {
		all, err := w.store.AppClients(ctx, client)
		require.NoError(t, err)
		all[0].OwnApp = marked
		written, err := w.store.UpdateClient(ctx, person, all[0], "", now)
		require.NoError(t, err)
		require.False(t, written)
	}
	made, err := w.store.CreateClient(ctx, person, store.AppClient{ID: "cli_x", Name: "x", Kind: "public", OwnApp: true}, "", now)
	require.NoError(t, err)
	require.False(t, made)
	require.Equal(t, was, w.mark(id))

	// The owner does all of it.
	for _, fields := range []string{`"direct_signin":false`, `"kind":"confidential"`} {
		w.refused(w.patchClient(owner, id, fields), 400, "invalid_request")
	}
	w.refused(w.call("POST", clientsPath+"/"+id+"/secret", owner, ""), 400, "invalid_request")
	require.Equal(t, 200, w.patchClient(owner, id, `"name":"Ours","scopes":["openid"]`).status)
	sent = w.queue.Sent("odin.heimdall.config.changed")
	require.NotContains(t, string(sent[len(sent)-1].Data), "own_app", "told only when it changes")
	require.Equal(t, 200, w.patchClient(owner, id, `"own_app":false`).status)
	sent = w.queue.Sent("odin.heimdall.config.changed")
	require.Contains(t, string(sent[len(sent)-1].Data), `"own_app":false`)
	require.Equal(t, 200, w.patchClient(owner, id, `"own_app":true`).status)
	require.Equal(t, 204, w.call("DELETE", clientsPath+"/"+id, owner, "").status)
}

func TestOwnApp_WhatASignInGives(t *testing.T) {
	w := accounts(t)
	owner := w.signIn(w.person("owner"))
	a := w.account()
	w.exec(`INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at) VALUES (?, ?, 'admin', ?, 1, 1)`,
		a.id, w.stack.Tenant, a.id)
	ours, stranger := w.application(owner, direct+`,"own_app":true}`), w.application(owner, direct+`}`)

	access, refresh := w.inApp(ours, a)
	claims := claimsOf(t, access)
	require.Equal(t, allOfDirect, claims["scope"])
	require.Equal(t, true, claims["own_app"])
	require.NotContains(t, claims, "first_party")
	require.NotContains(t, claims, "role")

	// The same list without the mark gives what was given before, and no other way of signing in gives the claim.
	theirs, _ := w.inApp(stranger, a)
	require.Equal(t, "openid email profile", claimsOf(t, theirs)["scope"])
	for _, c := range []map[string]any{claimsOf(t, theirs), claimsOf(t, w.granted(a.id, stranger, "openid", "muninn.user").Access),
		claimsOf(t, a.token)} {
		require.NotContains(t, c, "own_app")
	}

	// A scope that is taken from the client is gone at the next renewal.
	require.Equal(t, 200, w.patchClient(owner, ours, `"scopes":["openid","email"]`).status)
	next := w.renewed(ours, refresh)
	require.Equal(t, 200, next.status, next.raw)
	claims = claimsOf(t, next.body["access_token"].(string))
	require.Equal(t, "openid email", claims["scope"])
	require.Equal(t, true, claims["own_app"])
}

// Taking the mark off ends what signed in under it, also when the cache fails on the way and the owner tries again.
func TestOwnApp_WithoutTheMarkNothingStays(t *testing.T) {
	w := accounts(t)
	owner := w.signIn(w.person("owner"))
	a := w.account()
	undone := 0
	for n := 0; ; n++ {
		id := w.application(owner, direct+`,"own_app":true}`)
		access, refresh := w.inApp(id, a)
		w.clk.Add(time.Second)
		w.spy.mu.Lock()
		w.spy.armed, w.spy.n, w.spy.failed = true, n, ""
		w.spy.mu.Unlock()
		first := w.patchClient(owner, id, `"own_app":false`)
		w.spy.mu.Lock()
		failed := w.spy.failed
		w.spy.armed = false
		w.spy.mu.Unlock()
		if failed != "" {
			require.GreaterOrEqual(t, first.status, 500, failed)
			// All of it is done or none, and the app takes sign-ins, also when the owner does not try again.
			sent := w.queue.Sent("odin.heimdall.config.changed")
			told := strings.Contains(string(sent[len(sent)-1].Data), `"own_app":false`)
			now, _ := w.inApp(id, a)
			if strings.HasPrefix(failed, "set heimdall:origins") {
				require.True(t, told)
				require.Equal(t, "openid email profile", claimsOf(t, now)["scope"], failed)
			} else {
				undone++
				require.False(t, told, failed)
				require.Equal(t, allOfDirect, claimsOf(t, now)["scope"], failed)
			}
			require.Equal(t, 200, w.patchClient(owner, id, `"own_app":false`).status, failed)
		} else {
			require.Equal(t, 200, first.status, first.raw)
		}
		w.clk.Add(5 * time.Second)
		w.refused(w.call("GET", "/heimdall/userinfo", access, ""), 401, "invalid_token")
		require.Equal(t, 400, w.renewed(id, refresh).status, failed)
		// The client goes on as any other one.
		again, _ := w.inApp(id, a)
		require.Equal(t, "openid email profile", claimsOf(t, again)["scope"], failed)
		require.NotContains(t, claimsOf(t, again), "own_app", failed)
		require.Equal(t, 204, w.call("DELETE", clientsPath+"/"+id, owner, "").status)
		if failed == "" {
			require.Greater(t, undone, 3, "too few steps were stopped")
			return
		}
	}
}

// A removal that the statement refuses, because the client changed at the same moment, ends nobody's session.
func TestOwnApp_RefusedRemovalEndsNothing(t *testing.T) {
	w := accounts(t)
	owner := w.signIn(w.person("owner"))
	a := w.account()
	id := w.application(owner, direct+`,"own_app":true}`)
	access, refresh := w.inApp(id, a)
	w.exec(`CREATE TRIGGER heimdall_test_refuses BEFORE UPDATE ON heimdall_client BEGIN SELECT RAISE(IGNORE); END`)
	w.refused(w.patchClient(owner, id, `"own_app":false`), 409, "version_conflict")
	w.exec(`DROP TRIGGER heimdall_test_refuses`)
	w.clk.Add(5 * time.Second)
	require.Equal(t, 200, w.call("GET", me, access, "").status)
	require.Equal(t, 200, w.renewed(id, refresh).status)
	w.inApp(id, a)
}

var ownAppRoutes = []string{"GET " + me, "DELETE " + me, "GET " + me + "/sessions", "DELETE " + me + "/sessions", "DELETE " + me + "/sessions/{id}",
	"GET " + me + "/passkeys", "POST " + me + "/passkeys/options", "POST " + me + "/passkeys", "DELETE " + me + "/passkeys/{id}"}

// withPasskeys has passkeys on, which the network address of the test server switches off.
type withPasskeys struct{ txn.Settings }

func (s withPasskeys) Bool(name string) bool {
	return name == "heimdall.signin.passkey.enabled" || s.Settings.Bool(name)
}

func TestOwnApp_OpensItsRoutesAndNoOther(t *testing.T) {
	w := accounts(t)
	w.auth.Settings, w.auth.BaseURL = withPasskeys{w.auth.Settings}, "https://heimdall.test"
	owner := w.signIn(w.person("owner"))
	a, b := w.account(), w.account()
	ours, stranger := w.application(owner, direct+`,"own_app":true}`), w.application(owner, direct+`}`)
	access, _ := w.inApp(ours, a)
	theirs, _ := w.inApp(stranger, a)

	// Ending the other sessions comes after the walk, because it ends the stranger's. The deletion has its own test.
	open := 0
	for _, r := range w.every {
		method, pattern, _ := strings.Cut(r.Pattern, " ")
		account := strings.HasPrefix(pattern, me)
		if r.Rule.AllowAnonymous && !account || pattern == "/heimdall/userinfo" || r.Pattern == "DELETE "+me {
			continue
		}
		path := parameter.ReplaceAllString(pattern, a.id)
		require.Contains(t, []int{403, 404}, w.call(method, path, theirs, `{}`, "Origin", w.base).status, r.Pattern)
		if account {
			w.refused(w.call(method, path, theirs, `{}`, "Origin", w.base), 403, "forbidden")
			require.Equal(t, 401, w.call(method, path, "", `{}`, "Origin", w.base).status, r.Pattern)
		}
		if r.Pattern == "DELETE "+me+"/sessions" {
			continue
		}
		got := w.call(method, path, access, `{}`, "Origin", w.base)
		mine := false
		for _, o := range ownAppRoutes {
			mine = mine || o == r.Pattern
		}
		if mine {
			open++
			require.Contains(t, []int{200, 204, 400, 404}, got.status, r.Pattern+got.raw)
		} else {
			require.Contains(t, []int{403, 404}, got.status, r.Pattern+got.raw)
		}
	}
	require.Equal(t, len(ownAppRoutes)-2, open)
	require.Equal(t, 204, w.call("DELETE", me+"/sessions", access, "").status)
	w.clk.Add(5 * time.Second)
	w.out(theirs)
	w.out(a.token)

	// Only the caller's own.
	require.Equal(t, a.id, w.call("GET", me, access, "").body["id"])
	_, _, second := w.session(a.id, 0)
	list := w.call("GET", me+"/sessions", access, "")
	require.Contains(t, list.raw, second)
	require.NotContains(t, list.raw, b.session)
	require.Equal(t, 204, w.call("DELETE", me+"/sessions/"+b.session, access, "").status)
	require.Equal(t, 200, w.call("GET", me, b.token, "").status, "another's session was ended")

	// Another form of the claim is no mark, and neither is one beside first_party.
	signer := w.auth.Keys.(*token.Signer)
	theirs, _ = w.inApp(stranger, a)
	base := claimsOf(t, theirs)
	withClaims := func(more map[string]any) string {
		claims := jwt.MapClaims{}
		for _, from := range []map[string]any{base, more} {
			for k, v := range from {
				claims[k] = v
			}
		}
		forged, err := signer.Sign(claims)
		require.NoError(t, err)
		return forged
	}
	for _, more := range []map[string]any{{"own_app": "true"}, {"own_app": 1}, {"own_app": []bool{true}}, {"own_app": false}} {
		forged := withClaims(more)
		w.refused(w.call("GET", me, forged, ""), 403, "forbidden")
		w.refused(w.call("DELETE", me, forged, ""), 403, "forbidden")
	}
	// Heimdall never writes both, so such a token is refused whole.
	both := withClaims(map[string]any{"own_app": true, "first_party": "no"})
	w.refused(w.call("GET", me, both, ""), 401, "invalid_token")
	w.refused(w.call("DELETE", me, both, ""), 401, "invalid_token")
	require.Equal(t, 200, w.call("GET", me, withClaims(map[string]any{"own_app": true}), "").status, "the right form is taken")
}

func TestOwnApp_DeletesTheAccount(t *testing.T) {
	w := accounts(t)
	ownerAccount := w.account()
	w.exec(`INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at) VALUES (?, ?, 'owner', ?, 1, 1)`,
		ownerAccount.id, w.stack.Tenant, ownerAccount.id)
	owner := w.signIn(ownerAccount.id)
	ours, stranger := w.application(owner, direct+`,"own_app":true}`), w.application(owner, direct+`}`)
	a, b := w.account(), w.account()
	kept, _ := w.inApp(ours, b)

	theirs, _ := w.inApp(stranger, a)
	w.refused(w.call("DELETE", me, theirs, `{"password":"`+passWord+`"}`), 403, "forbidden")
	of, _ := w.inApp(ours, ownerAccount)
	require.Contains(t, w.call("DELETE", me, of, "").raw, `"reason":"owner"`)

	old, _ := w.inApp(ours, a)
	w.clk.Add(11 * time.Minute)
	late := w.call("DELETE", me, old, "")
	w.refused(late, 403, "forbidden")
	require.Contains(t, late.raw, `"reason":"sign_in_again"`)
	w.refused(w.call("DELETE", me, old, `{"password":"not the password"}`), 401, "invalid_credentials")
	require.Empty(t, w.queue.Sent("odin.heimdall.user.deleted"))

	access, refresh := w.inApp(ours, a)
	at, console, _ := w.session(a.id, 0)
	_, secret := w.ownKey(at, `{"name":"k"}`)
	status, _ := w.asKey(secret)
	require.Equal(t, 200, status)
	require.NoError(t, w.store.SetConsent(context.Background(), a.id, stranger, []string{"openid"}, w.clk.Now()))
	w.clk.Add(time.Second)
	got := w.call("DELETE", me, access, "")
	require.Equal(t, 204, got.status, got.raw)
	// Sent again, as after a lost answer, while the token is still taken: the session has ended.
	w.refused(w.call("DELETE", me, access, ""), 401, "invalid_token")

	w.clk.Add(5 * time.Second)
	for _, dead := range []string{access, old, at, a.token} {
		w.out(dead)
	}
	require.Equal(t, 400, w.renewed(ours, refresh).status)
	require.Equal(t, 400, w.renewed("cli_yggdrasil", console).status)
	status, _ = w.asKey(secret)
	require.Equal(t, 401, status)
	require.Equal(t, []string{"deleted"}, read(t, w.db, "SELECT status FROM heimdall_user WHERE id = '"+a.id+"'"))
	require.Empty(t, read(t, w.db, "SELECT client_id FROM heimdall_consent WHERE user_id = '"+a.id+"'"))
	sent := w.queue.Sent("odin.heimdall.user.deleted")
	require.Len(t, sent, 1)
	require.JSONEq(t, `{"user":"`+a.id+`"}`, string(sent[0].Data))
	require.Equal(t, 200, w.call("GET", me, kept, "").status, "another person's account")
}

// The routes that an app calls without Origin. What a browser may have sent is refused without it, as before.
func TestAppWithoutOrigin_NothingOfABrowser(t *testing.T) {
	w := accounts(t)
	for path, body := range map[string]string{
		"signin/start": `{}`, "signin/transaction": `{}`, "signin/password": `{}`, "signin/finish": `{}`, "signin/totp": `{}`, "signin/new-password": `{}`,
		"signin/email-code/send": `{}`, "signin/email-code/verify": `{}`, "signin/passkey/options": `{}`, "signin/passkey/verify": `{}`,
		"register": `{}`, "register/verify": `{}`, "register/resend": `{}`, "password/forgot": `{}`, "password/reset": `{}`,
	} {
		path = "/heimdall/v1/" + path
		got := w.call("POST", path, "", body)
		require.NotEqual(t, "forbidden", got.code(), "%s: %s", path, got.raw)
		require.NotEqual(t, 404, got.status, path)
		for _, of := range [][]string{{"Cookie", "a=b"}, {"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-origin"},
			{"Origin", "null"}, {"Origin", "https://evil.example"}} {
			w.refused(w.call("POST", path, "", body, of...), 403, "forbidden")
		}
	}
}

// The library itself, with an app's own screens, against this Heimdall. ODIN_SWIFT names the folder of odin-swift,
// where `swift build --build-tests` has run.
func TestAppWithoutOrigin_TheSwiftLibrary(t *testing.T) {
	library := os.Getenv("ODIN_SWIFT")
	if library == "" {
		t.Skip("NOT RUN: ODIN_SWIFT names no folder of odin-swift")
	}
	w := accounts(t)
	a := w.account()
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	cmd := exec.CommandContext(ctx, "swift", "test", "--skip-build", "--filter", "LiveTests")
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = library
	cmd.Env = append(os.Environ(), "ODIN_LIVE_URL="+w.base, "ODIN_LIVE_CLIENT="+w.application(w.signIn(w.person("owner")), direct+`,"own_app":true}`),
		"ODIN_LIVE_EMAIL="+a.email, "ODIN_LIVE_PASSWORD="+passWord, "ODIN_LIVE_USER="+a.id)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	require.Contains(t, string(out), "signed in to a real Heimdall as "+a.id)
}
