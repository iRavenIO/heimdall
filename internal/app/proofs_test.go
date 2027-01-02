package app

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/keys"
	"github.com/iRavenIO/heimdall/internal/members"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/signers"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

// What a route that writes asks of the person who calls it.
const (
	// proof: it gives rights, or a way in that outlives the session.
	proof = "proof"
	// ownWay: it changes how the person gets in, or ends the account. internal/auth asks, and its tests show it.
	ownWay = "own way"
	// takes: it takes something away, or gives nobody anything.
	takes = "takes away or gives nothing"
	// before: nobody is signed in yet, or what is sent is itself the proof.
	before = "before a session"
	// part: only a part of what it can change gives something. The tests below say which.
	part = "a part"
)

// Every route that writes has its place here. A new one has none, and the test fails until somebody has thought about it.
var proofs = map[string]string{
	"POST /heimdall/v1/users":                                    proof, // an account with a password that the caller knows
	"PATCH /heimdall/v1/users/{id}":                              part,
	"DELETE /heimdall/v1/users/{id}":                             takes,
	"DELETE /heimdall/v1/users/{id}/sessions":                    takes,
	"DELETE /heimdall/v1/users/{id}/keys/{key}":                  takes,
	"DELETE /heimdall/v1/users/{id}/leaves/{leave}":              takes,
	"POST /heimdall/v1/bots":                                     proof,
	"PATCH /heimdall/v1/bots/{id}":                               proof,
	"DELETE /heimdall/v1/bots/{id}":                              takes,
	"POST /heimdall/v1/bots/{id}/keys":                           proof,
	"DELETE /heimdall/v1/bots/{id}/keys/{key}":                   takes,
	"POST /heimdall/v1/bots/{id}/registrations":                  proof,
	"PUT /heimdall/v1/bots/{id}/registrations/{registration}":    proof,
	"DELETE /heimdall/v1/bots/{id}/registrations/{registration}": proof,  // it takes away, and lets nobody stop the jobs of a whole system by an open browser
	"POST /heimdall/v1/run-credentials/exchange":                 before, // the signed statement is the proof
	"POST /heimdall/v1/bots/{id}/code":                           proof,
	"POST /heimdall/v1/bots/register":                            before, // the code and the signed statement are the proof
	"POST /heimdall/v1/groups":                                   takes,  // an empty group; people come in by PATCH users
	"PATCH /heimdall/v1/groups/{id}":                             takes,  // the name; rights hang on the id
	"DELETE /heimdall/v1/groups/{id}":                            takes,
	"PUT /heimdall/v1/members/{id}":                              proof,
	"DELETE /heimdall/v1/members/{id}":                           part, // giving up a role of one's own asks
	"PUT /heimdall/v1/members/{id}/grants/{permission}":          proof,
	"DELETE /heimdall/v1/members/{id}/grants/{permission}":       takes,
	"POST /heimdall/v1/members/transfer-owner":                   proof,
	"POST /heimdall/v1/providers":                                proof,
	"PATCH /heimdall/v1/providers/{id}":                          proof,
	"DELETE /heimdall/v1/providers/{id}":                         takes,
	"POST /heimdall/v1/providers/{id}/test":                      takes,
	"POST /heimdall/v1/invites":                                  proof, // with a role or without: it is an account either way
	"DELETE /heimdall/v1/invites/{id}":                           takes,
	"POST /heimdall/v1/clients":                                  proof, // where codes and tokens are sent
	"PATCH /heimdall/v1/clients/{id}":                            proof,
	"DELETE /heimdall/v1/clients/{id}":                           takes,
	"POST /heimdall/v1/clients/{id}/secret":                      proof,
	"POST /heimdall/v1/keys":                                     proof,
	"DELETE /heimdall/v1/keys/{id}":                              takes,
	"DELETE /heimdall/v1/key-clients/{id}":                       takes,
	"POST /heimdall/v1/signing-keys":                             proof,
	"DELETE /heimdall/v1/signing-keys/{id}":                      takes,
	"PATCH /heimdall/v1/me":                                      takes, // name, language
	"DELETE /heimdall/v1/me":                                     ownWay,
	"POST /heimdall/v1/me/password":                              ownWay,
	"POST /heimdall/v1/me/email":                                 ownWay,
	"POST /heimdall/v1/me/identities":                            ownWay,
	"DELETE /heimdall/v1/me/identities/{id}":                     ownWay,
	"POST /heimdall/v1/me/keys":                                  ownWay,
	"DELETE /heimdall/v1/me/keys/{id}":                           takes,
	"POST /heimdall/v1/me/leaves":                                ownWay,
	"DELETE /heimdall/v1/me/leaves/{id}":                         takes,
	"DELETE /heimdall/v1/me/sessions":                            takes,
	"DELETE /heimdall/v1/me/sessions/{id}":                       takes,
	"POST /heimdall/v1/me/passkeys/options":                      ownWay,
	"POST /heimdall/v1/me/passkeys":                              ownWay, // with the challenge of the options, which asks
	"DELETE /heimdall/v1/me/passkeys/{id}":                       ownWay,
	"POST /heimdall/v1/me/totp":                                  ownWay,
	"POST /heimdall/v1/me/totp/confirm":                          ownWay,
	"DELETE /heimdall/v1/me/totp":                                ownWay,
	"DELETE /heimdall/v1/me/totp/removal":                        takes, // it keeps a way to prove, and gives none
	"POST /heimdall/v1/users/{id}/totp/removal":                  proof, // it opens an account with one factor less
	"DELETE /heimdall/v1/users/{id}/totp/removal":                takes,
	"POST /heimdall/v1/me/proof":                                 before,
}

type routes struct {
	open  func(sess.New) string
	call  func(method, path, body, token string) (int, string)
	user  string
	of    func(session string) string
	key   func(scopes ...string) string
	now   time.Time
	paths []authz.Route
}

type noSettings struct{}

func (noSettings) Int(string) int64     { return 10 }
func (noSettings) Bool(string) bool     { return false }
func (noSettings) List(string) []string { return nil }
func (noSettings) Text(string) string   { return "" }

// proofWorld has every route of the three services and no database: a call that gets past the check fails in another
// way than for want of a proof.
func proofWorld(t *testing.T) routes {
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(was) })
	clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	cache, db, user := testkit.Cache(clk), memstore.New(), ids.New("usr")
	db.SetAccount(user, domain.Account{Status: "active", Attributes: "{}"})
	iss := testkit.NewIssuer(t, cache, clk)
	sessions := &sess.Manager{Cache: cache, Users: db, Queue: testkit.Queue(iss.Tenant, clk), Clock: clk, Settings: noSettings{}}
	rt := authz.NewRouter(authz.Deps{Limits: httpx.Limits{Product: "heimdall", Cache: cache, Clock: clk, Proxies: 1}, BaseURL: iss.Base,
		InstallState: func(context.Context) (string, error) { return "installed", nil }, Verifier: iss.Verifier()})
	(&members.Handlers{Sessions: sessions, Clock: clk, Settings: noSettings{}}).Register(rt)
	(&keys.Handlers{Sessions: sessions, Clock: clk, Settings: noSettings{}}).Register(rt)
	(&signers.Handlers{Sessions: sessions, Clock: clk, Settings: noSettings{}}).Register(rt)
	(&auth.Handlers{Sessions: sessions, Clock: clk}).Register(rt)
	return routes{user: user, now: clk.Now(), paths: rt.Routes(),
		open: func(in sess.New) string {
			in.User, in.Client = user, domain.ClientConsole
			if in.AuthTime.IsZero() {
				in.AuthTime = clk.Now()
			}
			id, err := sessions.Open(context.Background(), in)
			require.NoError(t, err)
			return id
		},
		of: func(session string) string {
			return iss.Token(t, map[string]any{"sub": user, "sid": session, "role": "owner"})
		},
		key: func(scopes ...string) string { return iss.Key(t, scopes...) },
		call: func(method, path, body, token string) (int, string) {
			r := httptest.NewRequest(method, iss.Base+path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			rt.Public().ServeHTTP(w, r)
			return w.Code, w.Body.String()
		}}
}

func at(pattern string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	return method, strings.NewReplacer("{id}", ids.New("usr"), "{key}", ids.New("key"), "{leave}", ids.New("lev"), "{registration}", ids.New("reg")).Replace(path)
}

func TestProofs(t *testing.T) {
	w := proofWorld(t)
	stale := w.of(w.open(sess.New{AMR: []string{"pwd"}, AuthTime: w.now.Add(-sess.ProofLife)}))
	silent := w.of(w.open(sess.New{AMR: []string{"sso"}}))
	old := w.of(w.open(sess.New{AMR: []string{"sso"}, Proven: w.now.Add(-sess.ProofLife).UnixMilli()}))
	proved := []string{w.of(w.open(sess.New{AMR: []string{"pwd"}})), w.of(w.open(sess.New{AMR: []string{"sso"}, Proven: w.now.UnixMilli()}))}
	seen := map[string]bool{}
	for _, r := range w.paths {
		method, path := at(r.Pattern)
		if method == http.MethodGet {
			continue
		}
		asks, known := proofs[r.Pattern]
		if r.Rule.AllowAnonymous && !strings.HasPrefix(path, "/heimdall/v1/me") {
			asks, known = before, true
		}
		if !known {
			t.Errorf("%s writes and is not in the table: say whether it asks for a proof", r.Pattern)
			continue
		}
		seen[r.Pattern] = true
		if asks != proof && asks != takes || strings.HasPrefix(path, "/heimdall/v1/me") {
			continue
		}
		for _, token := range []string{stale, silent, old} {
			code, body := w.call(method, path, "{}", token)
			require.NotContains(t, []int{401, 429}, code, r.Pattern)
			require.Equal(t, asks == proof, strings.Contains(body, "sign_in_again"), r.Pattern+" "+body)
		}
		for _, token := range proved {
			code, body := w.call(method, path, "{}", token)
			require.NotContains(t, []int{401, 429}, code, r.Pattern)
			require.NotContains(t, body, "sign_in_again", r.Pattern)
		}
		if r.Rule.Permission != "" {
			// A key is a program and no person. Its scope alone decides, where a key may call at all.
			_, body := w.call(method, path, "{}", w.key(r.Rule.Permission))
			require.NotContains(t, body, "sign_in_again", r.Pattern)
		}
	}
	for pattern := range proofs {
		require.True(t, seen[pattern], "no such route: "+pattern)
	}
}

// What gives a user something asks. A suspension must never wait for anything.
func TestProofs_ChangeUser(t *testing.T) {
	w := proofWorld(t)
	silent := w.of(w.open(sess.New{AMR: []string{"sso"}}))
	for body, asks := range map[string]bool{
		`{"version":1,"groups":[]}`:                                true,
		`{"version":1,"attributes":{"a":"b"}}`:                     true,
		`{"version":1,"status":"active"}`:                          true,
		`{"version":1,"status":"suspended","groups":["grp_x"]}`:    true,
		`{"version":1,"status":"suspended"}`:                       false,
		`{"version":1,"status":"suspended","revoke_keys":["all"]}`: false,
		`{"version":1,"display_name":"n"}`:                         false,
	} {
		_, got := w.call(http.MethodPatch, "/heimdall/v1/users/"+ids.New("usr"), body, silent)
		require.Equal(t, asks, strings.Contains(got, "sign_in_again"), body+" "+got)
	}
}

// What an account may do without a proof depends on its role.
func TestProofs_Leaving(t *testing.T) {
	w := proofWorld(t)
	silent := w.of(w.open(sess.New{AMR: []string{"sso"}}))
	_, got := w.call(http.MethodDelete, "/heimdall/v1/members/"+w.user, "", silent)
	require.Contains(t, got, "sign_in_again")
	_, got = w.call(http.MethodDelete, "/heimdall/v1/members/"+w.user, "", w.of(w.open(sess.New{AMR: []string{"pwd"}})))
	require.NotContains(t, got, "sign_in_again")
	_, got = w.call(http.MethodDelete, "/heimdall/v1/members/"+ids.New("usr"), "", silent)
	require.NotContains(t, got, "sign_in_again", "taking a role from somebody waits for nothing")
}
