package txn

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

var ctx = context.Background()

type settings map[string]bool

func (s settings) Bool(name string) bool { return s[name] }
func (s settings) Text(string) string    { return "invite" }

const user = "usr_1"

type world struct {
	*Manager
	clk      *testkit.FakeClock
	cache    *testkit.FakeCache
	facts    *memstore.Facts
	settings settings
}

func newWorld() *world {
	clk := testkit.Clock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	w := &world{clk: clk, cache: testkit.Cache(clk), facts: memstore.NewFacts(),
		settings: settings{"heimdall.signin.require_verified_email": true, "heimdall.signin.password.enabled": true}}
	w.facts.Clients["own"] = domain.SignInClient{ID: "own", Name: "Own", FirstParty: true, DirectSignin: true}
	w.facts.Clients["other"] = domain.SignInClient{ID: "other", Name: "Other"}
	w.facts.Users[user] = domain.User{ID: user, EmailNorm: "a@x.y", Status: "active", Verified: true}
	w.Manager = &Manager{Cache: w.cache, Facts: w.facts, Settings: w.settings, Clock: clk}
	return w
}

func (w *world) change(f func(*domain.User)) {
	u := w.facts.Users[user]
	f(&u)
	w.facts.Users[user] = u
}

func (w *world) direct(t *testing.T) string {
	t.Helper()
	tx, err := w.Start(ctx, "own", ModeDirect, nil, "")
	require.NoError(t, err)
	require.Equal(t, FirstFactor, tx.State)
	return tx.ID
}

func (w *world) oidc(t *testing.T, client string) string {
	t.Helper()
	tx, err := w.Start(ctx, client, ModeOIDC, &OIDC{Scopes: []string{"openid", "email"}}, "")
	require.NoError(t, err)
	return tx.ID
}

func (w *world) pass(t *testing.T, id string) Transaction {
	t.Helper()
	tx, err := w.Passed(ctx, id, user, time.Now(), "pwd")
	require.NoError(t, err)
	return tx
}

func code(t *testing.T, err error, want string) {
	t.Helper()
	require.True(t, errs.Is(err, want), "want %s, got %v", want, err)
}

func inState(t *testing.T, err error, state string) {
	t.Helper()
	var e *errs.Error
	require.True(t, errors.As(err, &e), "%v", err)
	require.Equal(t, "version_conflict", e.Code)
	require.Equal(t, state, e.Details["state"])
}

func TestStart_Refused(t *testing.T) {
	w := newWorld()
	_, err := w.Start(ctx, "other", ModeDirect, nil, "")
	code(t, err, "direct_signin_not_allowed")
	_, err = w.Start(ctx, "none", ModeDirect, nil, "")
	code(t, err, "not_found")
	_, err = w.Start(ctx, "own", ModeOIDC, nil, "")
	code(t, err, "invalid_request")
}

func TestTransition_FirstToReady(t *testing.T) {
	w := newWorld()
	tx := w.pass(t, w.direct(t))
	require.Equal(t, Ready, tx.State)
	require.Equal(t, []string{"pwd"}, tx.AMR)
	require.Equal(t, "a@x.y", tx.AddressNorm)
}

func TestTransition_FirstToSecondFactor(t *testing.T) {
	w := newWorld()
	w.facts.TOTP[user] = true
	w.change(func(u *domain.User) { u.Verified = false })
	require.Equal(t, SecondFactor, w.pass(t, w.direct(t)).State)
	tx, err := w.Passed(ctx, w.direct(t), user, time.Now(), "passkey", "mfa")
	require.NoError(t, err)
	require.Equal(t, VerifyEmail, tx.State, "a passkey is two factors")
}

func TestTransition_FirstToVerifyEmail(t *testing.T) {
	w := newWorld()
	w.change(func(u *domain.User) { u.Verified = false })
	require.Equal(t, VerifyEmail, w.pass(t, w.oidc(t, "other")).State)
	w.settings["heimdall.signin.require_verified_email"] = false
	require.Equal(t, Ready, w.pass(t, w.direct(t)).State)
}

func TestTransition_FirstToConsent(t *testing.T) {
	w := newWorld()
	require.Equal(t, Consent, w.pass(t, w.oidc(t, "other")).State)
	require.Equal(t, Ready, w.pass(t, w.oidc(t, "own")).State, "a first-party client asks for none")
	w.facts.Consents[user+" other"] = []string{"openid"}
	require.Equal(t, Consent, w.pass(t, w.oidc(t, "other")).State, "not every asked scope is covered")
	w.facts.Consents[user+" other"] = []string{"email", "openid", "profile"}
	require.Equal(t, Ready, w.pass(t, w.oidc(t, "other")).State)
}

func TestTransition_SecondFactorOn(t *testing.T) {
	w := newWorld()
	w.facts.TOTP[user] = true
	id := w.oidc(t, "other")
	w.pass(t, id)
	tx, err := w.SecondPassed(ctx, id)
	require.NoError(t, err)
	require.Equal(t, Consent, tx.State)
	require.Equal(t, []string{"pwd", "mfa"}, tx.AMR)
}

func TestTransition_VerifyEmailOn(t *testing.T) {
	w := newWorld()
	w.change(func(u *domain.User) { u.Verified = false })
	id := w.direct(t)
	w.pass(t, id)
	tx, err := w.Verified(ctx, id, user)
	require.NoError(t, err)
	require.Equal(t, VerifyEmail, tx.State, "the database does not call it verified")
	w.change(func(u *domain.User) { u.Verified = true })
	_, err = w.Verified(ctx, id, "usr_2")
	inState(t, err, VerifyEmail)
	_, err = w.Verified(ctx, id, "")
	inState(t, err, VerifyEmail)
	tx, err = w.Verified(ctx, id, user)
	require.NoError(t, err)
	require.Equal(t, Ready, tx.State)
}

func TestTransition_AwaitVerification(t *testing.T) {
	w := newWorld()
	id := w.direct(t)
	tx, err := w.AwaitVerification(ctx, id)
	require.NoError(t, err)
	require.Equal(t, VerifyEmail, tx.State)
	for _, u := range []string{"", user} {
		_, err = w.Verified(ctx, id, u)
		inState(t, err, VerifyEmail)
	}
}

func TestTransition_ConsentToReady(t *testing.T) {
	w := newWorld()
	id := w.oidc(t, "other")
	w.pass(t, id)
	tx, err := w.Allow(ctx, id)
	require.NoError(t, err)
	require.Equal(t, Ready, tx.State)
	require.Equal(t, []string{"openid", "email"}, w.facts.Consents[user+" other"])
}

func TestTransition_ConsentDenied(t *testing.T) {
	w := newWorld()
	id := w.oidc(t, "other")
	w.pass(t, id)
	tx, err := w.Deny(ctx, id)
	require.NoError(t, err)
	require.Equal(t, Finished, tx.State)
	_, err = w.Allow(ctx, id)
	code(t, err, "transaction_expired")
	require.Empty(t, w.facts.Consents)
}

func TestTransition_ReadyToFinished(t *testing.T) {
	w := newWorld()
	id := w.direct(t)
	w.pass(t, id)
	tx, err := w.Finish(ctx, id)
	require.NoError(t, err)
	require.Equal(t, user, tx.User)
	_, err = w.Finish(ctx, id)
	code(t, err, "transaction_expired")
	_, err = w.Get(ctx, id)
	code(t, err, "transaction_expired")
	_, err = w.Passed(ctx, id, user, time.Now(), "pwd")
	code(t, err, "transaction_expired")
}

// Each call that does not fit the state is refused and changes nothing.
func TestCalls_OutOfState(t *testing.T) {
	w := newWorld()
	w.facts.TOTP[user] = true
	id := w.oidc(t, "other")
	calls := map[string]func() (Transaction, error){
		SecondFactor: func() (Transaction, error) { return w.SecondPassed(ctx, id) },
		VerifyEmail:  func() (Transaction, error) { return w.Verified(ctx, id, user) },
		Consent:      func() (Transaction, error) { return w.Allow(ctx, id) },
		Ready:        func() (Transaction, error) { return w.Finish(ctx, id) },
		"deny":       func() (Transaction, error) { return w.Deny(ctx, id) },
	}
	for _, call := range calls {
		_, err := call()
		inState(t, err, FirstFactor)
	}
	w.pass(t, id)
	_, err := w.Passed(ctx, id, user, time.Now(), "pwd")
	inState(t, err, SecondFactor)
	_, err = w.AwaitVerification(ctx, id)
	inState(t, err, SecondFactor)
	for name, call := range calls {
		if name != SecondFactor {
			_, err := call()
			inState(t, err, SecondFactor)
		}
	}
	require.Empty(t, w.facts.Consents)
}

func TestAdvance_UserNotActive(t *testing.T) {
	for _, status := range []string{"suspended", "deleted"} {
		w := newWorld()
		ready := w.direct(t)
		w.pass(t, ready)
		consent := w.oidc(t, "other")
		w.pass(t, consent)
		w.change(func(u *domain.User) { u.Status = status })
		id := w.direct(t)
		_, err := w.Passed(ctx, id, user, time.Now(), "pwd")
		code(t, err, "invalid_credentials")
		_, err = w.Passed(ctx, id, "usr_none", time.Now(), "pwd")
		code(t, err, "invalid_credentials")
		tx, err := w.Get(ctx, id)
		require.NoError(t, err)
		require.Equal(t, FirstFactor, tx.State)
		_, err = w.Finish(ctx, ready)
		code(t, err, "invalid_credentials")
		_, err = w.Allow(ctx, consent)
		code(t, err, "invalid_credentials")
		require.Empty(t, w.facts.Consents)
	}
}

func TestExpired(t *testing.T) {
	w := newWorld()
	id := w.direct(t)
	w.clk.Add(9 * time.Minute)
	w.pass(t, id)
	w.clk.Add(time.Minute)
	_, err := w.Finish(ctx, id)
	code(t, err, "transaction_expired")
	for _, bad := range []string{"", "txn_nothing", "../x", "txn_00000000000000000000000000"} {
		_, err = w.Get(ctx, bad)
		code(t, err, "transaction_expired")
	}
	// An entry that outlived its own time is expired all the same.
	id = w.direct(t)
	raw, _, err := w.cache.Get(ctx, "heimdall:txn:"+id)
	require.NoError(t, err)
	w.clk.Add(Life)
	require.NoError(t, w.cache.Set(ctx, "heimdall:txn:"+id, raw, time.Hour))
	_, err = w.Get(ctx, id)
	code(t, err, "transaction_expired")
}

func TestFinish_Once(t *testing.T) {
	for range 200 {
		w := newWorld()
		id := w.direct(t)
		w.pass(t, id)
		var wg sync.WaitGroup
		results := make([]error, 2)
		start := make(chan struct{})
		for i := range results {
			wg.Go(func() {
				<-start
				_, results[i] = w.Finish(ctx, id)
			})
		}
		close(start)
		wg.Wait()
		if results[0] != nil {
			results[0], results[1] = results[1], results[0]
		}
		require.NoError(t, results[0])
		code(t, results[1], "transaction_expired")
	}
}

// Two moves that both read the same step: the second is refused and the first stays.
func TestSteps_DoNotUndoEachOther(t *testing.T) {
	w := newWorld()
	id := w.oidc(t, "other")
	w.pass(t, id)
	before, _, err := w.cache.Get(ctx, "heimdall:txn:"+id)
	require.NoError(t, err)
	_, err = w.Deny(ctx, id)
	require.NoError(t, err)
	require.NoError(t, w.cache.Set(ctx, "heimdall:txn:"+id, before, time.Minute)) // as the second one read it
	_, err = w.Allow(ctx, id)
	code(t, err, "transaction_expired")
	require.Empty(t, w.facts.Consents, "a refused move wrote")

	id = w.direct(t)
	before, _, err = w.cache.Get(ctx, "heimdall:txn:"+id)
	require.NoError(t, err)
	w.pass(t, id)
	require.NoError(t, w.cache.Set(ctx, "heimdall:txn:"+id, before, time.Minute))
	_, err = w.AwaitVerification(ctx, id)
	inState(t, err, Ready)
}

func TestBody_SameForAnyAddress(t *testing.T) {
	w := newWorld()
	w.change(func(u *domain.User) { u.Verified = false })
	body := func(tx Transaction) string {
		b, err := json.Marshal(Answer(tx, w.facts.Clients["own"], nil, w.settings))
		require.NoError(t, err)
		return string(b)
	}
	known := w.pass(t, w.direct(t))
	unknown, err := w.AwaitVerification(ctx, w.direct(t))
	require.NoError(t, err)
	unknown.ID = known.ID
	require.Equal(t, body(known), body(unknown))
	require.JSONEq(t, `{"transaction":"`+known.ID+`","mode":"direct","scopes":[],"state":"verify_email","ways":{"password":true,"email_code":false,
		"passkey":false,"providers":[]},"client":{"id":"own","name":"Own"},"registration":"invite"}`, body(known))
}

func TestLinks_SingleUse(t *testing.T) {
	w := newWorld()
	l := Links{Cache: w.cache}
	token, err := l.NewReset(ctx, user, 0)
	require.NoError(t, err)
	require.Len(t, token, 43)
	_, held := w.cache.Life("heimdall:reset:" + token)
	require.False(t, held, "the token is a cache key")
	_, err = l.TakeVerification(ctx, token)
	code(t, err, "invalid_grant")
	got, _, _, err := l.TakeReset(ctx, token)
	require.NoError(t, err)
	require.Equal(t, user, got)
	_, _, _, err = l.TakeReset(ctx, token)
	code(t, err, "invalid_grant")
	token, err = l.NewReset(ctx, user, 0)
	require.NoError(t, err)
	w.clk.Add(ResetLife + time.Second)
	_, _, _, err = l.TakeReset(ctx, token)
	code(t, err, "invalid_grant")
}

func TestVerify_TokenOnce(t *testing.T) {
	w := newWorld()
	l := Links{Cache: w.cache}
	v := Verification{User: user, Address: "A@x.y", AddressNorm: "a@x.y", Purpose: PurposeRegister}
	token, err := l.NewVerification(ctx, v)
	require.NoError(t, err)
	got, err := l.TakeVerification(ctx, token)
	require.NoError(t, err)
	require.Equal(t, v, got)
	_, err = l.TakeVerification(ctx, token)
	code(t, err, "invalid_grant")
	token, err = l.NewVerification(ctx, v)
	require.NoError(t, err)
	w.clk.Add(VerifyLife + time.Second)
	_, err = l.TakeVerification(ctx, token)
	code(t, err, "invalid_grant")
}
