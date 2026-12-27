package auth_test

import (
	"net/http"
	"testing"

	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/stretchr/testify/require"
)

func (f *fixture) verifications(t *testing.T) (n int) {
	t.Helper()
	for _, m := range f.mails(t) {
		if m.Template == mailreq.VerifyEmail {
			n++
		}
	}
	return n
}

func (f *fixture) resend(t *testing.T, id string) reply {
	t.Helper()
	a := f.call(t, "register/resend", map[string]any{"transaction": id})
	f.jobs.Wait()
	return a
}

// waiting is a registration that waits for its address.
func (f *fixture) waiting(t *testing.T, address string) string {
	t.Helper()
	keep(address)
	a := f.register(t, address, "")
	require.Equal(t, "verify_email", a.text("state"), a.raw)
	return a.text("transaction")
}

func verifying(t *testing.T) *fixture {
	t.Helper()
	f := build(t)
	f.flags.set("heimdall.signin.require_verified_email", true)
	return f
}

func TestResend_AnswersAlike(t *testing.T) {
	f := verifying(t)
	holder := f.person(t, "active", true)
	fresh, taken := f.waiting(t, "resend@test.invalid"), f.waiting(t, holder.Email)
	before := f.verifications(t)
	a, b := f.resend(t, fresh), f.resend(t, taken)
	require.Equal(t, http.StatusNoContent, a.status, a.raw)
	require.Empty(t, a.raw)
	same(t, a, b)
	require.Equal(t, before+1, f.verifications(t), "only the one with an account is mailed")
	// An address that is verified meanwhile is mailed no more.
	u, found := f.byAddress("resend@test.invalid")
	require.True(t, found)
	u.Verified = true
	f.users.Facts.Users[u.ID] = u
	require.Equal(t, http.StatusNoContent, f.resend(t, fresh).status)
	require.Equal(t, before+1, f.verifications(t))
}

func TestResend_OnlyItsBrowser(t *testing.T) {
	f := verifying(t)
	f.cookie = "the browser that began"
	tx, err := f.txns.Start(ctx, third, txn.ModeOIDC, &txn.OIDC{RedirectURI: "https://third.test.invalid/cb",
		Scopes: []string{"openid"}, State: "s1", Browser: txn.Hash(f.cookie)}, "")
	require.NoError(t, err)
	_, err = f.txns.AwaitVerification(ctx, tx.ID)
	require.NoError(t, err)
	f.cookie = "another browser"
	refused := f.resend(t, tx.ID)
	require.Equal(t, "transaction_expired", refused.code(), refused.raw)
	f.cookie = "the browser that began"
	require.Equal(t, http.StatusNoContent, f.resend(t, tx.ID).status)
}

func TestResend_OtherState(t *testing.T) {
	f := verifying(t)
	a := f.resend(t, f.start(t))
	require.Equal(t, http.StatusConflict, a.status, a.raw)
	require.Equal(t, "version_conflict", a.code())
}

func TestResend_Throttled(t *testing.T) {
	f := verifying(t)
	holder := f.person(t, "active", true)
	known, unknown := f.waiting(t, "limit@test.invalid"), f.waiting(t, holder.Email)
	for range 3 {
		require.Equal(t, http.StatusNoContent, f.resend(t, known).status)
		require.Equal(t, http.StatusNoContent, f.resend(t, unknown).status)
	}
	sent := f.verifications(t)
	a, b := f.resend(t, known), f.resend(t, unknown)
	requireLimited(t, a)
	same(t, a, b)
	// By the address: another transaction of the same address is refused, with an account or without.
	a, b = f.resend(t, f.waiting(t, "limit@test.invalid")), f.resend(t, f.waiting(t, holder.Email))
	requireLimited(t, a)
	same(t, a, b)
	require.Equal(t, sent, f.verifications(t))
	// By the transaction alone: one that names no address.
	bare := f.start(t)
	_, err := f.txns.AwaitVerification(ctx, bare)
	require.NoError(t, err)
	for range 3 {
		require.Equal(t, http.StatusNoContent, f.resend(t, bare).status)
	}
	requireLimited(t, f.resend(t, bare))
}

func TestResend_NewTokenWorks(t *testing.T) {
	f := verifying(t)
	id := f.waiting(t, "again@test.invalid")
	old := f.token(t, mailreq.VerifyEmail)
	require.Equal(t, http.StatusNoContent, f.resend(t, id).status)
	latest := f.token(t, mailreq.VerifyEmail)
	require.NotEqual(t, old, latest)
	refused := f.call(t, "register/verify", map[string]any{"token": old, "transaction": id})
	require.Equal(t, "invalid_grant", refused.code(), refused.raw)
	done := f.call(t, "register/verify", map[string]any{"token": latest, "transaction": id})
	require.Equal(t, http.StatusOK, done.status, done.raw)
	u, found := f.byAddress("again@test.invalid")
	require.True(t, found)
	require.True(t, u.Verified)
}
