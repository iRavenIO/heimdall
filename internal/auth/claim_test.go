package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/heimdall/internal/webauthn/webauthntest"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/stretchr/testify/require"
)

const verifiedRequired = "heimdall.signin.require_verified_email"

// stranger is what somebody who registered another's address holds on it.
type stranger struct {
	u                         domain.User
	access, refresh           string
	open, reset, verification string
	keyHash                   string
}

func (f *fixture) stranger(t *testing.T) stranger {
	t.Helper()
	f.flags.set(verifiedRequired, false)
	s := stranger{u: f.person(t, "active", false), keyHash: "hash-of-a-key"}
	s.u.DisplayName = "Chosen by the stranger"
	f.users.Facts.Users[s.u.ID] = s.u
	a := f.signIn(t, s.u.Email, password)
	done := f.call(t, "signin/finish", map[string]any{"transaction": a.text("transaction")})
	require.Equal(t, 200, done.status, done.raw)
	s.access, s.refresh = done.text("access_token"), done.text("refresh_token")
	f.passkey(t, s.access)
	f.enrol(t, s.access)
	s.open = f.secondWait(t, s.u)
	var err error
	s.reset, err = f.h.Links.NewReset(ctx, s.u.ID, f.clk.Now().UnixMilli())
	require.NoError(t, err)
	s.verification, err = f.h.Links.NewVerification(ctx, txn.Verification{User: s.u.ID, Address: s.u.Email,
		AddressNorm: s.u.EmailNorm, Purpose: txn.PurposeRegister, Transaction: s.open})
	require.NoError(t, err)
	keep(s.reset, s.verification)
	f.users.Owned[s.u.ID] = []domain.UserKey{{ID: "key_of_the_stranger", Hash: s.keyHash}}
	_, err = publish.Key{Cache: f.cache}.Put(ctx, s.keyHash, publish.Record{})
	require.NoError(t, err)
	f.flags.set(verifiedRequired, true)
	f.flags.set(emailCodes, true)
	f.clk.Add(time.Minute)
	return s
}

// owner signs in with a code mailed to the address.
func (f *fixture) owner(t *testing.T, address string) reply {
	t.Helper()
	id := f.start(t)
	f.sendCode(t, id, address)
	return f.verify(t, id, f.code(t))
}

func (f *fixture) nothingOfTheStrangerIsLeft(t *testing.T, s stranger) {
	t.Helper()
	got := f.users.Facts.Users[s.u.ID]
	require.True(t, got.Verified)
	require.NotEqual(t, "Chosen by the stranger", got.DisplayName)
	require.Empty(t, f.users.Hashes[s.u.ID])
	require.Empty(t, f.users.Seals[s.u.ID])
	require.False(t, f.users.Facts.TOTP[s.u.ID])
	passkeys, err := f.users.Passkeys(ctx, s.u.ID)
	require.NoError(t, err)
	require.Empty(t, passkeys)
	f.clk.Add(time.Minute)
	require.NotEqual(t, 200, f.exchange(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {app},
		"refresh_token": {s.refresh}}).status)
	require.NotEqual(t, 200, f.api(t, s.access, "GET", "me/passkeys", nil).status)
	require.NotEqual(t, 200, f.call(t, "signin/totp", map[string]any{"transaction": s.open, "code": "000000"}).status)
	_, err = f.h.Links.TakeVerification(ctx, s.verification)
	require.Error(t, err)
	_, found, err := f.cache.Get(ctx, cache.Key("heimdall", "key", s.keyHash))
	require.NoError(t, err)
	require.False(t, found, "the record of the key")
}

func TestClaim_ByEmailCode(t *testing.T) {
	f := withPasskeys(t)
	s := f.stranger(t)
	got := f.owner(t, s.u.Email)
	require.Equal(t, "ready", got.text("state"), got.raw)
	done := f.call(t, "signin/finish", map[string]any{"transaction": got.text("transaction")})
	require.Equal(t, 200, done.status, done.raw)
	f.nothingOfTheStrangerIsLeft(t, s)

	// A verified account keeps what is on it.
	v := f.person(t, "active", true)
	require.Equal(t, "ready", f.owner(t, v.Email).text("state"))
	require.NotEmpty(t, f.users.Hashes[v.ID])
}

func TestClaim_ResetLinkStopsWithTheClaim(t *testing.T) {
	f := withPasskeys(t)
	s := f.stranger(t)
	f.owner(t, s.u.Email)
	got := f.call(t, "password/reset", map[string]any{"token": s.reset, "password": "the stranger tries again"})
	require.Equal(t, "invalid_grant", got.code(), got.raw)
	require.Empty(t, f.users.Hashes[s.u.ID])
}

var errStop = errors.New("stopped here")

type stopping struct {
	auth.Factors
	at string
}

func (s stopping) ClearUnverified(c context.Context, user, name string, now time.Time) error {
	if s.at == "credentials" {
		return errStop
	}
	return s.Factors.ClearUnverified(c, user, name, now)
}

func (s stopping) UserKeys(c context.Context, user string) ([]domain.UserKey, error) {
	if s.at == "keys" {
		return nil, errStop
	}
	return s.Factors.UserKeys(c, user)
}

func (s stopping) ClaimAddress(c context.Context, user, norm, name, hash string, now time.Time) error {
	if s.at == "verified" {
		return errStop
	}
	return s.Factors.ClaimAddress(c, user, norm, name, hash, now)
}

// noCache fails the writes of one step.
type noCache struct{ cache.Client }

func (noCache) Set(context.Context, string, string, time.Duration) error { return errStop }
func (noCache) Del(context.Context, string) error                        { return errStop }

// A claim that stops at any step leaves the address unverified, so that the next proof makes it again, and once
// the credentials are gone nobody signs in with them.
func TestClaim_StoppedAfterEachStep(t *testing.T) {
	for _, at := range []string{"credentials", "sessions", "links", "keys", "verified"} {
		t.Run(at, func(t *testing.T) {
			f := withPasskeys(t)
			s := f.stranger(t)
			factors, sessions, links := f.h.Factors, f.h.Sessions, f.h.Links
			f.h.Factors = stopping{factors, at}
			switch at {
			case "sessions":
				broken := *sessions
				broken.Cache = noCache{f.cache}
				f.h.Sessions = &broken
			case "links":
				f.h.Links = txn.Links{Cache: noCache{f.cache}}
			}
			got := f.owner(t, s.u.Email)
			require.Equal(t, 500, got.status, got.raw)
			require.False(t, f.users.Facts.Users[s.u.ID].Verified, "verified last")
			require.Equal(t, at != "credentials", f.users.Hashes[s.u.ID] == "", "credentials first")
			f.h.Factors, f.h.Sessions, f.h.Links = factors, sessions, links
			require.Equal(t, "ready", f.owner(t, s.u.Email).text("state"))
			f.nothingOfTheStrangerIsLeft(t, s)
		})
	}
}

func TestClaim_ByPasswordReset(t *testing.T) {
	f := withPasskeys(t)
	s := f.stranger(t)
	const chosen = "chosen by the owner"
	require.Equal(t, 204, f.call(t, "password/reset", map[string]any{"token": s.reset, "password": chosen}).status)
	require.True(t, f.users.Facts.Users[s.u.ID].Verified)
	require.Empty(t, f.users.Seals[s.u.ID])
	require.Empty(t, f.users.Keys)
	require.NotEqual(t, "Chosen by the stranger", f.users.Facts.Users[s.u.ID].DisplayName)
	f.clk.Add(time.Minute)
	a := f.call(t, "signin/password", map[string]any{"transaction": f.start(t), "email": s.u.Email, "password": chosen})
	require.Equal(t, "ready", a.text("state"), a.raw)
	require.Equal(t, "invalid_credentials", f.signIn(t, s.u.Email, password).code())
}

// The link alone verifies nothing: it shows that its holder reads the mail, and the account may be a stranger's.
func TestVerify_NeedsProof(t *testing.T) {
	f := build(t)
	for name, later := range map[string]time.Duration{"while the registration goes on": 0, "after it": txn.Life} {
		address := "link" + later.String() + "@test.invalid"
		require.Equal(t, 200, f.register(t, address, "").status)
		token := f.token(t, mailreq.VerifyEmail)
		u, found := f.byAddress(address)
		require.True(t, found, name)
		f.clk.Add(later)
		with := func(extra map[string]any) reply {
			body := map[string]any{"token": token}
			for k, v := range extra {
				body[k] = v
			}
			return f.call(t, "register/verify", body)
		}
		// Without proof, and with another sign-in that is not the one that asked: the answer says only what is asked.
		for _, extra := range []map[string]any{nil, {"transaction": f.start(t)}, {"transaction": "txn_none"}} {
			a := with(extra)
			require.Equal(t, 403, a.status, name+a.raw)
			require.Equal(t, "password_required", a.code(), name)
			require.NotContains(t, a.raw, address)
			require.NotContains(t, a.raw, u.ID)
		}
		require.Equal(t, "invalid_credentials", with(map[string]any{"password": "not the password at all"}).code(), name)
		require.False(t, f.users.Facts.Users[u.ID].Verified, name)
		require.Less(t, with(map[string]any{"password": password}).status, 300, name+" the link was not used up")
		require.True(t, f.users.Facts.Users[u.ID].Verified, name)
		require.NotEmpty(t, f.users.Hashes[u.ID], name)
		require.Equal(t, "invalid_grant", with(map[string]any{"password": password}).code(), "a link works once")
	}
}

// The passwords given with one link are counted, from wherever they come.
func TestVerify_PasswordTriesPerLink(t *testing.T) {
	f := build(t)
	a := f.register(t, "tries@test.invalid", "")
	require.Equal(t, 200, a.status, a.raw)
	token := f.token(t, mailreq.VerifyEmail)
	verify := func(p string) reply {
		return f.call(t, "register/verify", map[string]any{"token": token, "password": p})
	}
	for range 5 {
		require.Equal(t, "invalid_credentials", verify("not the password at all").code())
	}
	require.Equal(t, "rate_limited", verify(password).code())
	u, _ := f.byAddress("tries@test.invalid")
	require.False(t, f.users.Facts.Users[u.ID].Verified)
	// The count is of the link: a new one is tried afresh.
	require.Equal(t, 204, f.resend(t, a.text("transaction")).status)
	fresh := f.token(t, mailreq.VerifyEmail)
	require.NotEqual(t, token, fresh)
	require.Equal(t, 204, f.call(t, "register/verify", map[string]any{"token": fresh, "password": password}).status)
	require.True(t, f.users.Facts.Users[u.ID].Verified)
}

// A wrong password with the link counts as one at a sign-in does.
func TestVerify_WrongPasswordCountsAsASignIn(t *testing.T) {
	f := build(t)
	f.network = "203.0.113.9"
	require.Equal(t, 200, f.register(t, "count@test.invalid", "").status)
	token := f.token(t, mailreq.VerifyEmail)
	for range 5 {
		f.call(t, "register/verify", map[string]any{"token": token, "password": "not the password at all"})
	}
	for range 5 {
		require.Equal(t, "invalid_credentials", f.signIn(t, "count@test.invalid", "not the password either").code())
	}
	require.Equal(t, "rate_limited", f.signIn(t, "count@test.invalid", password).code())
}

// The owner of an address that a stranger registered gets in by "forgot password", while the stranger's sign-in
// goes on: the link verifies nothing for them, and the reset leaves nothing of the stranger.
func TestVerify_StrangerRegisteredTheAddress(t *testing.T) {
	f := build(t)
	const address, chosen = "owner@test.invalid", "chosen by the owner"
	strangers := f.start(t)
	got := f.call(t, "register", map[string]any{"transaction": strangers, "email": address, "password": password,
		"display_name": "Stranger"})
	require.Equal(t, "verify_email", got.text("state"), got.raw)
	f.jobs.Wait()
	link := f.token(t, mailreq.VerifyEmail)
	u, _ := f.byAddress(address)
	// The owner opens the mailed link in their own browser: their request holds neither cookie nor secret.
	mine := f.start(t)
	require.Equal(t, "password_required", f.call(t, "register/verify", map[string]any{"token": link, "transaction": mine}).code())
	require.False(t, f.users.Facts.Users[u.ID].Verified)

	require.Equal(t, 204, f.forgot(t, address).status)
	reset := f.token(t, mailreq.ResetPassword)
	require.Equal(t, 204, f.call(t, "password/reset", map[string]any{"token": reset, "password": chosen}).status)
	require.True(t, f.users.Facts.Users[u.ID].Verified)

	require.Equal(t, "invalid_grant", f.call(t, "register/verify", map[string]any{"token": link, "password": password}).code())
	require.Equal(t, "invalid_credentials", f.signIn(t, address, password).code())
	finish := f.call(t, "signin/finish", map[string]any{"transaction": strangers})
	require.GreaterOrEqual(t, finish.status, 400, "the stranger's sign-in got in: "+finish.raw)
	f.clk.Add(time.Minute)
	in := f.call(t, "signin/password", map[string]any{"transaction": f.start(t), "email": address, "password": chosen})
	require.Equal(t, "ready", in.text("state"), in.raw)
}

func TestFresh_ToAddAWayToSignIn(t *testing.T) {
	f := withPasskeys(t)
	u := f.person(t, "active", true)
	a := f.signIn(t, u.Email, password)
	done := f.call(t, "signin/finish", map[string]any{"transaction": a.text("transaction")})
	f.clk.Add(11 * time.Minute)
	// A renewed token is as old a sign-in as the first.
	renewed := f.exchange(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {app},
		"refresh_token": {done.text("refresh_token")}})
	require.Equal(t, 200, renewed.status, renewed.raw)
	old := renewed.text("access_token")
	for _, path := range []string{"me/passkeys/options", "me/totp"} {
		got := f.api(t, old, "POST", path, nil)
		require.Equal(t, "forbidden", got.code(), path+" "+got.raw)
		require.Contains(t, got.raw, "sign_in_again")
	}
	require.Equal(t, "forbidden", f.api(t, old, "POST", "me/totp/confirm", map[string]any{"code": "000000"}).code())

	// With a confirmed time-based code, the code stands in for a new sign-in.
	token := f.session(t, u)
	secret, _ := f.enrol(t, token)
	f.clk.Add(11 * time.Minute)
	id := f.secondWait(t, u)
	require.Equal(t, "ready", f.totp(t, id, f.now(t, secret)).text("state"))
	f.clk.Add(7 * time.Minute)
	done = f.call(t, "signin/finish", map[string]any{"transaction": id})
	f.clk.Add(4 * time.Minute)
	old = done.text("access_token")
	require.Contains(t, f.api(t, old, "POST", "me/passkeys/options", nil).raw, "sign_in_again")
	require.Equal(t, "invalid_credentials", f.api(t, old, "POST", "me/passkeys/options", map[string]any{"code": "abcdef"}).code())
	require.Equal(t, 200, f.api(t, old, "POST", "me/passkeys/options", map[string]any{"code": f.now(t, secret)}).status)
}

// A challenge asked for right before the sign-in grows old does not outlive it.
func TestFresh_ChallengeEndsWithTheSignIn(t *testing.T) {
	f := withPasskeys(t)
	token := f.stale(t, f.person(t, "active", true))
	require.Contains(t, f.api(t, token, "POST", "me/passkeys/options", nil).raw, "sign_in_again")
	u := f.person(t, "active", true)
	a := f.signIn(t, u.Email, password)
	f.clk.Add(9 * time.Minute)
	done := f.call(t, "signin/finish", map[string]any{"transaction": a.text("transaction")})
	options := f.api(t, done.text("access_token"), "POST", "me/passkeys/options", nil)
	require.Equal(t, 200, options.status, options.raw)
	f.clk.Add(2 * time.Minute)
	key := webauthntest.New(t, passkeyBase, "odin.test.invalid")
	got := f.api(t, done.text("access_token"), "POST", "me/passkeys",
		map[string]any{"name": "late", "credential": json.RawMessage(key.Register(t, []byte(options.raw)))})
	require.Equal(t, "invalid_request", got.code(), got.raw)
}

func (f *fixture) told(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, m := range f.mails(t) {
		if m.Template == mailreq.AccountChanged {
			out = append(out, m.Data["what"])
		}
	}
	return out
}

func TestWaysChanged_AreMailed(t *testing.T) {
	f := withPasskeys(t)
	token := f.session(t, f.person(t, "active", true))
	_, id := f.passkey(t, token)
	_, codes := f.enrol(t, token)
	require.Equal(t, 204, f.api(t, token, "DELETE", "me/passkeys/"+id, nil).status)
	require.Equal(t, 204, f.api(t, token, "DELETE", "me/totp", nil).status)
	require.Equal(t, []string{"passkey_added", "totp_added", "passkey_removed", "totp_removed"}, f.told(t))
	for _, m := range f.mails(t) {
		for _, c := range codes {
			require.NotContains(t, m.Data["what"], c)
		}
	}
}

func TestPasskeys_OffWithoutAHostName(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	token := f.session(t, u)
	for base, on := range map[string]bool{"http://127.0.0.1:8080": false, "https://[::1]": false,
		"https://10.0.0.7": false, "http://localhost:8080": true, passkeyBase: true} {
		f.h.Settings, f.h.BaseURL = auth.Effective(f.flags, base), base
		id := f.start(t)
		state := f.state(t, id)
		require.Equal(t, on, state.body["ways"].(map[string]any)["passkey"], base)
		want := 200
		if !on {
			want = 403
		}
		require.Equal(t, want, f.call(t, "signin/passkey/options", map[string]any{"transaction": id}).status, base)
		require.Equal(t, want, f.api(t, token, "POST", "me/passkeys/options", nil).status, base)
	}
}
