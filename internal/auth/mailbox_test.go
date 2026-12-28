package auth_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/stretchr/testify/require"
)

// begun gives the token of a session that began in the way that amr says.
func (f *fixture) begun(t *testing.T, u domain.User, amr ...string) string {
	t.Helper()
	made, err := f.sessions.Create(context.Background(), sess.New{User: u.ID, Client: app, AMR: amr, AuthTime: f.clk.Now(),
		Proven: f.clk.Now().UnixMilli()})
	require.NoError(t, err)
	keep(made.Access, made.Refresh)
	return made.Access
}

// The time rises when a way to sign in is added by somebody of whom only the mailbox is proven, and for nobody else.
func TestMailboxOnly_RaisesTheTime(t *testing.T) {
	keep(newPassword)
	acts := map[string]func(t *testing.T, f *fixture, u domain.User, token string){
		"passkey": func(t *testing.T, f *fixture, _ domain.User, token string) { f.passkey(t, token) },
		"totp":    func(t *testing.T, f *fixture, _ domain.User, token string) { f.enrol(t, token) },
		"first password": func(t *testing.T, f *fixture, u domain.User, token string) {
			delete(f.users.Hashes, u.ID)
			require.Equal(t, 204, f.api(t, token, "POST", "me/password", map[string]any{"new": newPassword}).status)
		},
		"address": func(t *testing.T, f *fixture, _ domain.User, token string) {
			require.Equal(t, 204, f.api(t, token, "POST", "me/email", map[string]any{"email": "moved@test.invalid"}).status)
			f.jobs.Wait()
			require.Empty(t, f.users.Raised, "the new address is not proven yet")
			done := f.call(t, "register/verify", map[string]any{"token": f.token(t, mailreq.VerifyEmail), "password": password})
			require.Less(t, done.status, 300, done.raw)
		},
	}
	for name, act := range acts {
		for _, way := range []struct {
			amr    []string
			raises int
		}{{[]string{"otp"}, 1}, {[]string{"otp", "mfa"}, 0}, {[]string{"pwd"}, 0}, {[]string{"passkey"}, 0}, {[]string{"sso"}, 0}} {
			t.Run(name+" "+way.amr[len(way.amr)-1]+" of "+way.amr[0], func(t *testing.T) {
				f := withPasskeys(t)
				u := f.person(t, domain.StatusActive, true)
				act(t, f, u, f.begun(t, u, way.amr...))
				require.Equal(t, way.raises, f.users.Raised[u.ID])
			})
		}
	}
}

func TestMailboxOnly_WhatAddsNothing(t *testing.T) {
	f := build(t)
	u := f.person(t, domain.StatusActive, true)
	token := f.begun(t, u, "otp")
	keep(newPassword)
	require.Equal(t, 204, f.api(t, token, "POST", "me/password", map[string]any{"current": password, "new": newPassword}).status,
		"who knows the password has proven more than the mailbox")
	require.GreaterOrEqual(t, f.api(t, token, "POST", "me/password", map[string]any{"current": "wrong", "new": password}).status, 400)
	require.Equal(t, 200, f.api(t, token, "POST", "me/totp", map[string]any{}).status)
	require.GreaterOrEqual(t, f.api(t, token, "POST", "me/totp/confirm", map[string]any{"code": "000000"}).status, 400)
	require.Empty(t, f.users.Raised)
}

// A link that an older release sent says nothing of the session. It works, and counts as one that proved the mailbox.
func TestMailboxOnly_LinkOfAnOlderRelease(t *testing.T) {
	f := build(t)
	u := f.person(t, domain.StatusActive, true)
	token, err := f.h.Links.NewVerification(context.Background(), txn.Verification{User: u.ID, Address: "moved@test.invalid",
		AddressNorm: "moved@test.invalid", Purpose: txn.PurposeChange})
	require.NoError(t, err)
	keep(token)
	done := f.call(t, "register/verify", map[string]any{"token": token, "password": password})
	require.Less(t, done.status, 300, done.raw)
	require.Equal(t, 1, f.users.Raised[u.ID])
}

// The browser's kept sign-in takes how it began to the next session.
func TestMailboxOnly_KeptSignIn(t *testing.T) {
	f := relying(t)
	u := f.person(t, domain.StatusActive, true)
	f.flags.set("heimdall.signin.email_code.enabled", true)
	b := f.browser()
	id := b.begin(t, query(app, appURI))
	require.Less(t, b.page(t, "signin/email-code/send", map[string]any{"transaction": id, "email": u.Email}).status, 300)
	f.jobs.Wait()
	code := f.code(t)
	keep(code)
	require.Equal(t, "ready", b.page(t, "signin/email-code/verify", map[string]any{"transaction": id, "code": code}).text("state"))
	b.finish(t, id)

	next := b.begin(t, query(app, appURI))
	require.Equal(t, "ready", b.state(t, next))
	tokens := f.exchange(t, codeGrant(app, appURI, b.finish(t, next)))
	require.Equal(t, 200, tokens.status, tokens.raw)
	f.enrol(t, tokens.text("access_token"))
	require.Equal(t, 1, f.users.Raised[u.ID])
}

func TestInfo_MailboxOnly(t *testing.T) {
	for amr, want := range map[string]bool{`["otp"]`: true, `["otp","mfa"]`: false, `["pwd"]`: false, `["pwd","mfa"]`: false,
		`["sso"]`: false, `["passkey"]`: false, `null`: false} {
		var i sess.Info
		require.NoError(t, json.Unmarshal([]byte(amr), &i.AMR))
		require.Equal(t, want, i.MailboxOnly(), amr)
	}
}
