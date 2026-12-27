package auth_test

import (
	"testing"

	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/stretchr/testify/require"
)

func TestRegister_KeepsTheLanguage(t *testing.T) {
	f := build(t)
	body := map[string]any{"transaction": f.start(t), "email": "fr@test.invalid", "password": password,
		"display_name": "Zo\u00e9", "locale": "not a tag"}
	a := f.call(t, "register", body)
	require.Equal(t, 400, a.status, a.raw)
	body["locale"] = "fr"
	a = f.call(t, "register", body)
	f.jobs.Wait()
	require.Equal(t, 200, a.status, a.raw)
	u, found := f.byAddress("fr@test.invalid")
	require.True(t, found)
	require.Equal(t, "fr", u.Locale)
}

func TestForgot_InTheLanguageOfTheRequest(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	ask := func(locale string) reply {
		a := f.call(t, "password/forgot", map[string]any{"email": u.Email, "client_id": app, "locale": locale})
		f.jobs.Wait()
		return a
	}
	require.Equal(t, 400, ask("not a tag").status)
	require.Equal(t, 204, ask("fr").status)
	sent := f.mails(t)
	require.Len(t, sent, 1)
	require.Equal(t, "fr", sent[0].Lang)
}

func TestEmailCode_InTheLanguageOfTheRequest(t *testing.T) {
	f := withCodes(t)
	id := f.start(t)
	send := func(locale string) reply {
		a := f.call(t, "signin/email-code/send", map[string]any{"transaction": id, "email": "new@test.invalid", "locale": locale})
		f.jobs.Wait()
		return a
	}
	require.Equal(t, 400, send("not a tag").status)
	require.Equal(t, 204, send("fr").status)
	require.Equal(t, "fr", f.mails(t)[0].Lang)
	require.Equal(t, 200, f.verify(t, id, f.code(t)).status)
	u, found := f.byAddress("new@test.invalid")
	require.True(t, found)
	require.Equal(t, "fr", u.Locale, "the person that the code made")
}

// The link may be opened in a browser that knows nothing of the program. The program asks, and goes on.
func TestVerify_ElsewhereMovesTheProgramThatAsks(t *testing.T) {
	f := build(t)
	id := f.register(t, "app@test.invalid", "").text("transaction")
	state := func() string {
		a := f.call(t, "signin/transaction", map[string]any{"transaction": id})
		require.Equal(t, 200, a.status, a.raw)
		return a.text("state")
	}
	require.Equal(t, "verify_email", state(), "not proved yet")
	other := f.start(t)
	done := f.call(t, "register/verify", map[string]any{"token": f.token(t, mailreq.VerifyEmail), "transaction": other,
		"password": password})
	require.Less(t, done.status, 300, done.raw)
	require.Equal(t, "ready", state())
	require.Equal(t, 200, f.call(t, "signin/finish", map[string]any{"transaction": id}).status)
}
