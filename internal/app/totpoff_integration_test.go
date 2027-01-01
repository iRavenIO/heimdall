//go:build integration

package app

import (
	"context"
	"testing"
	"time"

	steps "github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/stretchr/testify/require"
)

const (
	offAsked   = "odin.heimdall.user.totp_off_asked"
	offStopped = "odin.heimdall.user.totp_off_stopped"
	offDone    = "odin.heimdall.user.totp_off_done"
)

// coded gives the user a confirmed time-based code, as a row.
func (w *world) coded(user string) {
	w.t.Helper()
	w.exec(`INSERT INTO heimdall_totp (user_id, tenant_id, secret_sealed, confirmed_at, created_at) VALUES (?, ?, 'sealed', 1, 1)`,
		user, w.stack.Tenant)
}

func (w *world) codes(user string) []string {
	return read(w.t, w.db, `SELECT COALESCE(CAST(off_at AS TEXT), 'stays') FROM heimdall_totp WHERE user_id = '`+user+`'`)
}

func (w *world) askOff(token, user string) reply {
	w.t.Helper()
	return w.call("POST", usersPath+"/"+user+"/totp/removal", token, "")
}

// A person lost the device of their time-based code. An administrator asks to take it off; it waits a day, in which it
// can be stopped, and then it is done.
func TestTOTPOff_AskedWaitsADayAndIsDone(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.set.mail.Store("mail.test.invalid")
	ownerID, adminID, lost := w.person("owner"), w.person("admin"), w.person("reader")
	owner, admin := w.signIn(ownerID), w.signIn(adminID)
	for _, user := range []string{ownerID, adminID, lost} {
		w.coded(user)
	}
	plain := w.person("")

	// Who may not ask: a key, the person themselves, a developer, a manager with the right, an administrator at the
	// owner's account, and anybody for themselves. There is nothing to take off an account without a code.
	_, manager := w.managerWith("heimdall.users.write")
	for name, token := range map[string]string{"a key": w.key("heimdall.users.write", "heimdall.users.read", "act_for_user"),
		"the person": w.signIn(lost), "a developer": w.signIn(w.person("developer")), "a manager": manager} {
		got := w.askOff(token, lost)
		require.Equal(t, 403, got.status, name+": "+got.raw)
	}
	w.refused(w.askOff(admin, ownerID), 403, "forbidden")
	w.refused(w.askOff(admin, adminID), 403, "forbidden")
	w.refused(w.askOff(owner, ownerID), 403, "forbidden")
	w.refused(w.askOff(admin, plain), 404, "not_found")
	w.refused(w.askOff(admin, "usr_nobody"), 404, "not_found")
	w.refused(w.askOff(w.stale(adminID), lost), 403, "forbidden")
	require.Equal(t, []string{"stays"}, w.codes(lost))
	require.Empty(t, w.messages(offAsked))

	// Asked: nothing is taken off now.
	session := w.signIn(lost)
	due := w.clk.Now().Add(steps.TOTPOffWait).UTC().Format(milli)
	got := w.askOff(admin, lost)
	require.Equal(t, 202, got.status, got.raw)
	require.Equal(t, map[string]any{"user": lost, "asked_by": adminID, "due_at": due, "mail_sent": true}, got.body)
	require.Equal(t, []map[string]string{{"user": lost, "by": adminID, "how": "member"}}, w.messages(offAsked))
	require.True(t, w.told(lost, "totp_removal_asked"), "the person is told by mail")
	require.Equal(t, 200, w.call("GET", me, session, "").status, "the sessions go on")
	require.Equal(t, due, w.call("GET", me, session, "").body["totp_off_at"])
	shown := w.call("GET", usersPath+"/"+lost, admin, "")
	require.Equal(t, 200, shown.status, shown.raw)
	require.Equal(t, due, shown.body["sign_in"].(map[string]any)["totp_off_at"])

	// Asked again, by the owner: the time of the first stays, and nothing is told twice.
	w.clk.Add(time.Hour)
	owner, admin, session = w.signIn(ownerID), w.signIn(adminID), w.signIn(lost)
	got = w.askOff(owner, lost)
	require.Equal(t, 202, got.status, got.raw)
	require.Equal(t, map[string]any{"user": lost, "asked_by": adminID, "due_at": due, "mail_sent": false}, got.body)
	require.Len(t, w.messages(offAsked), 1)
	require.NoError(t, w.members.TakeTOTPOff(ctx, w.clk.Now()))
	require.Len(t, w.codes(lost), 1, "before its time nothing is taken off")

	// The person stops it. A repeat stops nothing.
	require.Equal(t, 204, w.call("DELETE", me+"/totp/removal", session, "").status)
	require.Equal(t, []string{"stays"}, w.codes(lost))
	require.Equal(t, 204, w.call("DELETE", me+"/totp/removal", session, "").status)
	require.Equal(t, []map[string]string{{"user": lost, "by": lost, "how": "person"}}, w.messages(offStopped))
	require.Nil(t, w.call("GET", me, session, "").body["totp_off_at"])

	// The owner, or any administrator, stops it. Not a key, and not somebody without the role.
	require.Equal(t, 202, w.askOff(admin, lost).status)
	_, manager = w.managerWith("heimdall.users.write")
	w.refused(w.call("DELETE", usersPath+"/"+lost+"/totp/removal", w.key("heimdall.users.write"), ""), 403, "forbidden")
	w.refused(w.call("DELETE", usersPath+"/"+lost+"/totp/removal", manager, ""), 403, "forbidden")
	require.Len(t, w.codes(lost), 1)
	require.NotEqual(t, []string{"stays"}, w.codes(lost))
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+lost+"/totp/removal", owner, "").status)
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+lost+"/totp/removal", owner, "").status)
	require.Equal(t, []string{"stays"}, w.codes(lost))
	halted := w.messages(offStopped)
	require.Len(t, halted, 2)
	require.Equal(t, map[string]string{"user": lost, "by": ownerID, "how": "member"}, halted[1])
	w.clk.Add(2 * steps.TOTPOffWait)
	require.NoError(t, w.members.TakeTOTPOff(ctx, w.clk.Now()))
	require.Equal(t, []string{"stays"}, w.codes(lost), "what was stopped is not done later")

	// Asked and not stopped: after a day the code is off, the sessions end, and the time of a changed sign-in rises.
	admin = w.signIn(adminID)
	require.Equal(t, 202, w.askOff(admin, lost).status)
	session = w.signIn(lost)
	w.clk.Add(steps.TOTPOffWait - time.Second)
	require.NoError(t, w.members.TakeTOTPOff(ctx, w.clk.Now()))
	require.Len(t, w.codes(lost), 1, "a second before")
	w.clk.Add(time.Second)
	before := read(t, w.db, `SELECT CAST(COALESCE(signin_changed_at, 0) AS TEXT) FROM heimdall_user WHERE id = '`+lost+`'`)
	require.NoError(t, w.members.TakeTOTPOff(ctx, w.clk.Now()))
	require.Empty(t, w.codes(lost))
	w.out(session)
	require.Equal(t, []map[string]string{{"user": lost, "by": adminID, "how": "waited"}}, w.messages(offDone))
	require.True(t, w.told(lost, "totp_removed"))
	after := read(t, w.db, `SELECT CAST(signin_changed_at AS TEXT) FROM heimdall_user WHERE id = '`+lost+`'`)
	require.NotEqual(t, before, after)
	require.Equal(t, "reader", w.role(lost), "the role and the account stay")
	shown = w.call("GET", usersPath+"/"+lost, w.signIn(adminID), "")
	require.Equal(t, false, shown.body["sign_in"].(map[string]any)["totp"])
	require.Nil(t, shown.body["sign_in"].(map[string]any)["totp_off_at"])
	require.NoError(t, w.members.TakeTOTPOff(ctx, w.clk.Now()))
	require.Len(t, w.messages(offDone), 1, "done once")

	// One administrator may ask for another, and the owner for an administrator.
	second := w.person("admin")
	w.coded(second)
	require.Equal(t, 202, w.askOff(w.signIn(adminID), second).status)
	require.Equal(t, 202, w.askOff(w.signIn(ownerID), adminID).status)
	require.Len(t, w.codes(ownerID), 1)
	require.Equal(t, []string{"stays"}, w.codes(ownerID), "nobody asks for the owner")
}

// Without a mail server the answer says that the person was not told.
func TestTOTPOff_WithoutMailTheAnswerSaysSo(t *testing.T) {
	w := newWorld(t)
	w.set.mail.Store("")
	lost := w.person("")
	w.coded(lost)
	got := w.askOff(w.signIn(w.person("admin")), lost)
	require.Equal(t, 202, got.status, got.raw)
	require.Equal(t, false, got.body["mail_sent"])
	require.False(t, w.told(lost, "totp_removal_asked"))
	require.Len(t, w.messages(offAsked), 1)
}

// Nobody can ask for the owner. Whoever runs the installation takes the code off with the command, at once.
func TestTOTPOff_TheCommandForTheOwner(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.set.mail.Store("mail.test.invalid")
	ownerID, plain := w.person("owner"), w.person("")
	w.coded(ownerID)
	session := w.signIn(ownerID)

	require.True(t, errs.Is(w.members.TakeTOTPOffNow(ctx, "nobody@test.invalid"), "not_found"))
	require.True(t, errs.Is(w.members.TakeTOTPOffNow(ctx, "no address"), "invalid_request"))
	require.True(t, errs.Is(w.members.TakeTOTPOffNow(ctx, plain+"@test.invalid"), "version_conflict"), "no code to take off")
	require.Empty(t, w.messages(offDone))

	require.NoError(t, w.members.TakeTOTPOffNow(ctx, ownerID+"@test.invalid"))
	require.Empty(t, w.codes(ownerID))
	w.out(session)
	require.Equal(t, []map[string]string{{"user": ownerID, "by": "totp-off", "how": "command"}}, w.messages(offDone))
	require.True(t, w.told(ownerID, "totp_removed"))
	require.Equal(t, []string{ownerID}, w.owners(), "the role stays")
	require.True(t, errs.Is(w.members.TakeTOTPOffNow(ctx, ownerID+"@test.invalid"), "version_conflict"))
}
