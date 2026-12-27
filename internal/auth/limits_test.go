package auth_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/stretchr/testify/require"
)

// Registration for everybody needs verified addresses, which need mail; without them only invitations let in.
func TestRegister_OpenNeedsVerification(t *testing.T) {
	for name, off := range map[string]func(f *fixture){
		"verification off": func(f *fixture) { f.flags.set("heimdall.signin.require_verified_email", false) },
		"no mail":          func(f *fixture) { f.flags.set("odin.resource.mail.host", "") },
	} {
		t.Run(name, func(t *testing.T) {
			f := build(t)
			f.flags.set("heimdall.registration.policy", "open")
			off(f)
			keep("open@test.invalid")
			a := f.register(t, "open@test.invalid", "")
			_, made := f.byAddress("open@test.invalid")
			require.False(t, made, a.raw)
			require.Equal(t, "invite", a.body["registration"], a.raw)
		})
	}
}

// Two counts: a stranger cannot lock the owner out with ten tries, a count is kept for an address that nobody
// has as for one that somebody has, only the trusted proxy's word tells the network, and a reset lifts both.
func TestPassword_TwoCounts(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	const stranger, owner = "203.0.113.20", "203.0.113.21"
	for _, address := range []string{u.Email, "nobody@test.invalid"} {
		for i := range 10 {
			// What the caller puts before the proxy's own entry is not believed.
			f.network = "198.51.100." + strconv.Itoa(i) + ", " + stranger
			require.Equal(t, "invalid_credentials", f.signIn(t, address, "not the password at all").code())
		}
		requireLimited(t, f.signIn(t, address, password))
		for i := range 90 {
			f.network = "192.0.2." + strconv.Itoa(i/9+1)
			require.Equal(t, "invalid_credentials", f.signIn(t, address, "not the password at all").code(), i)
		}
		f.network = owner
		requireLimited(t, f.signIn(t, address, password))
	}
	f.forgot(t, u.Email)
	const chosen = "chosen after the guessing"
	require.Equal(t, 204, f.call(t, "password/reset", map[string]any{"token": f.token(t, mailreq.ResetPassword), "password": chosen}).status)
	f.clk.Add(time.Second)
	for _, network := range []string{owner, stranger} {
		f.network = network
		got := f.signIn(t, u.Email, chosen)
		require.Equal(t, "ready", got.text("state"), got.raw)
	}
}
