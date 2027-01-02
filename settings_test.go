package heimdall

import (
	"testing"

	"github.com/iRavenIO/odin/pkg/settings"
	"github.com/stretchr/testify/require"
)

// Every setting as it has to be, written out here and not read from the code.
func TestSettings_MatchSpec(t *testing.T) {
	n := func(v float64) *float64 { return &v }
	want := map[string]settings.Def{}
	add := func(name, kind string, def any, low, high *float64, allowed ...string) {
		want[name] = settings.Def{Name: name, Type: kind, Default: def, Min: low, Max: high, Allowed: allowed}
	}
	add("heimdall.registration.policy", "text", "invite", nil, nil, "closed", "invite", "open")
	add("heimdall.signin.password.enabled", "bool", true, nil, nil)
	add("heimdall.signin.email_code.enabled", "bool", false, nil, nil)
	add("heimdall.signin.passkey.enabled", "bool", true, nil, nil)
	add("heimdall.signin.totp.enabled", "bool", true, nil, nil)
	add("heimdall.signin.require_verified_email", "bool", true, nil, nil)
	add("heimdall.token.access_minutes", "number", 10, n(1), n(60))
	add("heimdall.token.attribute_names", "list", []string{}, nil, n(10))
	add("heimdall.token.signing_key_days", "number", 90, n(7), n(365))
	add("heimdall.run.max_children", "number", 100, n(0), n(1000))
	add("heimdall.ledger.waiting", "number", 100000, n(1000), n(1000000))
	add("heimdall.session.max_days", "number", 30, n(1), n(365))
	add("heimdall.session.idle_days", "number", 14, n(1), n(365))
	add("heimdall.invite.days", "number", 7, n(1), n(30))
	add("heimdall.keys.user_keys", "bool", true, nil, nil)
	add("heimdall.bots.people", "bool", false, nil, nil)
	add("heimdall.bots.per_person", "number", 20, n(1), n(1000))
	add("heimdall.bots.addresses", "bool", false, nil, nil)

	// Whoever writes it lets an app use the passkeys of everybody. Without a role an admin could.
	want["heimdall.apps.apple"] = settings.Def{Name: "heimdall.apps.apple", Type: "list", Default: []string{},
		MaxItems: 10, WriteRole: "owner"}

	// Whoever writes these two says what other people may do.
	want["heimdall.manager.rights"] = settings.Def{Name: "heimdall.manager.rights", Type: "list", Default: []string{},
		Format: "manager_right", MaxItems: 20, WriteRole: "owner"}
	four := []string{"admin", "developer", "reader", "manager", "auditor"}
	want["heimdall.members.roles"] = settings.Def{Name: "heimdall.members.roles", Type: "list", Default: four, Allowed: four,
		WriteRole: "owner"}

	// Whoever writes it says which service can read the secrets of signing keys.
	want["heimdall.signing.uses"] = settings.Def{Name: "heimdall.signing.uses", Type: "list", MaxItems: 50, WriteRole: "owner",
		Default: []string{`{"service":"muninn","use":"s3","id_form":"ODSK[0-9A-Z]{16}","secret_bytes":30,"max_days":365,` +
			`"text":"Signs the requests of S3 tools to the files of Muninn."}`}}

	// What Heimdall needs of Odin: mail, and the network's switch. Their fields come with the settings.
	for _, d := range append(settings.Resource("mail"), settings.Resource("network")...) {
		want[d.Name] = d
	}
	require.Equal(t, want, Settings().Defs())
}
