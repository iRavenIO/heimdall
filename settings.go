// Package heimdall holds what the product declares at its root: its settings and its migrations.
package heimdall

import (
	"embed"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/settings"
	"github.com/iRavenIO/vor/tell"
)

// Migrations is here because an embedded folder must lie below the file that embeds it. The text {tenant} in
// a migration stands for the installation's tenant and is replaced before the migration runs.
//
//go:embed migrations/*.sql
var Migrations embed.FS

// Settings declares the settings of Heimdall.
func Settings() *settings.Set {
	at := func(n float64) *float64 { return &n }
	flag := func(name string, def bool) settings.Def {
		return settings.Def{Name: name, Type: "bool", Default: def}
	}
	number := func(name string, def int, low, high float64) settings.Def {
		return settings.Def{Name: name, Type: "number", Default: def, Min: at(low), Max: at(high)}
	}
	return settings.Declare("heimdall", []settings.Def{
		{Name: "heimdall.registration.policy", Type: "text", Default: "invite", Allowed: []string{"closed", "invite", "open"}},
		flag("heimdall.signin.password.enabled", true),
		flag("heimdall.signin.email_code.enabled", false),
		flag("heimdall.signin.passkey.enabled", true),
		flag("heimdall.signin.totp.enabled", true),
		flag("heimdall.signin.require_verified_email", true),
		number("heimdall.token.access_minutes", 10, 1, 60),
		{Name: "heimdall.token.attribute_names", Type: "list", Default: []string{}, Max: at(10)},
		number("heimdall.token.signing_key_days", 90, 7, 365),
		// How many runs that were started by one run may live at once.
		number("heimdall.run.max_children", 100, 0, 1000),
		// How many records may wait for the ledger before an act that needs one is refused.
		number("heimdall.ledger.waiting", tell.Most, 1000, 1_000_000),
		number("heimdall.session.max_days", 30, 1, 365),
		// The upper limit is also the value of max_days, which a declaration cannot say.
		number("heimdall.session.idle_days", 14, 1, 365),
		number("heimdall.invite.days", 7, 1, 30),
		flag("heimdall.keys.user_keys", true),
		// Whether a person without a role may make bots, how many, and whether a key shows from where it was last used.
		flag("heimdall.bots.people", false),
		number("heimdall.bots.per_person", 20, 1, 1000),
		flag("heimdall.bots.addresses", false),
		{Name: "heimdall.apps.apple", Type: "list", Default: []string{}, MaxItems: 10, WriteRole: "owner"},
		{Name: domain.ManagerRights, Type: "list", Default: []string{}, Format: "manager_right", MaxItems: 20, WriteRole: "owner"},
		{Name: domain.GivenRoles, Type: "list", Default: []string{"admin", "developer", "reader", "manager", "auditor"},
			Allowed: []string{"admin", "developer", "reader", "manager", "auditor"}, WriteRole: "owner"},
		// Who may read the secret of a signing key is the owner's decision. Heimdall reads each entry itself and leaves out
		// one that is wrong (domain.ParseSigningUses).
		{Name: domain.SigningUses, Type: "list", Default: domain.DefaultSigningUses(), MaxItems: domain.MostSigningUses, WriteRole: "owner"},
	},
		// One first factor stays on. A time-based code is a second factor, so it is not one of them.
		settings.AtLeastOneTrue("heimdall.signin.password.enabled", "heimdall.signin.email_code.enabled",
			"heimdall.signin.passkey.enabled")).
		// Verification, the email code and the reset need to know whether mail is set up. The network's switch says
		// whether a sign-in provider may stand at a private address.
		Needs("mail", "network")
}
