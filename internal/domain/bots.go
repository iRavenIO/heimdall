package domain

import "slices"

// The kinds of a user.
const (
	KindPerson = "person"
	KindBot    = "bot"
)

// MaxBotKeys is how many public keys a bot has at once: a second one lets it change its key without a stop.
const MaxBotKeys = 2

// administratorsGive are the scopes that only an owner or an administrator gives a bot, as to the key of a service.
var administratorsGive = []string{RunIssue, "huginn.ceiling.run"}

// BotScope tells whether a person with this role may give a bot the scope. A bot holds what the credential of a run can hold. Without
// a role a person gives what their own key could hold, which is what they may do themself.
func BotScope(role, scope string) bool {
	if !Covers(RunScopes(), scope) {
		return false
	}
	return Administrator(role) || !Covers(administratorsGive, scope)
}

// Administrator tells whether a role is one of those to whom a bot without an owner belongs.
func Administrator(role string) bool { return slices.Contains([]string{RoleOwner, RoleAdmin}, role) }
