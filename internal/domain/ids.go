// Package domain holds the types and rules of Heimdall that touch neither a store nor HTTP.
package domain

// The prefixes of the ids Heimdall makes, as ids.New takes them.
const (
	PrefixUser         = "usr"
	PrefixIdentity     = "idn" // a user's identity at an outside provider
	PrefixProvider     = "idp" // an outside sign-in provider
	PrefixPasskey      = "pky"
	PrefixSession      = "ses"
	PrefixGroup        = "grp"
	PrefixInvite       = "inv"
	PrefixClient       = "cli"
	PrefixKey          = "key"
	PrefixKeyClient    = "kcl" // what a key belongs to; it signs nobody in
	PrefixRunGrant     = "rgr" // what one run may do for a user
	PrefixLeave        = "lev" // what a person allowed a service to do while they are away
	PrefixBotKey       = "bky" // the public key of a bot
	PrefixRegistration = "reg" // an outside system whose jobs work as a bot
	PrefixSigningKey   = "sgk"
	PrefixSignIn       = "txn" // a sign-in transaction
)
