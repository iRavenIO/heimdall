// Package domain holds the types and rules of Heimdall that touch neither a store nor HTTP.
package domain

// The prefixes of the ids Heimdall makes, as ids.New takes them.
const (
	PrefixUser       = "usr"
	PrefixIdentity   = "idn" // a user's identity at an outside provider
	PrefixProvider   = "idp" // an outside sign-in provider
	PrefixPasskey    = "pky"
	PrefixSession    = "ses"
	PrefixGroup      = "grp"
	PrefixInvite     = "inv"
	PrefixClient     = "cli"
	PrefixKey        = "key"
	PrefixSigningKey = "sgk"
	PrefixSignIn     = "txn" // a sign-in transaction
)
