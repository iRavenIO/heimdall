package domain

import "time"

// SigningKey is a row of heimdall_signing_key. The private key is here only sealed.
type SigningKey struct {
	ID, PublicJWK, PrivateSealed string
	CreatedAt, ActiveFrom        time.Time
	RetiredAt                    time.Time // zero while the key is not retired
}

// Account is what a session needs to know of a user.
type Account struct {
	Status string
	Bot    bool
	Role   string // empty for a user who is no member
	// RoleEnds is when the role ends, in milliseconds. 0 is never. Grants are what this one member holds beside the role.
	// Held says what both give at a moment.
	RoleEnds   int64
	Grants     []Grant
	Groups     []string // ids
	Attributes string   // a JSON object
	// IdentitiesChanged is since when somebody else may be able to sign in: an identity of a provider was added or removed, the
	// password reset by a mailed link, or the account claimed. It is in milliseconds. 0 is never, and nil is
	// not known: who decides by it must not take an old time for the last one.
	IdentitiesChanged *int64
}

// UserAccount is an account and whose it is.
type UserAccount struct {
	ID string
	Account
}

// The status of a user. Only an active one may sign in.
const (
	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusDeleted   = "deleted"
)

// Client is what the token route needs to know of a client.
type Client struct {
	Confidential bool
	SecretHash   string // hex SHA-256; empty when none is set
	// The addresses a browser may be sent back to, after a sign-in and after a sign-out.
	RedirectURIs, LogoutURIs []string
	// MembersOnly admits only a user who holds a role.
	MembersOnly bool
	// Scopes are what the client may ask for; none means those of a sign-in.
	Scopes []string
	// OwnApp says that the owner marked the client as the installation's own.
	OwnApp bool
	// Audiences are the products for which alone the client may ask a token. They come from the id and are not kept in
	// the rows.
	Audiences []string
}

// Allowed are the scopes the client may have.
func (c Client) Allowed() []string {
	if len(c.Scopes) == 0 {
		return SignInScopes()
	}
	return c.Scopes
}

// User is what a sign-in needs to know of a user.
type User struct {
	ID, Email, EmailNorm, DisplayName, Locale, Status string
	Verified                                          bool // the address is verified
	Bot                                               bool // a program, which has no address
}

// SignInClient is what a sign-in needs to know of a client.
type SignInClient struct {
	ID, Name                 string
	FirstParty, DirectSignin bool
}

// Provider is an outside sign-in provider as a sign-in page shows it.
type Provider struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// Invite is an unused invitation.
type Invite struct {
	ID, Role, CreatedBy string // Role is empty for an invitation to register only
}

// Passkey is a row of heimdall_passkey.
type Passkey struct {
	ID, User, Name    string
	Credential        string // base64url of the credential id
	PublicKey         string // as auth writes it
	SignCount         uint32
	Created, LastUsed int64 // milliseconds; LastUsed is 0 before the first use
}

// TOTP is a row of heimdall_totp.
type TOTP struct {
	Sealed    string
	Confirmed bool
}

// UserKey is a key of a user, as much of it as its removal from the cache needs.
type UserKey struct{ ID, Hash string }

// ProviderRecord is a row of heimdall_provider.
type ProviderRecord struct {
	ID, Kind, Name, Issuer, ClientID, SecretSealed, Scopes string
	AllowedDomains                                         []string
	JoinVerified, Enabled                                  bool
	Version                                                int64
	// GroupsClaim names the claim that carries the groups of a person, and is empty when none does. Groups is the
	// table of the provider; a write with nil leaves the table as it is.
	GroupsClaim string
	Groups      []ProviderGroup
}

// ProviderGroup says that a group by its name at the provider is this group of Heimdall.
type ProviderGroup struct {
	Outside string `json:"outside"`
	Group   string `json:"group"`
}

// Identity is a user's identity at a provider.
type Identity struct{ ID, Provider, Subject string }

// Group is a group by its id and name.
type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Profile is what a user's own record holds beside domain.User.
type Profile struct {
	Role, Attributes string
	// RoleEnds is when the role ends, and zero when it has no end. Grants are the permissions this one member holds
	// beside the role at this moment.
	RoleEnds time.Time
	Grants   []string
	// TOTPOff is when the time-based code is taken off because somebody else asked for it, and zero when nobody did.
	TOTPOff              time.Time
	Groups               []Group
	CreatedAt            int64 // milliseconds
	HasPassword, HasTOTP bool
}

// LinkedIdentity is an identity as its user sees it. ProviderName is empty once the provider is removed.
type LinkedIdentity struct {
	ID, Provider, ProviderName, Kind string
	Created, LastUsed                int64 // milliseconds
}
