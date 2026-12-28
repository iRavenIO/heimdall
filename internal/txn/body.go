package txn

import (
	"net/url"
	"strings"

	"github.com/iRavenIO/heimdall/internal/domain"
)

// Ways are the ways to sign in that are switched on.
type Ways struct {
	Password  bool              `json:"password"`
	EmailCode bool              `json:"email_code"`
	Passkey   bool              `json:"passkey"`
	Providers []domain.Provider `json:"providers"`
}

// ClientRef names the client of a transaction.
type ClientRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// RedirectHost is where the user returns to, for a client that is not first-party: a name alone can mislead.
	RedirectHost string `json:"redirect_host,omitempty"`
}

// Body is what every transaction route answers. It takes nothing of the user and nothing of the address, so
// it cannot differ between a known address and an unknown one.
type Body struct {
	Transaction string `json:"transaction"`
	// Mode tells the caller how the sign-in was begun.
	Mode         string    `json:"mode"`
	State        string    `json:"state"`
	Ways         Ways      `json:"ways"`
	Client       ClientRef `json:"client"`
	Registration string    `json:"registration"`
	// Scopes is what the application asks, for the page of consent. It is empty in mode direct.
	Scopes []string `json:"scopes"`
	// Texts tell what a scope allows, for those of the scopes that the deployment declares: the page has no words of its own for them.
	Texts map[string]string `json:"scope_texts,omitempty"`
	// Secret is in the answer of signin/start and in no other.
	Secret string `json:"transaction_secret,omitempty"`
}

// Answer makes the body. providers are the enabled ones.
func Answer(t Transaction, c domain.SignInClient, providers []domain.Provider, s Settings) Body {
	scopes := []string{}
	if t.OIDC != nil {
		scopes = append(scopes, t.OIDC.Scopes...)
	}
	return Body{
		Scopes:      scopes,
		Texts:       domain.ScopeTexts(scopes),
		Transaction: t.ID, Mode: t.Mode, State: t.State,
		Ways: Ways{
			Password:  s.Bool("heimdall.signin.password.enabled"),
			EmailCode: s.Bool("heimdall.signin.email_code.enabled"),
			Passkey:   s.Bool("heimdall.signin.passkey.enabled"),
			Providers: append([]domain.Provider{}, providers...),
		},
		Client:       ClientRef{ID: c.ID, Name: c.Name, RedirectHost: redirectHost(t, c)},
		Registration: s.Text("heimdall.registration.policy"),
	}
}

// redirectHost is the host of the return address, with its port when that is not the scheme's own, or the scheme
// of an application's own address.
func redirectHost(t Transaction, c domain.SignInClient) string {
	if c.FirstParty || t.OIDC == nil {
		return ""
	}
	u, err := url.Parse(t.OIDC.RedirectURI)
	if err != nil {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return u.Scheme
	}
	if own := map[string]string{"http": "80", "https": "443"}[u.Scheme]; u.Port() == own {
		return strings.TrimSuffix(u.Host, ":"+own)
	}
	return u.Host
}
