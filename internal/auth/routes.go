// Package auth is the service `auth` of Heimdall.
package auth

import (
	"context"
	"net/http"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/jobs"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/token"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// Clients reads the clients.
type Clients interface {
	Client(ctx context.Context, id string) (domain.Client, bool, error)
}

// Handlers holds what the routes of the service need.
type Handlers struct {
	Keys     interface{ PublicKeys() ([]token.JWK, error) }
	Sessions *sess.Manager
	Clients  Clients

	// What the email code, the passkeys and the time-based code need besides.
	Factors Factors
	Cache   cache.Client
	Sealer  Sealer

	// What signing in by an outside provider needs.
	Outside Outside
	// Accounts is what a user's own account needs.
	Accounts Accounts
	Ledger   ledger.Ledger
	SSO      *sso.Flow

	// What the bots need to sign in.
	Bots      Bots
	BotTokens BotTokens
	Leaves    Leaves
	// Registrations and Issuers are for the jobs of outside systems.
	Registrations Registrations
	Issuers       *jobs.Issuers

	// What signing in needs.
	Users    Users
	Txns     *txn.Manager
	Links    txn.Links
	Limits   throttle.Limiter
	Mail     mailreq.Sender
	Records  publish.Mail
	Hasher   *domain.Hasher
	Settings txn.Settings
	Queue    queue.Publisher
	Jobs     *Jobs
	Clock    clock.Clock
	BaseURL  string
	Install  Installation
	// AppleApps gives the setting heimdall.apps.apple.
	AppleApps func() []string
	// Proxies is how many proxies stand before the service (ODIN_TRUSTED_PROXIES).
	Proxies int
	// Tools holds the minimum roles of the bundled tools; nil when the deployment names none.
	Tools *Tools
}

// Register adds the service's routes, each with its permission. Those of OpenID Connect are open while the
// installation is set up, because its first owner signs in to do so.
func (h *Handlers) Register(rt *authz.Router) {
	if h.Sessions != nil {
		h.Sessions.Admit = h.admits
		h.Sessions.Client = func(ctx context.Context, client string) (sess.Client, error) {
			c, found, err := h.Clients.Client(ctx, client)
			if err != nil || !found {
				return sess.Client{}, err
			}
			return sess.Client{Scopes: c.Allowed(), OwnApp: c.OwnApp}, nil
		}
	}
	open := authz.Rule{AllowAnonymous: true, AllowUser: true}
	// Limits of their own for what cannot be guessed at and is asked for often. Behind the one address of an
	// office are many people, and each open tab renews its token every ten minutes.
	published, tokens, step := httpx.Rate("published", 600), httpx.Rate("token", 600), httpx.Rate("signin_step", 300)
	// Scripts of the origins that a client lists may call these, and no other route of Heimdall.
	rt.Handle("GET /heimdall/.well-known/jwks.json", h.jwks, open, published, httpx.OpenDuringInstall(), httpx.OtherOrigins())
	rt.Handle("GET /.well-known/apple-app-site-association", h.appleApps, open, published)
	rt.Handle("POST "+tokenPath, h.token, open, tokens, httpx.OpenDuringInstall(), httpx.OtherOrigins())
	rt.Handle("GET /heimdall/.well-known/openid-configuration", h.discovery, open, published, httpx.OpenDuringInstall(), httpx.OtherOrigins())
	// As for signin/start below, the router's limit is above the throttle, so that the throttle decides.
	rt.Handle("GET "+authorizePath, h.authorize, open, httpx.OpenDuringInstall(), httpx.Rate("authorize", 120))
	rt.Handle("GET "+userinfoPath, h.userinfo, authz.Rule{AllowUser: true, UserScope: credential.OpenID}, httpx.OpenDuringInstall(), httpx.OtherOrigins())
	rt.Handle("POST "+revokePath, h.revoke, open, tokens, httpx.OpenDuringInstall(), httpx.OtherOrigins())
	rt.Handle("GET /heimdall/logout", h.logout, open, step, httpx.OpenDuringInstall())

	// Called by a page, so each checks Origin. The sign-in routes are open during installation; registering
	// and resetting a password are not.
	signin := []httpx.Option{httpx.Cookie(), httpx.OpenDuringInstall()}
	// The router's own limit is set above the throttle of 60 starts a minute, so that the throttle decides.
	rt.Handle("POST /heimdall/v1/signin/start", h.start, open, append(signin, httpx.Rate("signin_start", 120))...)
	rt.Handle("GET /heimdall/v1/signin/transaction/{id}", h.transaction, open, append(signin, step)...)
	rt.Handle("POST /heimdall/v1/signin/transaction", h.state, open, append(signin, step)...)
	rt.Handle("POST /heimdall/v1/signin/consent", h.consent, open, signin...)
	rt.Handle("POST /heimdall/v1/signin/finish", h.finish, open, append(signin, step)...)
	rt.Handle("POST /heimdall/v1/signin/password", h.password, open, signin...)
	// The browser goes to these by itself. The two that come back are sent by the provider's page, so neither
	// checks Origin.
	rt.Handle("GET /heimdall/v1/signin/sso/{provider}", h.toProvider, open, httpx.OpenDuringInstall())
	rt.Handle("GET "+ssoCallback, h.fromProvider, open, httpx.OpenDuringInstall())
	rt.Handle("POST "+ssoCallback, h.providerForm, open, httpx.OpenDuringInstall())
	rt.Handle("POST /heimdall/v1/signin/passkey/options", h.passkeyRequest, open, signin...)
	rt.Handle("POST /heimdall/v1/signin/passkey/verify", h.passkeyVerify, open, signin...)
	rt.Handle("POST /heimdall/v1/signin/totp", h.secondFactor, open, signin...)
	rt.Handle("POST /heimdall/v1/signin/new-password", h.newPassword, open, signin...)
	// The email code can make an account, so it is not open during installation, as registering is not.
	rt.Handle("POST /heimdall/v1/signin/email-code/send", h.sendCode, open, httpx.Cookie())
	rt.Handle("POST /heimdall/v1/signin/email-code/verify", h.verifyCode, open, httpx.Cookie())
	own := authz.Rule{AllowUser: true}
	h.accountRoutes(func(pattern string, f func(http.ResponseWriter, *http.Request) error) { rt.Handle(pattern, f, own) })
	// What an application of the installation's own may do with its user's account, and no more.
	withOwnApp(rt, "GET /heimdall/v1/me", h.showMe, authz.Rule{AllowUser: true, UserScope: credential.ActForUser})
	withOwnApp(rt, "DELETE /heimdall/v1/me", h.deleteMe, own)
	withOwnApp(rt, "GET /heimdall/v1/me/sessions", h.listSessions, own)
	withOwnApp(rt, "DELETE /heimdall/v1/me/sessions", h.endOtherSessions, own)
	withOwnApp(rt, "DELETE /heimdall/v1/me/sessions/{id}", h.endSession, own)
	withOwnApp(rt, "GET /heimdall/v1/me/passkeys", h.listPasskeys, own)
	withOwnApp(rt, "POST /heimdall/v1/me/passkeys/options", h.passkeyCreation, own)
	withOwnApp(rt, "POST /heimdall/v1/me/passkeys", h.addPasskey, own)
	withOwnApp(rt, "DELETE /heimdall/v1/me/passkeys/{id}", h.removePasskey, own)
	h.leaveRoutes(rt, own)
	rt.Handle("POST /heimdall/v1/run-credentials/exchange", h.jobCredential, open)
	rt.Handle("GET /heimdall/v1/me/proof", h.showProof, own)
	rt.Handle("POST /heimdall/v1/me/proof", h.prove, own)
	rt.Handle("POST /heimdall/v1/me/totp", h.newTOTP, own)
	rt.Handle("POST /heimdall/v1/me/totp/confirm", h.confirmTOTP, own)
	rt.Handle("DELETE /heimdall/v1/me/totp", h.removeTOTP, own)
	rt.Handle("DELETE /heimdall/v1/me/totp/removal", h.keepTOTP, own)
	// Open during installation: it is how the installation gets its first owner.
	rt.Handle("POST /heimdall/v1/install/first-owner", h.firstOwner, open,
		append(signin, httpx.Rate("first_owner", 120), httpx.Idempotent())...)
	rt.Handle("POST /heimdall/v1/register", h.register, open, httpx.Cookie())
	rt.Handle("POST /heimdall/v1/register/verify", h.verify, open, httpx.Cookie())
	rt.Handle("POST /heimdall/v1/register/resend", h.resend, open, httpx.Cookie())
	rt.Handle("POST /heimdall/v1/password/forgot", h.forgot, open, httpx.Cookie())
	rt.Handle("POST /heimdall/v1/password/reset", h.reset, open, httpx.Cookie())
}
