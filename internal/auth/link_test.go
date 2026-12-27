package auth_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/stretchr/testify/require"
)

const linkPath = "/heimdall/v1/me/identities"

// link begins a link in the browser, has the person sign in at the provider and gives the way back.
func (o *outsideWorld) link(t *testing.T, b *browser, token string, p domain.ProviderRecord) attempt {
	t.Helper()
	body, err := json.Marshal(map[string]string{"provider": p.ID})
	require.NoError(t, err)
	a := b.do(t, http.MethodPost, linkPath, string(body), "Content-Type", "application/json", "Authorization", "Bearer "+token)
	require.Equal(t, 200, a.status, a.raw)
	at := attempt{b: b}
	at.code, at.state = o.issuer.Grant(t, a.text("url"))
	keep(at.code, at.state)
	return at
}

func (o *outsideWorld) cameBack(t *testing.T, b *browser, at attempt) (string, string) {
	t.Helper()
	a := b.do(t, http.MethodGet, at.query(), "")
	require.Equal(t, 302, a.status, a.raw)
	to, err := url.Parse(a.header.Get("Location"))
	require.NoError(t, err)
	return to.Path, to.Query().Get("refused")
}

func TestLink_AlsoTheOwnerAndAnyAddress(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	owner := o.person(t, domain.StatusActive, true)
	o.users.Members[owner.ID] = domain.RoleOwner
	b := o.browser()
	path, refused := o.cameBack(t, b, o.link(t, b, o.session(t, owner), p))
	require.Equal(t, "/account/security", path)
	require.Empty(t, refused)
	require.Equal(t, owner.ID, o.users.Identities[p.ID+" subject-1"])
	require.Empty(t, b.cookies[ssoName], "a link signs nobody in")
	o.jobs.Wait()
	sent := o.mails(t)
	require.Len(t, sent, 1)
	require.Equal(t, "identity_added", sent[0].Data["what"])
	require.Equal(t, owner.ID, sent[0].To["user"])
	o.signedIn(t, p)

	// Once more changes nothing, and somebody else does not get it.
	_, refused = o.cameBack(t, b, o.link(t, b, o.session(t, owner), p))
	require.Empty(t, refused)
	other := o.browser()
	_, refused = o.cameBack(t, other, o.link(t, other, o.session(t, o.person(t, domain.StatusActive, true)), p))
	require.Equal(t, "identity_taken", refused)
	require.Equal(t, owner.ID, o.users.Identities[p.ID+" subject-1"])
}

func TestLink_BoundToTheBrowserAndTheSession(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	u := o.person(t, domain.StatusActive, true)

	// Somebody sends their own link to another person.
	path, _ := o.cameBack(t, o.browser(), o.link(t, o.browser(), o.session(t, u), p))
	require.Equal(t, "/error", path)

	// The session ended on the way.
	b := o.browser()
	at := o.link(t, b, o.session(t, u), p)
	require.NoError(t, o.sessions.RevokeUser(ctx, u.ID))
	_, refused := o.cameBack(t, b, at)
	require.Equal(t, "transaction_expired", refused)

	// Used once.
	path, _ = o.cameBack(t, b, at)
	require.Equal(t, "/error", path)
	require.Empty(t, o.users.Identities)
}

func TestLink_Refusals(t *testing.T) {
	o := outsideFixture(t)
	u := o.person(t, domain.StatusActive, true)
	ask := func(token, provider string) reply {
		return o.api(t, token, "POST", "me/identities", map[string]any{"provider": provider})
	}
	p := o.provider(sso.OIDC)
	require.Contains(t, ask(o.stale(t, u), p.ID).raw, "sign_in_again")
	token := o.session(t, u)
	off := o.provider(sso.OIDC, func(p *domain.ProviderRecord) { p.Enabled = false })
	require.Equal(t, "not_found", ask(token, off.ID).code())
	require.Equal(t, "not_found", ask(token, "").code())
	require.Equal(t, 401, ask("", p.ID).status)

	own := o.provider(sso.OIDC, func(p *domain.ProviderRecord) { p.AllowedDomains = []string{"ours.test"} })
	b := o.browser()
	_, refused := o.cameBack(t, b, o.link(t, b, token, own))
	require.Equal(t, "domain_not_allowed", refused)

	// The person says no at the provider.
	at := o.link(t, b, token, p)
	a := b.do(t, http.MethodGet, callback+"?"+url.Values{"state": {at.state}, "error": {"access_denied"}}.Encode(), "")
	require.Contains(t, a.header.Get("Location"), "refused=forbidden")
	require.Empty(t, o.users.Identities)
}
