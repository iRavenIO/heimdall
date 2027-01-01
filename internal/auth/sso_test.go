package auth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/sso/ssotest"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/netguard"
	"github.com/stretchr/testify/require"
)

const (
	callback = "/heimdall/v1/signin/sso/callback"
	tenantAt = "11111111-2222-3333-4444-555555555555"
)

type outsideWorld struct {
	*fixture
	issuer *ssotest.Issuer
}

// outsideFixture is a sign-in service with one fake provider. The client that reaches it is that of netguard,
// with the transport of the test server in its place, since netguard reaches no loopback address.
func outsideFixture(t *testing.T) *outsideWorld {
	t.Helper()
	f := relying(t)
	o := &outsideWorld{fixture: f, issuer: ssotest.New(t, f.clk.Now)}
	client := netguard.Client(false)
	client.Transport = sso.Bounded(o.issuer.Server.Client().Transport)
	f.h.Outside = f.users
	f.h.SSO = &sso.Flow{Client: client, Clock: f.clk, GitHubURL: o.issuer.URL, GitHubAPI: o.issuer.URL}
	o.issuer.Claims = map[string]any{"email": "New.Person@Example.test", "email_verified": true, "name": "New Person"}
	keep(o.issuer.Secret, "new.person@example.test")
	return o
}

// provider adds a record of the given kind that points at the fake issuer.
func (o *outsideWorld) provider(kind string, change ...func(*domain.ProviderRecord)) domain.ProviderRecord {
	id := ids.New(domain.PrefixProvider)
	p := domain.ProviderRecord{ID: id, Kind: kind, Name: kind, Issuer: o.issuer.URL, ClientID: o.issuer.Client,
		Scopes: "openid email profile", JoinVerified: true, Enabled: true, Version: 1}
	if kind == sso.Microsoft {
		p.Issuer += "/common/v2.0"
		o.issuer.Named = o.issuer.URL + "/{tenantid}/v2.0"
		o.issuer.Claims["tid"] = tenantAt
		o.issuer.Claims["iss"] = o.issuer.URL + "/" + tenantAt + "/v2.0"
	}
	secret := o.issuer.Secret
	for _, c := range change {
		c(&p)
	}
	if p.SecretSealed != "" {
		secret, p.SecretSealed = p.SecretSealed, ""
	}
	sealed, err := o.h.Sealer.Seal(ctx, "odin-heimdall-secrets", []byte(secret), "heimdall/provider/"+id)
	if err != nil {
		panic(err)
	}
	p.SecretSealed = sealed
	o.users.Outside[id] = p
	return p
}

// attempt is one browser on its way to a provider and back.
type attempt struct {
	b                *browser
	txn, code, state string
	to               *url.URL
}

func (o *outsideWorld) begin(t *testing.T, b *browser) string {
	t.Helper()
	return b.begin(t, query(app, appURI))
}

func (o *outsideWorld) go_(t *testing.T, b *browser, p domain.ProviderRecord, id string) reply {
	t.Helper()
	return b.do(t, http.MethodGet, "/heimdall/v1/signin/sso/"+p.ID+"?txn="+id, "")
}

// leave sends a new browser to the provider and has the person sign in there.
func (o *outsideWorld) leave(t *testing.T, p domain.ProviderRecord) attempt {
	t.Helper()
	b := o.browser()
	at := attempt{b: b, txn: o.begin(t, b)}
	a := o.go_(t, b, p, at.txn)
	require.Equal(t, "", a.code(), a.raw)
	to, err := url.Parse(a.header.Get("Location"))
	require.NoError(t, err)
	require.NotEmpty(t, to.Query().Get("state"), a.raw)
	at.to = to
	at.code, at.state = o.issuer.Grant(t, to.String())
	keep(at.code, at.state, to.Query().Get("nonce"))
	return at
}

// landed is where the browser was sent after the provider.
type landed struct{ path, code, txn string }

func land(t *testing.T, a reply) landed {
	t.Helper()
	require.Contains(t, []int{302, 303}, a.status, a.raw)
	to, err := url.Parse(a.header.Get("Location"))
	require.NoError(t, err)
	return landed{to.Path, to.Query().Get("code"), to.Query().Get("txn")}
}

func (a attempt) query(extra ...string) string {
	q := url.Values{"code": {a.code}, "state": {a.state}}
	for i := 0; i < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}
	return callback + "?" + q.Encode()
}

func back(t *testing.T, b *browser, path string) landed {
	t.Helper()
	return land(t, b.do(t, http.MethodGet, path, ""))
}

func (o *outsideWorld) signInWith(t *testing.T, p domain.ProviderRecord) (attempt, landed) {
	t.Helper()
	at := o.leave(t, p)
	return at, back(t, at.b, at.query())
}

func (o *outsideWorld) stateOf(t *testing.T, at attempt) string {
	t.Helper()
	a := at.b.page(t, "signin/transaction/"+at.txn, nil)
	require.Equal(t, 200, a.status, a.raw)
	return a.text("state")
}

func (o *outsideWorld) signedIn(t *testing.T, p domain.ProviderRecord) attempt {
	t.Helper()
	at, got := o.signInWith(t, p)
	require.Equal(t, landed{path: "/signin", txn: at.txn}, got)
	require.Equal(t, "ready", o.stateOf(t, at))
	return at
}

func (o *outsideWorld) refused(t *testing.T, p domain.ProviderRecord, code string) {
	t.Helper()
	people, identities := len(o.users.Facts.Users), len(o.users.Identities)
	at, got := o.signInWith(t, p)
	require.Equal(t, landed{path: "/error", code: code, txn: at.txn}, got)
	require.Equal(t, "first_factor", o.stateOf(t, at))
	require.Len(t, o.users.Facts.Users, people, "a user was made")
	require.Len(t, o.users.Identities, identities, "an identity was made")
}

func TestSSO_RegistersAndSignsInAgain(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	o.users.Identities = map[string]string{}
	at := o.signedIn(t, p)
	q := at.to.Query()
	require.Equal(t, "S256", q.Get("code_challenge_method"))
	require.NotEmpty(t, q.Get("code_challenge"))
	require.NotEmpty(t, q.Get("nonce"))
	require.Equal(t, o.base+callback, q.Get("redirect_uri"))
	u, found := o.byAddress("new.person@example.test")
	require.True(t, found)
	require.True(t, u.Verified)
	require.Equal(t, "New Person", u.DisplayName)
	require.Equal(t, u.ID, o.users.Identities[p.ID+" subject-1"])

	// The provider now says another address: the subject says who it is.
	other := o.person(t, domain.StatusActive, true)
	o.issuer.Claims["email"] = other.Email
	people := len(o.users.Facts.Users)
	again := o.signedIn(t, p)
	require.Len(t, o.users.Facts.Users, people)
	done := again.b.page(t, "signin/finish", map[string]any{"transaction": again.txn})
	require.Equal(t, 200, done.status, done.raw)
}

// A program that signs in directly is told of them too: it opens the browser of the system for one.
func TestSSO_WaysAreOffered(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	o.provider(sso.OIDC, func(p *domain.ProviderRecord) { p.Enabled, p.Name = false, "off" })
	b := o.browser()
	a := b.page(t, "signin/transaction/"+o.begin(t, b), nil)
	require.Contains(t, a.raw, p.ID)
	require.NotContains(t, a.raw, `"off"`)
	direct := o.call(t, "signin/start", map[string]any{"client_id": app})
	require.Equal(t, 200, direct.status, direct.raw)
	require.Contains(t, direct.raw, p.ID)
	require.NotContains(t, direct.raw, `"off"`)
}

// Only the browser that began a sign-in sends it to a provider, and only that one brings it back.
func TestSSO_BoundToTheBrowser(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	mine := o.browser()
	id := o.begin(t, mine)
	stranger := o.browser()
	o.begin(t, stranger)
	for name, b := range map[string]*browser{"no cookie": o.browser(), "another sign-in's": stranger} {
		a := o.go_(t, b, p, id)
		require.Equal(t, landed{path: "/error", code: "transaction_expired"}, land(t, a), name+a.raw)
	}
	// A program that signs in directly has no cookie, and its number alone is not enough.
	direct := o.call(t, "signin/start", map[string]any{"client_id": app})
	a := o.go_(t, o.browser(), p, direct.text("transaction"))
	require.Equal(t, "transaction_expired", land(t, a).code, a.raw)

	// The answer for one browser, opened in another, signs nobody in and moves nothing.
	for _, victim := range []*browser{o.browser(), stranger} {
		at := o.leave(t, p)
		got := back(t, victim, at.query())
		require.Equal(t, landed{path: "/error", code: "transaction_expired"}, got)
		require.Equal(t, "first_factor", o.stateOf(t, at))
		require.NotContains(t, victim.cookies, "__Host-odin_sso")
	}
	require.Empty(t, o.users.Identities)
}

func TestSSO_StateIsUsedOnce(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	at := o.signedIn(t, p)
	code, _ := o.issuer.Grant(t, at.to.String())
	at.code = code
	require.Equal(t, landed{path: "/error", code: "transaction_expired"}, back(t, at.b, at.query()))
	at.state = "nobody-asked-for-this"
	require.Equal(t, landed{path: "/error", code: "transaction_expired"}, back(t, at.b, at.query()))
}

func TestNonceAndStateChecked(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	for _, nonce := range []any{"another-nonce", nil, ""} {
		o.issuer.Claims["nonce"] = nonce
		if nonce == nil {
			o.issuer.Claims["nonce"] = 1
		}
		at, got := o.signInWith(t, p)
		require.Equal(t, "/error", got.path, nonce)
		require.Equal(t, "first_factor", o.stateOf(t, at))
	}
	require.Empty(t, o.users.Identities)
}

func TestSSO_Token(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signed := func(method jwt.SigningMethod, key any) func(jwt.MapClaims) string {
		return func(c jwt.MapClaims) string {
			token := jwt.NewWithClaims(method, c)
			token.Header["kid"] = "1"
			s, err := token.SignedString(key)
			require.NoError(t, err)
			return s
		}
	}
	for name, change := range map[string]struct {
		claims map[string]any
		sign   func(jwt.MapClaims) string
	}{
		"another issuer":                  {claims: map[string]any{"iss": "https://other.test"}},
		"another audience":                {claims: map[string]any{"aud": "someone-else"}},
		"several audiences, no azp":       {claims: map[string]any{"aud": []string{o.issuer.Client, "x"}}},
		"several audiences, azp of other": {claims: map[string]any{"aud": []string{o.issuer.Client, "x"}, "azp": "x"}},
		"azp of another":                  {claims: map[string]any{"azp": "x"}},
		"expired":                         {claims: map[string]any{"exp": o.clk.Now().Add(-time.Hour).Unix()}},
		"no subject":                      {claims: map[string]any{"sub": nil}},
		"not signed":                      {sign: signed(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType)},
		"signed with the secret":          {sign: signed(jwt.SigningMethodHS256, []byte(o.issuer.Secret))},
		"signed by another key":           {sign: signed(jwt.SigningMethodES256, stranger)},
	} {
		t.Run(name, func(t *testing.T) {
			base := o.issuer.Claims
			o.issuer.Claims = map[string]any{"email": "new.person@example.test", "email_verified": true}
			for k, v := range change.claims {
				o.issuer.Claims[k] = v
			}
			o.issuer.Sign = change.sign
			defer func() { o.issuer.Claims, o.issuer.Sign = base, nil }()
			o.refused(t, p, "invalid_grant")
		})
	}
	o.issuer.Claims["aud"], o.issuer.Claims["azp"] = []string{o.issuer.Client, "x"}, o.issuer.Client
	o.signedIn(t, p)
}

func TestSSO_KeysChange(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	o.signedIn(t, p)
	o.issuer.Rotate(t)
	o.signedIn(t, p)
}

// An answer of one provider is not taken at the callback of another.
func TestSSO_MixUp(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	for name, iss := range map[string]string{"names another": "https://other.test"} {
		at := o.leave(t, p)
		got := back(t, at.b, at.query("iss", iss))
		require.Equal(t, "invalid_grant", got.code, name)
	}
	at := o.leave(t, p)
	require.Equal(t, "/signin", back(t, at.b, at.query("iss", o.issuer.URL)).path)

	// A provider that says it names itself must do so.
	o = outsideFixture(t)
	o.issuer.SendsIss = true
	o.refused(t, o.provider(sso.OIDC), "invalid_grant")

	// The code of one attempt is nothing to another: PKCE and the nonce are of the attempt.
	o = outsideFixture(t)
	p = o.provider(sso.OIDC)
	first, second := o.leave(t, p), o.leave(t, p)
	first.code = second.code
	require.Equal(t, "invalid_grant", back(t, first.b, first.query()).code)
}

func TestUnverifiedAddressNeverJoins(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	u := o.person(t, domain.StatusActive, true)
	o.issuer.Claims["email"] = strings.ToUpper(u.Email)
	for _, verified := range []any{false, "true", nil} {
		o.issuer.Claims["email_verified"] = verified
		o.refused(t, p, "registration_closed")
	}
	o.issuer.Claims["email_verified"] = true
	off := o.provider(sso.OIDC, func(p *domain.ProviderRecord) { p.JoinVerified = false })
	o.refused(t, off, "registration_closed")
	o.signedIn(t, p)
	require.Equal(t, u.ID, o.users.Identities[p.ID+" subject-1"])
	require.NotEmpty(t, o.users.Hashes[u.ID], "a verified account keeps its password")
}

func TestSSO_WhoVouchesForAnAddress(t *testing.T) {
	for _, c := range []struct {
		kind, email, hd string
		verified        any
		joins           bool
	}{
		{sso.Google, "a@gmail.com", "", true, true},
		{sso.Google, "a@company.test", "company.test", true, true},
		{sso.Google, "a@company.test", "", true, false},
		{sso.Google, "a@gmail.com", "", false, false},
		{sso.Apple, "a@company.test", "", "true", true},
		{sso.Apple, "a@company.test", "", "false", false},
		{sso.Microsoft, "a@company.test", "company.test", true, false},
		{sso.OIDC, "a@company.test", "", true, true},
	} {
		o := outsideFixture(t)
		u := o.person(t, domain.StatusActive, true)
		delete(o.users.Facts.Users, u.ID)
		u.Email, u.EmailNorm = c.email, c.email
		o.users.Facts.Users[u.ID] = u
		p := o.provider(c.kind, func(p *domain.ProviderRecord) {
			if c.kind == sso.Apple {
				p.SecretSealed = appleSecret(t)
			}
		})
		if c.kind == sso.Apple {
			o.issuer.Secret = ""
		}
		o.issuer.Claims["email"], o.issuer.Claims["email_verified"], o.issuer.Claims["hd"] = c.email, c.verified, c.hd
		at := o.leave(t, p)
		var got landed
		if c.kind == sso.Apple {
			got = o.formPost(t, at, at.b, "")
		} else {
			got = back(t, at.b, at.query())
		}
		if c.joins {
			require.Equal(t, "/signin", got.path, "%+v %s", c, got.code)
		} else {
			require.Equal(t, "registration_closed", got.code, "%+v", c)
			require.Empty(t, o.users.Identities, "%+v", c)
		}
	}
}

func TestSSO_MicrosoftTenant(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.Microsoft)
	good := o.issuer.Claims["iss"]
	for name, c := range map[string][2]any{
		"the issuer of another tenant": {tenantAt, o.issuer.URL + "/99999999-2222-3333-4444-555555555555/v2.0"},
		"no tenant":                    {nil, good},
		"a tenant that is a path":      {"common", o.issuer.URL + "/common/v2.0"},
		"the common issuer":            {tenantAt, o.issuer.URL + "/common/v2.0"},
	} {
		o.issuer.Claims["tid"], o.issuer.Claims["iss"] = c[0], c[1]
		if c[0] == nil {
			delete(o.issuer.Claims, "tid")
		}
		t.Log(name)
		o.refused(t, p, "invalid_grant")
	}
	o.issuer.Claims["tid"], o.issuer.Claims["iss"] = tenantAt, good
	// An address nobody vouches for is still to be verified.
	at, got := o.signInWith(t, p)
	require.Equal(t, "/signin", got.path, got.code)
	require.Equal(t, "verify_email", o.stateOf(t, at))
	require.Contains(t, o.users.Identities, p.ID+" "+tenantAt+".subject-1")
	u, _ := o.byAddress("new.person@example.test")
	require.False(t, u.Verified, "Microsoft vouches for no address")
}

func TestSSO_GitHub(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.GitHub)
	u := o.person(t, domain.StatusActive, true)
	o.issuer.GitHubEmails = []map[string]any{
		{"email": "second@example.test", "primary": false, "verified": true},
		{"email": u.Email, "primary": true, "verified": false},
	}
	o.refused(t, p, "registration_closed")
	o.issuer.GitHubEmails[1]["verified"] = true
	at, got := o.signInWith(t, p)
	require.Equal(t, "/signin", got.path, got.code)
	require.Equal(t, u.ID, o.users.Identities[p.ID+" 4242"])
	require.Empty(t, at.to.Query().Get("nonce"))
}

func TestAllowedDomains(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC, func(p *domain.ProviderRecord) { p.AllowedDomains = []string{"company.test"} })
	for _, c := range []struct {
		email    string
		verified bool
	}{
		{"a@other.test", true}, {"a@sub.company.test", true}, {"a@evilcompany.test", true},
		{"a@company.test.evil.test", true}, {"a@company.test", false}, {"", true},
	} {
		o.issuer.Claims["email"], o.issuer.Claims["email_verified"] = c.email, c.verified
		o.refused(t, p, "domain_not_allowed")
	}
	o.issuer.Claims["email"], o.issuer.Claims["email_verified"] = "A@Company.TEST", true
	o.signedIn(t, p)
	// The rule holds for one who already has the identity.
	o.issuer.Claims["email"] = "a@other.test"
	o.refused(t, p, "domain_not_allowed")
}

// An account that nobody has proved is not handed to the one who proves it with what a stranger left in it.
func TestSSO_UnverifiedAccountIsClaimed(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	u := o.person(t, domain.StatusActive, false)
	o.issuer.Claims["email"] = u.Email
	o.users.Identities[p.ID+" of-the-stranger"] = u.ID
	o.signedIn(t, p)
	require.NotContains(t, o.users.Identities, p.ID+" of-the-stranger")
	require.Empty(t, o.users.Hashes[u.ID], "the stranger's password stayed")
	require.True(t, o.users.Facts.Users[u.ID].Verified)
	require.Equal(t, u.ID, o.users.Identities[p.ID+" subject-1"])
}

const joined = "odin.heimdall.identity.joined"

// An identity that is joined to an account by its address is told once. A new account and an identity that is known tell
// nothing.
func TestSSO_JoinedIsTold(t *testing.T) {
	for _, role := range []string{"", "admin"} {
		o := outsideFixture(t)
		p := o.provider(sso.OIDC)
		u := o.person(t, domain.StatusActive, true)
		if role != "" {
			o.users.Members[u.ID] = role
		}
		o.issuer.Claims["email"] = u.Email
		for range 2 {
			o.signedIn(t, p)
		}
		sent := o.queue.Sent(joined)
		require.Len(t, sent, 1)
		require.JSONEq(t, `{"user":"`+u.ID+`","provider":"`+p.ID+`","role":"`+role+`"}`, string(sent[0].Data))
	}
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	for range 2 {
		o.signedIn(t, p)
	}
	require.Len(t, o.queue.Sent("odin.heimdall.user.created"), 1)
	require.Empty(t, o.queue.Sent(joined))
}

func TestSSO_SuspendedAndDeleted(t *testing.T) {
	for _, status := range []string{"suspended", "deleted"} {
		o := outsideFixture(t)
		p := o.provider(sso.OIDC)
		u := o.person(t, status, true)
		o.issuer.Claims["email"] = u.Email
		o.refused(t, p, "invalid_credentials")
		o.users.Identities[p.ID+" subject-1"] = u.ID
		o.refused(t, p, "invalid_credentials")
	}
}

func TestSSO_SecondFactorStillAsked(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	u := o.person(t, domain.StatusActive, true)
	o.enrol(t, o.session(t, u))
	o.issuer.Claims["email"] = u.Email
	at, got := o.signInWith(t, p)
	require.Equal(t, "/signin", got.path, got.code)
	require.Equal(t, "second_factor", o.stateOf(t, at))
	done := at.b.page(t, "signin/finish", map[string]any{"transaction": at.txn})
	require.NotEqual(t, 200, done.status, done.raw)
}

func TestSSO_Registration(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	o.flags.set("heimdall.registration.policy", "closed")
	o.refused(t, p, "registration_closed")
	o.flags.set("heimdall.registration.policy", "invite")
	o.refused(t, p, "registration_closed")
	o.invite("new.person@example.test", "")
	// An invitation is used by one who is proved to hold the address, and by no other.
	o.issuer.Claims["email_verified"] = false
	o.refused(t, p, "registration_closed")
	o.issuer.Claims["email_verified"] = true
	o.signedIn(t, p)
	for _, i := range o.users.Invites {
		require.True(t, i.Used)
	}
}

func TestSSO_UnverifiedNewAccountIsVerifiedByMail(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	o.issuer.Claims["email_verified"] = false
	at, got := o.signInWith(t, p)
	require.Equal(t, "/signin", got.path, got.code)
	require.Equal(t, "verify_email", o.stateOf(t, at))
	o.jobs.Wait()
	require.Len(t, o.mails(t), 1)
}

func TestSSO_TwoFirstSignInsMakeOnePerson(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	people := len(o.users.Facts.Users)
	attempts := []attempt{o.leave(t, p), o.leave(t, p), o.leave(t, p), o.leave(t, p)}
	var wg sync.WaitGroup
	got := make([]landed, len(attempts))
	for i, at := range attempts {
		wg.Go(func() { got[i] = back(t, at.b, at.query()) })
	}
	wg.Wait()
	for _, l := range got {
		require.Equal(t, "/signin", l.path, l.code)
	}
	require.Len(t, o.users.Facts.Users, people+1)
}

func TestProviderDown_502(t *testing.T) {
	down := func(t *testing.T, o *outsideWorld, p domain.ProviderRecord) {
		b := o.browser()
		id := o.begin(t, b)
		a := o.go_(t, b, p, id)
		require.Equal(t, landed{path: "/error", code: "provider_unavailable", txn: id}, land(t, a), a.raw)
		require.NotContains(t, a.header.Get("Location"), o.issuer.URL)
	}
	for name, breaks := range map[string]func(*ssotest.Issuer){
		"down":                   func(i *ssotest.Issuer) { i.Down = true },
		"another issuer named":   func(i *ssotest.Issuer) { i.Named = "https://other.test" },
		"discovery sends it on":  func(i *ssotest.Issuer) { i.Redirect = "/elsewhere" },
		"discovery sends inside": func(i *ssotest.Issuer) { i.Redirect = "http://169.254.169.254/" },
	} {
		t.Run(name, func(t *testing.T) {
			o := outsideFixture(t)
			breaks(o.issuer)
			down(t, o, o.provider(sso.OIDC))
		})
	}
	t.Run("at the way back", func(t *testing.T) {
		o := outsideFixture(t)
		at := o.leave(t, o.provider(sso.OIDC))
		o.issuer.Down = true
		require.Equal(t, "provider_unavailable", back(t, at.b, at.query()).code)
	})
	t.Run("an answer too large", func(t *testing.T) {
		o := outsideFixture(t)
		o.issuer.Claims["name"] = strings.Repeat("a", 2<<20)
		o.refused(t, o.provider(sso.OIDC), "provider_unavailable")
	})
	// What runs in an installation reaches no loopback address, however good the provider there is.
	t.Run("netguard", func(t *testing.T) {
		o := outsideFixture(t)
		o.h.SSO.Client = sso.New(o.clk, nil).Client
		down(t, o, o.provider(sso.OIDC))
	})
}

func TestSSO_DisabledProvider(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	at := o.leave(t, p)
	p.Enabled = false
	o.users.Outside[p.ID] = p
	require.Equal(t, "/error", back(t, at.b, at.query()).path)
	require.Empty(t, o.users.Identities)
	b := o.browser()
	a := o.go_(t, b, p, o.begin(t, b))
	require.Equal(t, "not_found", land(t, a).code, a.raw)
}

func TestAuthorize_NamedProvider(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	b := o.browser()
	a := b.authorize(t, query(app, appURI, "provider", p.ID))
	require.Equal(t, 302, a.status, a.raw)
	to := a.header.Get("Location")
	require.True(t, strings.HasPrefix(to, o.issuer.URL), "no page of ours lies between")
	require.NotEmpty(t, b.cookies["__Host-odin_txn"])

	// The person comes back as from the sign-in page, and only in this browser.
	code, state := o.issuer.Grant(t, to)
	keep(code, state)
	at := attempt{b: b, code: code, state: state}
	require.NotEqual(t, "/complete", back(t, o.browser(), at.query()).path)
	a = b.authorize(t, query(app, appURI, "provider", p.ID))
	code, state = o.issuer.Grant(t, a.header.Get("Location"))
	keep(code, state)
	at.code, at.state = code, state
	got := back(t, b, at.query())
	require.Equal(t, "", got.code)

	// The faults are told to the application.
	off := o.provider(sso.OIDC, func(p *domain.ProviderRecord) { p.Enabled = false })
	for _, id := range []string{off.ID, "prv_unknown", "../x"} {
		to := location(t, o.browser().authorize(t, query(app, appURI, "provider", id)))
		require.True(t, strings.HasPrefix(to.String(), appURI), to.String())
		require.Equal(t, "provider_not_enabled", to.Query().Get("error"), id)
		require.Equal(t, "st &=#1", to.Query().Get("state"))
	}
	require.Equal(t, "login_required", location(t, o.browser().authorize(t,
		query(app, appURI, "provider", p.ID, "prompt", "none"))).Query().Get("error"))
	twice := query(app, appURI)
	twice["provider"] = []string{p.ID, off.ID}
	require.Equal(t, "invalid_request", location(t, o.browser().authorize(t, twice)).Query().Get("error"))
	down := o.provider(sso.OIDC, func(p *domain.ProviderRecord) { p.Issuer = "https://127.0.0.1:1" })
	require.Equal(t, "provider_unavailable", location(t, o.browser().authorize(t,
		query(app, appURI, "provider", down.ID))).Query().Get("error"))
}

func TestSSO_ProviderRefuses(t *testing.T) {
	o := outsideFixture(t)
	at := o.leave(t, o.provider(sso.OIDC))
	got := back(t, at.b, callback+"?"+url.Values{"state": {at.state}, "error": {"access_denied"}}.Encode())
	require.Equal(t, landed{path: "/error", code: "forbidden", txn: at.txn}, got)
}

func appleSecret(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	body := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	b, err := json.Marshal(sso.AppleKey{Team: "TEAM123456", Key: "KEY1234567", PEM: body})
	require.NoError(t, err)
	keep(body)
	return string(b)
}

// formPost is Apple's return: a post from its site, which brings no SameSite=Lax cookie, and then the address
// the browser is sent on to, which does.
func (o *outsideWorld) formPost(t *testing.T, at attempt, then *browser, user string) landed {
	t.Helper()
	form := url.Values{"code": {at.code}, "state": {at.state}, "user": {user}}
	a := o.browser().do(t, http.MethodPost, callback, form.Encode(),
		"Content-Type", "application/x-www-form-urlencoded", "Origin", "https://appleid.apple.com")
	require.Equal(t, 303, a.status, a.raw)
	to := a.header.Get("Location")
	require.Equal(t, callback+"?"+url.Values{"state": {at.state}}.Encode(), to)
	require.Empty(t, o.users.Identities, "the post alone signed somebody in")
	return back(t, then, to)
}

func TestSSO_AppleFormPost(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.Apple, func(p *domain.ProviderRecord) { p.SecretSealed = appleSecret(t) })
	o.issuer.Secret = ""
	o.issuer.Claims["name"] = nil
	name := `{"name":{"firstName":"Ada","lastName":"Byron"}}`

	// The answer of one browser opened in another is nothing there.
	at := o.leave(t, p)
	require.Equal(t, "form_post", at.to.Query().Get("response_mode"))
	require.Equal(t, landed{path: "/error", code: "transaction_expired"}, o.formPost(t, at, o.browser(), name))

	at = o.leave(t, p)
	require.Equal(t, "/signin", o.formPost(t, at, at.b, name).path)
	require.Equal(t, "ready", o.stateOf(t, at))
	u, _ := o.byAddress("new.person@example.test")
	require.Equal(t, "Ada Byron", u.DisplayName)

	secret, _, err := jwt.NewParser().ParseUnverified(o.issuer.SentSecret, jwt.MapClaims{})
	require.NoError(t, err)
	claims := secret.Claims.(jwt.MapClaims)
	require.Equal(t, "ES256", secret.Method.Alg())
	require.Equal(t, "KEY1234567", secret.Header["kid"])
	require.Equal(t, "TEAM123456", claims["iss"])
	require.Equal(t, o.issuer.Client, claims["sub"])
	require.Equal(t, "https://appleid.apple.com", claims["aud"])
}

// What runs in an installation reaches providers through netguard: no address inside, and no redirect.
func TestSSO_NewGoesThroughNetguard(t *testing.T) {
	inside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer inside.Close()
	client := sso.New(build(t).clk, nil).Client
	res, err := client.Get(inside.URL)
	if err == nil {
		_ = res.Body.Close()
	}
	require.Error(t, err)
	require.NotNil(t, client.CheckRedirect)
	require.ErrorIs(t, client.CheckRedirect(nil, nil), http.ErrUseLastResponse)
}

// A company's own sign-in server stands in its private network: the switch of the network says whether it is
// reached, at the moment of the call. Loopback, link-local and metadata stay refused.
func TestSSO_PrivateAddressByTheSwitch(t *testing.T) {
	var allow atomic.Bool
	flow := sso.New(build(t).clk, allow.Load)
	check := func(address string) error { return flow.Check(ctx, address) }
	require.Error(t, check("https://10.1.2.3"))
	allow.Store(true)
	require.NoError(t, check("https://10.1.2.3"))
	for _, never := range []string{"https://127.0.0.1", "https://169.254.169.254", "https://[fe80::1]"} {
		require.Error(t, check(never), never)
	}
	allow.Store(false)
	require.Error(t, check("https://10.1.2.3"))
}

// noKeys is an account store whose users have no key of their own to bring up to date.
type noKeys struct{ auth.Accounts }

func (noKeys) LiveKeysOf(context.Context, string, time.Time) ([]store.LiveKey, error) {
	return nil, nil
}

// The groups that the provider names are set at the sign-in, before it passes. What follows a change of groups by
// hand follows here too, once for each change. A claim that says nothing changes nothing and refuses nobody.
func TestSSO_GroupsFromTheClaim(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC, func(p *domain.ProviderRecord) { p.GroupsClaim = "teams" })
	o.h.Accounts = noKeys{o.h.Accounts}
	o.users.GroupTable = map[string]string{p.ID + " engineering": "grp_eng", p.ID + " sales": "grp_sales"}
	changes := func() []string {
		var out []string
		for _, s := range o.queue.Sent("odin.heimdall.user.updated") {
			out = append(out, string(s.Data))
		}
		return out
	}
	held := func() []string {
		for key, groups := range o.users.FromProvider {
			require.True(t, strings.HasSuffix(key, " "+p.ID), key)
			return groups
		}
		return nil
	}

	o.issuer.Claims["teams"] = []string{"engineering", "a name the table does not hold"}
	o.signedIn(t, p)
	require.Equal(t, []string{"grp_eng"}, held())
	require.Equal(t, 1, o.users.Synced)
	require.Len(t, changes(), 1)
	require.Contains(t, changes()[0], `"fields":["groups"]`)

	// The same groups again: nothing changed, so nothing is told.
	o.signedIn(t, p)
	require.Equal(t, 2, o.users.Synced)
	require.Len(t, changes(), 1)

	// A claim that cannot be used changes nothing, and the sign-in works.
	for _, broken := range []any{7, map[string]any{"a": true}, nil} {
		o.issuer.Claims["teams"] = broken
		o.signedIn(t, p)
		require.Equal(t, 2, o.users.Synced, "%v", broken)
		require.Equal(t, []string{"grp_eng"}, held())
	}

	// One string is a list of one. What the claim no longer names goes.
	o.issuer.Claims["teams"] = "sales"
	o.signedIn(t, p)
	require.Equal(t, []string{"grp_sales"}, held())
	require.Len(t, changes(), 2)
	o.issuer.Claims["teams"] = []string{}
	o.signedIn(t, p)
	require.Empty(t, held())
	require.Len(t, changes(), 3)
}

// A provider that names no claim behaves as before, whatever its token holds.
func TestSSO_NoGroupsClaimNoSync(t *testing.T) {
	o := outsideFixture(t)
	o.issuer.Claims["groups"] = []string{"engineering"}
	p := o.provider(sso.OIDC)
	o.users.GroupTable = map[string]string{p.ID + " engineering": "grp_eng"}
	o.signedIn(t, p)
	require.Zero(t, o.users.Synced)

	// Only the kind oidc reads the claim.
	named := o.provider(sso.Google, func(p *domain.ProviderRecord) { p.GroupsClaim = "groups" })
	o.issuer.Claims["sub"] = "another"
	o.issuer.Claims["email"] = "second.person@gmail.com"
	o.signedIn(t, named)
	require.Zero(t, o.users.Synced)
	require.Empty(t, o.queue.Sent("odin.heimdall.user.updated"))
}
