// Package sso speaks to outside sign-in providers: the authorization code flow with PKCE and a nonce. It decides nothing about users.
package sso

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/netguard"
)

// The kinds of provider.
const (
	Google    = "google"
	Apple     = "apple"
	Microsoft = "microsoft"
	GitHub    = "github"
	OIDC      = "oidc"
)

// Issuers are those of the named kinds. The server sets them; nobody types them.
var Issuers = map[string]string{
	Google:    "https://accounts.google.com",
	Apple:     "https://appleid.apple.com",
	Microsoft: "https://login.microsoftonline.com/common/v2.0",
	GitHub:    "https://github.com",
}

const (
	// timeout bounds everything said to a provider in one step.
	timeout = 10 * time.Second
	kept    = time.Hour
	maxBody = 1 << 20
)

var (
	// ErrUnavailable is a provider that does not answer, or not as a provider does.
	ErrUnavailable = errors.New("sso: the provider does not answer")
	// ErrRefused is an answer that proves nothing: the code or the token is not good.
	ErrRefused = errors.New("sso: the answer of the provider is refused")
)

// The algorithms a token may be signed with. None and the symmetric ones are not among them.
var algorithms = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}

// Provider is what the flow needs of a provider's record. Secret is the opened client secret.
type Provider struct {
	Kind, Issuer, ClientID, Secret, Scopes string
	// GroupsClaim names the claim of the identity token that carries the groups of the person. Only the kind OIDC
	// reads it, and only when it is not empty.
	GroupsClaim string
}

// Person is who a provider says has signed in. Verified is true only when the provider vouches for Email.
type Person struct {
	Subject, Email, Name string
	Verified             bool
	// AuthTime is when the provider says it asked the person, in milliseconds. 0 when it does not say.
	AuthTime int64
	// Groups are the groups the provider names for the person, each once. GroupsKnown is false, and Groups empty,
	// when the provider was not asked for them or its claim says nothing that can be used.
	Groups      []string
	GroupsKnown bool
}

// MostGroups is how many groups a claim may name. One that names more says nothing.
const MostGroups = 200

// groupsOf reads the claim of the groups: a list of strings, or one string. Empty names are dropped and equal names
// counted once. A claim that is missing, has another form, or names more than MostGroups says nothing.
func groupsOf(all map[string]json.RawMessage, claim string) ([]string, bool) {
	raw, found := all[claim]
	if !found || string(raw) == "null" {
		return nil, false
	}
	var names []string
	if one := ""; json.Unmarshal(raw, &one) == nil {
		names = []string{one}
	} else if json.Unmarshal(raw, &names) != nil {
		return nil, false
	}
	out := []string{}
	for _, n := range names {
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) > MostGroups {
		return nil, false
	}
	return out, true
}

// ahead is how far the clock of a provider may be before ours.
const ahead = time.Minute

// authTime reads the claim auth_time. Another form, and a time that is still to come, say nothing. A clock that is a little
// ahead is no such time: it becomes now, which is earlier than what the provider says and never later.
func authTime(claim any, now time.Time) int64 {
	seconds, ok := claim.(float64)
	if !ok || seconds < 1 || seconds != math.Trunc(seconds) || seconds > float64(now.Add(ahead).Unix()) {
		return 0
	}
	return min(int64(seconds)*1000, now.UnixMilli())
}

// Flow speaks to providers. It keeps discovery documents and keys for an hour.
type Flow struct {
	Client *http.Client
	Clock  clock.Clock
	// GitHubURL and GitHubAPI are fixed: GitHub has no discovery document.
	GitHubURL, GitHubAPI string
	// Check judges an issuer that an admin typed, before it is kept.
	Check func(ctx context.Context, address string) error

	mu    sync.Mutex
	known map[string]*discovered
}

type discovered struct {
	Issuer     string   `json:"issuer"`
	Authorize  string   `json:"authorization_endpoint"`
	Token      string   `json:"token_endpoint"`
	Keys       string   `json:"jwks_uri"`
	AuthMethod []string `json:"token_endpoint_auth_methods_supported"`
	SendsIss   bool     `json:"authorization_response_iss_parameter_supported"`

	keys  oidc.KeySet
	until time.Time
}

// New makes the flow of a running installation: every request goes through netguard, which follows no
// redirect and reaches a private address only when allowPrivate says so at that moment (never loopback,
// link-local or metadata), and no answer is read past a bound.
func New(c clock.Clock, allowPrivate func() bool) *Flow {
	allowed := func() bool { return allowPrivate != nil && allowPrivate() }
	client := netguard.Client(false)
	client.Transport = Bounded(switched{public: client.Transport, private: netguard.Client(true).Transport, allowed: allowed})
	return &Flow{Client: client, Clock: c, GitHubURL: Issuers[GitHub], GitHubAPI: "https://api.github.com",
		Check: func(ctx context.Context, address string) error { return netguard.Check(ctx, address, allowed()) }}
}

// switched picks the transport by the present value of the switch.
type switched struct {
	public, private http.RoundTripper
	allowed         func() bool
}

func (s switched) RoundTrip(r *http.Request) (*http.Response, error) {
	if s.allowed() {
		return s.private.RoundTrip(r)
	}
	return s.public.RoundTrip(r)
}

// Bounded limits what is read of an answer.
func Bounded(next http.RoundTripper) http.RoundTripper { return bounded{next} }

type bounded struct{ next http.RoundTripper }

func (b bounded) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := b.next.RoundTrip(r)
	if err == nil {
		res.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(res.Body, maxBody), res.Body}
	}
	return res, err
}

// do sends a request and reads a JSON answer. A status below 500 that is not 200 is a refusal.
func (f *Flow) do(r *http.Request, v any) error {
	r.Header.Set("Accept", "application/json")
	res, err := f.Client.Do(r)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = res.Body.Close() }()
	switch {
	case res.StatusCode == http.StatusBadRequest, res.StatusCode == http.StatusUnauthorized, res.StatusCode == http.StatusForbidden:
		return ErrRefused
	case res.StatusCode != http.StatusOK:
		return ErrUnavailable
	}
	if json.NewDecoder(res.Body).Decode(v) != nil {
		return ErrUnavailable
	}
	return nil
}

func (f *Flow) get(ctx context.Context, address, bearer string, v any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return ErrUnavailable
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	return f.do(r, v)
}

func secure(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

// discover reads the discovery document of a provider, and refuses one whose issuer is not the one asked.
func (f *Flow) discover(ctx context.Context, p Provider) (*discovered, error) {
	key := p.Kind + " " + p.Issuer
	f.mu.Lock()
	d := f.known[key]
	f.mu.Unlock()
	if d != nil && f.Clock.Now().Before(d.until) {
		return d, nil
	}
	d = &discovered{}
	if err := f.get(ctx, strings.TrimRight(p.Issuer, "/")+"/.well-known/openid-configuration", "", d); err != nil {
		return nil, ErrUnavailable
	}
	want := p.Issuer
	if p.Kind == Microsoft {
		// The common issuer names itself with the place of the tenant.
		want = strings.Replace(p.Issuer, "/common/", "/{tenantid}/", 1)
	}
	if d.Issuer != want || !secure(d.Authorize) || !secure(d.Token) || !secure(d.Keys) {
		return nil, ErrUnavailable
	}
	// The keys outlive the request that asked for them; the client bounds each fetch.
	d.keys = oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), f.Client), d.Keys)
	d.until = f.Clock.Now().Add(kept)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.known == nil {
		f.known = map[string]*discovered{}
	}
	f.known[key] = d
	return d, nil
}

// Request is what one sign-in sends.
type Request struct {
	RedirectURI, State, Nonce, Challenge string
}

// Begin gives the address at the provider that the browser is sent to.
func (f *Flow) Begin(ctx context.Context, p Provider, in Request) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	q := url.Values{"response_type": {"code"}, "client_id": {p.ClientID}, "redirect_uri": {in.RedirectURI},
		"scope": {p.Scopes}, "state": {in.State}, "code_challenge": {in.Challenge}, "code_challenge_method": {"S256"}}
	var authorize string
	if p.Kind == GitHub {
		authorize = f.GitHubURL + "/login/oauth/authorize"
	} else {
		d, err := f.discover(ctx, p)
		if err != nil {
			return "", err
		}
		authorize = d.Authorize
		q.Set("nonce", in.Nonce)
		if p.Kind == Apple {
			// Apple asks for a form post as soon as a name or an address is asked for.
			q.Set("response_mode", "form_post")
		}
	}
	join := "?"
	if strings.Contains(authorize, "?") {
		join = "&"
	}
	return authorize + join + q.Encode(), nil
}

// Answer is what came back to the redirect address.
type Answer struct {
	Code, Iss, Verifier, Nonce, RedirectURI string
}

type tokens struct {
	Access string `json:"access_token"`
	ID     string `json:"id_token"`
	Error  string `json:"error"`
}

// Finish trades the code and says who signed in.
func (f *Flow) Finish(ctx context.Context, p Provider, a Answer) (Person, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if a.Code == "" {
		return Person{}, ErrRefused
	}
	if p.Kind == GitHub {
		return f.github(ctx, p, a)
	}
	d, err := f.discover(ctx, p)
	if err != nil {
		return Person{}, err
	}
	// RFC 9207: a provider that names itself in the answer must name itself. It keeps the answer of one
	// provider from being taken for another's.
	if p.Kind != Microsoft && (a.Iss != "" && a.Iss != d.Issuer || a.Iss == "" && d.SendsIss) {
		return Person{}, ErrRefused
	}
	secret := p.Secret
	if p.Kind == Apple {
		if secret, err = f.appleSecret(p); err != nil {
			return Person{}, ErrRefused
		}
	}
	// Without a list a provider takes the secret in the header only (OpenID Connect Discovery).
	got, err := f.trade(ctx, d.Token, p.ClientID, secret, a, slices.Contains(d.AuthMethod, "client_secret_post"))
	if err != nil {
		return Person{}, err
	}
	return f.identify(ctx, p, d, got.ID, a.Nonce)
}

func (f *Flow) trade(ctx context.Context, endpoint, client, secret string, a Answer, inForm bool) (tokens, error) {
	var out tokens
	form := url.Values{"grant_type": {"authorization_code"}, "code": {a.Code}, "redirect_uri": {a.RedirectURI},
		"code_verifier": {a.Verifier}}
	if inForm {
		form.Set("client_id", client)
		form.Set("client_secret", secret)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return out, ErrUnavailable
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !inForm {
		r.SetBasicAuth(url.QueryEscape(client), url.QueryEscape(secret))
	}
	if err := f.do(r, &out); err != nil {
		return out, err
	}
	if out.Error != "" {
		return out, ErrRefused
	}
	return out, nil
}

type claims struct {
	Nonce    string `json:"nonce"`
	Azp      string `json:"azp"`
	Email    string `json:"email"`
	Verified any    `json:"email_verified"`
	Name     string `json:"name"`
	Hosted   string `json:"hd"`
	Tenant   string `json:"tid"`
	AuthTime any    `json:"auth_time"`
}

// identify checks the identity token and reads the person from it.
func (f *Flow) identify(ctx context.Context, p Provider, d *discovered, raw, nonce string) (Person, error) {
	verifier := oidc.NewVerifier(d.Issuer, d.keys, &oidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: algorithms,
		SkipIssuerCheck: p.Kind == Microsoft, Now: f.Clock.Now})
	token, err := verifier.Verify(ctx, raw)
	if err != nil {
		if strings.Contains(err.Error(), "fetching keys") {
			return Person{}, ErrUnavailable
		}
		return Person{}, ErrRefused
	}
	var c claims
	if token.Claims(&c) != nil {
		return Person{}, ErrRefused
	}
	// A token for several parties says which one it was given to, and that must be us.
	if len(token.Audience) > 1 && c.Azp != p.ClientID || c.Azp != "" && c.Azp != p.ClientID {
		return Person{}, ErrRefused
	}
	if nonce == "" || c.Nonce != nonce || token.Subject == "" || len(token.Subject) > 255 {
		return Person{}, ErrRefused
	}
	out := Person{Subject: token.Subject, Email: c.Email, Name: c.Name, AuthTime: authTime(c.AuthTime, f.Clock.Now())}
	switch p.Kind {
	case Microsoft:
		// The token is of the tenant it names. Its address is set by that tenant's admin and proves nothing.
		if !guid(c.Tenant) || token.Issuer != strings.Replace(p.Issuer, "/common/", "/"+c.Tenant+"/", 1) {
			return Person{}, ErrRefused
		}
		out.Subject = c.Tenant + "." + token.Subject
	case Google:
		// Google vouches for its own addresses and for those of the domains it hosts, and for no other.
		out.Verified = c.Verified == true && (strings.HasSuffix(strings.ToLower(c.Email), "@gmail.com") || c.Hosted != "")
	case Apple:
		out.Verified = c.Verified == true || c.Verified == "true"
	default:
		out.Verified = c.Verified == true
	}
	if p.Kind == OIDC && p.GroupsClaim != "" {
		// A claim that cannot be read changes nothing, and the sign-in goes on.
		var all map[string]json.RawMessage
		if token.Claims(&all) == nil {
			out.Groups, out.GroupsKnown = groupsOf(all, p.GroupsClaim)
		}
	}
	return out, nil
}

func guid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		if dash := i == 8 || i == 13 || i == 18 || i == 23; dash != (r == '-') || !dash && !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}

// AppleKey is what the sealed secret of an Apple provider holds.
type AppleKey struct {
	Team string `json:"team_id"`
	Key  string `json:"key_id"`
	PEM  string `json:"private_key"`
}

// ParseAppleKey reads the secret of an Apple provider.
func ParseAppleKey(secret string) (AppleKey, error) {
	var k AppleKey
	if json.Unmarshal([]byte(secret), &k) != nil || k.Team == "" || k.Key == "" {
		return AppleKey{}, ErrRefused
	}
	if _, err := jwt.ParseECPrivateKeyFromPEM([]byte(k.PEM)); err != nil {
		return AppleKey{}, ErrRefused
	}
	return k, nil
}

// appleSecret makes the client secret that Apple takes: a token the customer's key signs.
func (f *Flow) appleSecret(p Provider) (string, error) {
	k, err := ParseAppleKey(p.Secret)
	if err != nil {
		return "", err
	}
	key, err := jwt.ParseECPrivateKeyFromPEM([]byte(k.PEM))
	if err != nil {
		return "", err
	}
	now := f.Clock.Now()
	t := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": k.Team, "sub": p.ClientID,
		"aud": Issuers[Apple], "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
	t.Header["kid"] = k.Key
	return t.SignedString(key)
}

// github has no identity token: the person is read from its API.
func (f *Flow) github(ctx context.Context, p Provider, a Answer) (Person, error) {
	got, err := f.trade(ctx, f.GitHubURL+"/login/oauth/access_token", p.ClientID, p.Secret, a, true)
	if err != nil {
		return Person{}, err
	}
	if got.Access == "" {
		return Person{}, ErrRefused
	}
	var user struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
	}
	if err := f.get(ctx, f.GitHubAPI+"/user", got.Access, &user); err != nil {
		return Person{}, err
	}
	var addresses []struct {
		Email             string `json:"email"`
		Primary, Verified bool
	}
	if err := f.get(ctx, f.GitHubAPI+"/user/emails", got.Access, &addresses); err != nil {
		return Person{}, err
	}
	if user.ID <= 0 {
		return Person{}, ErrRefused
	}
	out := Person{Subject: strconv.FormatInt(user.ID, 10), Name: user.Name}
	if out.Name == "" {
		out.Name = user.Login
	}
	for _, e := range addresses {
		if e.Primary {
			out.Email, out.Verified = e.Email, e.Verified
		}
	}
	return out, nil
}

// Test fetches the discovery document and the keys afresh.
func (f *Flow) Test(ctx context.Context, p Provider) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if p.Kind == GitHub {
		var meta map[string]any
		return f.get(ctx, f.GitHubAPI+"/meta", "", &meta)
	}
	f.mu.Lock()
	delete(f.known, p.Kind+" "+p.Issuer)
	f.mu.Unlock()
	d, err := f.discover(ctx, p)
	if err != nil {
		return err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := f.get(ctx, d.Keys, "", &set); err != nil || len(set.Keys) == 0 {
		return ErrUnavailable
	}
	return nil
}
