// Package ssotest is a fake outside provider, for tests. Its fields let a test answer wrongly.
package ssotest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// Issuer is a provider on a test server. Set the fields before the call that should see them.
type Issuer struct {
	URL    string
	Server *httptest.Server
	Client string
	Secret string

	mu sync.Mutex
	// Claims replace or add claims of the identity token; a nil value removes one.
	Claims map[string]any
	// Sign, when set, makes the identity token instead of the issuer's key.
	Sign func(jwt.MapClaims) string
	// Down answers every request with 503. Named is the issuer the discovery document claims. Redirect, when
	// set, is where the discovery document is.
	Down            bool
	Named, Redirect string
	SendsIss        bool
	// GitHubEmails is what /user/emails answers.
	GitHubEmails []map[string]any

	// SentSecret is the client secret of the last trade.
	SentSecret string

	key   *ecdsa.PrivateKey
	kid   int
	codes map[string]url.Values
	Now   func() time.Time
}

// New starts an issuer.
func New(t testing.TB, now func() time.Time) *Issuer {
	t.Helper()
	i := &Issuer{Client: "client-at-the-provider", Secret: "the-secret-of-the-client", codes: map[string]url.Values{}, Now: now}
	i.Rotate(t)
	i.Server = httptest.NewTLSServer(http.HandlerFunc(i.serve))
	i.URL = i.Server.URL
	t.Cleanup(i.Server.Close)
	return i
}

// Rotate gives the issuer a new key; the old one is gone.
func (i *Issuer) Rotate(t testing.TB) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	i.mu.Lock()
	defer i.mu.Unlock()
	i.key, i.kid = key, i.kid+1
}

// Statement signs claims with the key of the issuer, as an outside system does for a job of it.
func (i *Issuer) Statement(t testing.TB, claims jwt.MapClaims) string {
	t.Helper()
	i.mu.Lock()
	defer i.mu.Unlock()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = strconv.Itoa(i.kid)
	text, err := token.SignedString(i.key)
	require.NoError(t, err)
	return text
}

// Grant is the person signing in at the provider: it takes the address the browser was sent to and gives the
// code that comes back.
func (i *Issuer) Grant(t testing.TB, address string) (code, state string) {
	t.Helper()
	u, err := url.Parse(address)
	require.NoError(t, err)
	q := u.Query()
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	code = base64.RawURLEncoding.EncodeToString(raw)
	i.mu.Lock()
	defer i.mu.Unlock()
	i.codes[code] = q
	return code, q.Get("state")
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (i *Issuer) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.Down {
		answer(w, http.StatusServiceUnavailable, nil)
		return
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration", "/common/v2.0/.well-known/openid-configuration", "/elsewhere":
		if i.Redirect != "" && r.URL.Path != "/elsewhere" {
			http.Redirect(w, r, i.Redirect, http.StatusFound)
			return
		}
		named := i.Named
		if named == "" {
			named = i.URL
		}
		answer(w, 200, map[string]any{"issuer": named, "authorization_endpoint": i.URL + "/authorize",
			"token_endpoint": i.URL + "/token", "jwks_uri": i.URL + "/keys",
			"token_endpoint_auth_methods_supported":          []string{"client_secret_post"},
			"authorization_response_iss_parameter_supported": i.SendsIss})
	case "/keys":
		point, _ := i.key.PublicKey.Bytes()
		enc := base64.RawURLEncoding.EncodeToString
		answer(w, 200, map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256",
			"use": "sig", "kid": strconv.Itoa(i.kid), "x": enc(point[1:33]), "y": enc(point[33:])}}})
	case "/token", "/login/oauth/access_token":
		i.token(w, r)
	case "/user":
		answer(w, 200, map[string]any{"id": 4242, "login": "octo", "name": ""})
	case "/user/emails":
		answer(w, 200, i.GitHubEmails)
	case "/meta":
		answer(w, 200, map[string]any{})
	default:
		http.NotFound(w, r)
	}
}

// token trades a code once, and checks the secret, the redirect address and PKCE.
func (i *Issuer) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	asked, ok := i.codes[r.PostFormValue("code")]
	delete(i.codes, r.PostFormValue("code"))
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	secret := r.PostFormValue("client_secret")
	i.SentSecret = secret
	if !ok || r.PostFormValue("client_id") != i.Client || i.Secret != "" && secret != i.Secret ||
		r.PostFormValue("redirect_uri") != asked.Get("redirect_uri") ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != asked.Get("code_challenge") {
		answer(w, 400, map[string]any{"error": "invalid_grant"})
		return
	}
	claims := jwt.MapClaims{"iss": i.URL, "aud": i.Client, "sub": "subject-1", "nonce": asked.Get("nonce"),
		"iat": i.Now().Unix(), "exp": i.Now().Add(time.Minute).Unix()}
	for k, v := range i.Claims {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	var id string
	if i.Sign != nil {
		id = i.Sign(claims)
	} else {
		t := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		t.Header["kid"] = strconv.Itoa(i.kid)
		id, _ = t.SignedString(i.key)
	}
	answer(w, 200, map[string]any{"access_token": "at-of-the-provider", "id_token": id, "token_type": "Bearer"})
}
