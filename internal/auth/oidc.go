package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"github.com/golang-jwt/jwt/v5"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/credential"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/logx"
)

const (
	tokenPath     = "/heimdall/token"
	authorizePath = "/heimdall/authorize"
	userinfoPath  = "/heimdall/userinfo"
	revokePath    = "/heimdall/revoke"
	logoutPath    = "/heimdall/logout"
	maxForm       = 8 << 10
)

func (h *Handlers) jwks(w http.ResponseWriter, _ *http.Request) error {
	keys, err := h.Keys.PublicKeys()
	if err != nil {
		// An empty set would be kept by every service that reads it.
		return errs.New("store_unavailable")
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	return httpx.JSON(w, http.StatusOK, map[string]any{"keys": keys})
}

type basicKey struct{}

type basic struct{ id, secret string }

// Wrap prepares a request for the routes of OpenID Connect before the router sees it. The shared check of
// credentials refuses every Authorization header but Bearer, so a client's HTTP Basic is taken off and handed
// on. No answer of these routes may be kept, not even a refusal made before the handler.
func Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath, revokePath, userinfoPath, authorizePath, logoutPath:
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		if r.URL.Path == userinfoPath {
			w.Header().Set("WWW-Authenticate", "Bearer") // taken back by an answer that succeeds
		}
		if r.URL.Path == revokePath || r.URL.Path == logoutPath {
			// A sign-out that has arrived is finished, also when the page that sent it is left. This covers the
			// checks before the handler too.
			ctx, cancel := sess.Finish(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
		}
		if r.Method == http.MethodPost && (r.URL.Path == tokenPath || r.URL.Path == revokePath) {
			if values := r.Header.Values("Authorization"); len(values) == 1 {
				if user, secret, ok := r.BasicAuth(); ok {
					// RFC 6749 section 2.3.1: both are form-encoded before they are joined.
					id, errID := url.QueryUnescape(user)
					pass, errPass := url.QueryUnescape(secret)
					if errID != nil || errPass != nil {
						id, pass = "", ""
					}
					r = r.Clone(context.WithValue(r.Context(), basicKey{}, basic{id, pass}))
					r.Header.Del("Authorization")
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// oauth answers in the form of RFC 6749, which these routes use and no other.
func oauth(w http.ResponseWriter, status int, code, description string) error {
	return httpx.JSON(w, status, map[string]string{"error": code, "error_description": description})
}

func badRequest(w http.ResponseWriter, description string) error {
	return oauth(w, http.StatusBadRequest, "invalid_request", description)
}

// failed answers in the form of RFC 6749. A caller who has left is no fault of the service: httpx says so.
func failed(w http.ResponseWriter, r *http.Request, err error) error {
	if errors.Is(err, context.Canceled) && errors.Is(r.Context().Err(), context.Canceled) {
		return err
	}
	var e *errs.Error
	if !errors.As(err, &e) {
		logx.Event(r.Context(), "handler.failed", logx.ErrorKind("unexpected"))
		e = errs.New("internal_error")
	}
	status := e.Status
	// The standard says 400, and standard libraries read it (RFC 6749 section 5.2). Elsewhere the code keeps 401.
	if e.Code == "invalid_grant" && r.URL.Path == tokenPath {
		status = http.StatusBadRequest
	}
	return oauth(w, status, e.Code, e.Message)
}

// discovery is GET /heimdall/.well-known/openid-configuration.
func (h *Handlers) discovery(w http.ResponseWriter, _ *http.Request) error {
	at := func(path string) string { return strings.TrimRight(h.BaseURL, "/") + path }
	w.Header().Set("Cache-Control", "public, max-age=300")
	return httpx.JSON(w, http.StatusOK, map[string]any{
		"issuer": h.issuer(), "authorization_endpoint": at(authorizePath), "token_endpoint": at(tokenPath),
		"userinfo_endpoint": at(userinfoPath), "revocation_endpoint": at(revokePath), "end_session_endpoint": at(logoutPath),
		"jwks_uri": at("/heimdall/.well-known/jwks.json"), "response_types_supported": []string{"code"},
		"grant_types_supported": []string{"authorization_code", "refresh_token", "client_credentials"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"}, "code_challenge_methods_supported": []string{"S256"},
		"scopes_supported":                      domain.ClientScopes(),
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic", "client_secret_post"},
	})
}

func (h *Handlers) issuer() string { return strings.TrimRight(h.BaseURL, "/") + "/heimdall" }

// readForm reads the form of a client's request. When it is refused, the answer has been written.
func readForm(w http.ResponseWriter, r *http.Request) (url.Values, bool, error) {
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/x-www-form-urlencoded" {
		return nil, false, badRequest(w, "The body must be application/x-www-form-urlencoded.")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxForm+1))
	if err != nil || len(body) > maxForm {
		return nil, false, badRequest(w, "The body cannot be read or is too large.")
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, false, badRequest(w, "The body is not a form.")
	}
	if repeated(form) {
		return nil, false, badRequest(w, "A parameter is given more than once.")
	}
	return form, true, nil
}

func repeated(v url.Values) bool {
	for _, values := range v {
		if len(values) > 1 {
			return true
		}
	}
	return false
}

// claimed is who a request says its client is. A client that identifies itself in two ways is not ok.
func claimed(r *http.Request, form url.Values) (who basic, withBasic, ok bool) {
	who = basic{form.Get("client_id"), form.Get("client_secret")}
	sent, withBasic := r.Context().Value(basicKey{}).(basic)
	if !withBasic {
		return who, false, true
	}
	if form.Has("client_secret") || (who.id != "" && who.id != sent.id) {
		return who, true, false
	}
	return sent, true, true
}

// proven says whether the request comes from the client it names. A confidential client proves its secret. A
// public one has none, and one that presents a secret is not it.
func (h *Handlers) proven(ctx context.Context, who basic) (bool, error) {
	client, found, err := h.Clients.Client(ctx, who.id)
	if err != nil || !found {
		return false, err
	}
	if client.Confidential {
		return proves(who.secret, client.SecretHash), nil
	}
	return who.secret == "", nil
}

// token is POST /heimdall/token.
func (h *Handlers) token(w http.ResponseWriter, r *http.Request) error {
	form, ok, err := readForm(w, r)
	if !ok {
		return err
	}
	grant := form.Get("grant_type")
	if grant == "client_credentials" {
		return h.botToken(w, r, form)
	}
	var needed []string
	switch grant {
	case "":
		return badRequest(w, "grant_type is missing.")
	case "refresh_token":
		needed = []string{"refresh_token"}
	case "authorization_code":
		needed = []string{"code", "redirect_uri", "code_verifier"}
	default:
		return oauth(w, http.StatusBadRequest, "unsupported_grant_type", "This grant is not supported.")
	}
	who, withBasic, ok := claimed(r, form)
	if !ok {
		return badRequest(w, "The client identifies itself in two ways.")
	}
	if who.id == "" || slices.ContainsFunc(needed, func(name string) bool { return form.Get(name) == "" }) {
		return badRequest(w, "client_id and "+strings.Join(needed, ", ")+" are needed.")
	}
	if grant == "authorization_code" && !verifierForm.MatchString(form.Get("code_verifier")) {
		return badRequest(w, "code_verifier is not one.")
	}
	proven, err := h.proven(r.Context(), who)
	if err != nil {
		return failed(w, r, err)
	}
	if !proven {
		if withBasic {
			w.Header().Set("WWW-Authenticate", `Basic realm="heimdall"`)
		}
		return oauth(w, http.StatusUnauthorized, "invalid_client", "The client is unknown or its secret is wrong.")
	}
	// resource of RFC 8707: a token for one product alone, at a renewal, for a client that may ask for it. It is decided
	// before the refresh token is taken, so a refusal leaves the token to be used again.
	audience := ""
	if resource, asked := form["resource"]; asked {
		client, found, err := h.client(r.Context(), who.id)
		if err != nil {
			return failed(w, r, err)
		}
		name, known := domain.AudienceOf(resource[0], h.BaseURL)
		if grant != "refresh_token" || !found || !known || !slices.Contains(client.Audiences, name) {
			return oauth(w, http.StatusBadRequest, "invalid_target", "No token is made for this resource.")
		}
		audience = name
	}
	if grant == "authorization_code" {
		return h.exchange(w, r, who.id, form)
	}
	tokens, err := h.Sessions.RenewFor(r.Context(), form.Get("refresh_token"), who.id, audience, strings.Fields(form.Get("scope"))...)
	if errors.Is(err, sess.ErrScope) {
		return oauth(w, http.StatusBadRequest, "invalid_scope", "A renewal asks for no more than was granted.")
	}
	if err != nil {
		return failed(w, r, err)
	}
	return httpx.JSON(w, http.StatusOK, tokenBody(tokens))
}

// RFC 7636 section 4.1.
var verifierForm = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// exchange is the grant authorization_code of a client that has been proven. The code is taken before it is
// judged, so it works once whatever the judgement. A code that comes again ends the session its first use
// opened (RFC 6749 section 4.1.2).
func (h *Handlers) exchange(w http.ResponseWriter, r *http.Request, client string, form url.Values) error {
	ctx := r.Context()
	// The session of a code used twice is ended even if this caller goes away.
	ending, cancel := sess.Finish(ctx)
	defer cancel()
	code, again, err := h.Links.TakeCode(ending, form.Get("code"))
	if again != "" {
		if err := h.Sessions.Revoke(ending, again); err != nil {
			return failed(w, r, err)
		}
	}
	if err != nil {
		return failed(w, r, err)
	}
	sum := sha256.Sum256([]byte(form.Get("code_verifier")))
	if code.Client != client || !same(code.RedirectURI, form.Get("redirect_uri")) ||
		!same(code.Challenge, base64.RawURLEncoding.EncodeToString(sum[:])) {
		return failed(w, r, errs.New("invalid_grant"))
	}
	tokens, info, err := h.Sessions.Issue(ctx, code.Session, client)
	if err != nil {
		return failed(w, r, err)
	}
	out := tokenBody(tokens)
	if slices.Contains(info.Scopes, "openid") {
		if out["id_token"], err = h.identity(ctx, client, code.Nonce, info, tokens.ExpiresIn); err != nil {
			return failed(w, r, err)
		}
	}
	return httpx.JSON(w, http.StatusOK, out)
}

// identity makes the identity token. Its audience is the client alone, so that no
// service takes it for an access token.
func (h *Handlers) identity(ctx context.Context, client, nonce string, info sess.Info, seconds int64) (string, error) {
	u, found, err := h.Users.User(ctx, info.User)
	if err != nil {
		return "", err
	}
	if !found || u.Status != domain.StatusActive {
		return "", errs.New("invalid_grant")
	}
	now := h.Clock.Now().Unix()
	claims := jwt.MapClaims{"iss": h.issuer(), "sub": u.ID, "aud": client, "iat": now, "exp": now + seconds,
		"amr": info.AMR}
	if !info.Proven.IsZero() {
		claims["auth_time"] = info.Proven.Unix()
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	scoped(claims, u, info.Scopes)
	if err := h.role(ctx, claims, u.ID, info.Scopes); err != nil {
		return "", err
	}
	return h.Sessions.Signer.Sign(claims)
}

// role adds the role the user holds now, which openid gives to every client.
func (h *Handlers) role(ctx context.Context, claims map[string]any, user string, scopes []string) error {
	if !slices.Contains(scopes, "openid") {
		return nil
	}
	account, found, err := h.Sessions.Users.Account(ctx, user)
	if err != nil || !found || account.Role == "" {
		return err
	}
	claims["role"] = account.Role
	return nil
}

// scoped adds what the scopes allow to be told of a user.
func scoped(claims map[string]any, u domain.User, scopes []string) {
	if slices.Contains(scopes, "email") {
		claims["email"], claims["email_verified"] = u.Email, u.Verified
	}
	if slices.Contains(scopes, "profile") {
		claims["name"] = u.DisplayName
	}
}

// userinfo is GET /heimdall/userinfo.
func (h *Handlers) userinfo(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	caller := credential.From(ctx)
	info, found, err := h.Sessions.Session(ctx, caller.Session)
	if err != nil {
		return failed(w, r, err)
	}
	var u domain.User
	if found && info.User == caller.User {
		if u, found, err = h.Users.User(ctx, caller.User); err != nil {
			return failed(w, r, err)
		}
	} else {
		found = false
	}
	if !found || u.Status != domain.StatusActive {
		return failed(w, r, errs.New("invalid_token"))
	}
	out := map[string]any{"sub": u.ID}
	if err := h.role(ctx, out, u.ID, info.Scopes); err != nil {
		return failed(w, r, err)
	}
	scoped(out, u, info.Scopes)
	w.Header().Del("WWW-Authenticate")
	return httpx.JSON(w, http.StatusOK, out)
}

// revoke is POST /heimdall/revoke. It answers 200 whatever the token is, and ends a session only for the client
// that holds it.
func (h *Handlers) revoke(w http.ResponseWriter, r *http.Request) error {
	form, ok, err := readForm(w, r)
	if !ok {
		return err
	}
	who, _, ok := claimed(r, form)
	if !ok {
		return badRequest(w, "The client identifies itself in two ways.")
	}
	token := form.Get("token")
	if who.id == "" || token == "" {
		return badRequest(w, "client_id and token are needed.")
	}
	proven, err := h.proven(r.Context(), who)
	if err != nil {
		return failed(w, r, err)
	}
	if proven {
		if err := h.Sessions.RevokeToken(r.Context(), token, who.id); err != nil {
			return failed(w, r, err)
		}
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

func tokenBody(t sess.Tokens) map[string]any {
	return map[string]any{
		"access_token": t.Access, "token_type": "Bearer", "expires_in": t.ExpiresIn,
		"refresh_token": t.Refresh, "scope": strings.Join(t.Scopes, " "),
	}
}

func proves(secret, hash string) bool {
	sum := sha256.Sum256([]byte(secret))
	return secret != "" && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(hash)) == 1
}
