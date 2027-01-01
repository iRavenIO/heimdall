package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/logx"
)

const (
	// The cookies of a browser: the sign-in it holds, and what binds a transaction to it.
	ssoCookie = "__Host-odin_sso"
	txnCookie = "__Host-odin_txn"

	maxQuery = 8 << 10
	maxValue = 2048 // of state and of nonce, which are kept and sent back
)

func cookie(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// setCookie writes a cookie of this host alone. A maxAge of 0 ends with the browser; less than 0 removes it.
func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// thirtyTwo says whether s is 32 bytes as base64url, the form of our random values and of a S256 challenge.
func thirtyTwo(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

// client reads a client. The addresses of the first-party pages come from the base address and are not kept in
// their rows.
func (h *Handlers) client(ctx context.Context, id string) (domain.Client, bool, error) {
	c, found, err := h.Clients.Client(ctx, id)
	if err != nil || !found {
		return c, found, err
	}
	if id == domain.ClientConsole || id == domain.ClientPortal {
		c.RedirectURIs, c.LogoutURIs = domain.FirstPartyAddresses(id, h.BaseURL)
	}
	c.Audiences = domain.ClientAudiences(id)
	return c, true, nil
}

// secondsOf reads max_age: digits only, and no more than nine of them.
func secondsOf(text string) (time.Duration, bool) {
	if text == "" || len(text) > 9 || strings.ContainsFunc(text, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, false
	}
	n, err := strconv.Atoi(text)
	return time.Duration(n) * time.Second, err == nil
}

// withQuery adds parameters to an address without rewriting what it has.
func withQuery(address string, q url.Values) string {
	if len(q) == 0 {
		return address
	}
	join := "?"
	if strings.Contains(address, "?") {
		join = "&"
	}
	return address + join + q.Encode()
}

// back is the redirect that tells a client of a failure.
func back(redirect, code, state string) string {
	q := url.Values{"error": {code}}
	if state != "" {
		q.Set("state", state)
	}
	return withQuery(redirect, q)
}

// refusalPage is shown when there is no address to send the browser to. It holds nothing the caller wrote.
const refusalPage = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Request refused</title>
<h1>This request cannot be served</h1>
<p>Return to the application you came from and try again.</p>
</html>
`

func refusal(w http.ResponseWriter, status int) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, err := io.WriteString(w, refusalPage)
	return err
}

func broken(w http.ResponseWriter, r *http.Request, err error) error {
	var e *errs.Error
	if !errors.As(err, &e) {
		logx.Event(r.Context(), "handler.failed", logx.ErrorKind("unexpected"))
		e = errs.New("internal_error")
	}
	return refusal(w, e.Status)
}

func redirect(w http.ResponseWriter, to string) error {
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusFound)
	return nil
}

// authorize is GET /heimdall/authorize. Until the client and its address are known to be registered, a fault
// is answered with a page; after that, at the client's address.
func (h *Handlers) authorize(w http.ResponseWriter, r *http.Request) error {
	if len(r.URL.RawQuery) > maxQuery {
		return refusal(w, http.StatusBadRequest)
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["client_id"]) != 1 || len(q["redirect_uri"]) != 1 {
		return refusal(w, http.StatusBadRequest)
	}
	ctx := r.Context()
	id, to := q.Get("client_id"), q.Get("redirect_uri")
	client, found, err := h.client(ctx, id)
	if err != nil {
		return broken(w, r, err)
	}
	if !found || !domain.RedirectAllowed(client.RedirectURIs, to) {
		return refusal(w, http.StatusBadRequest)
	}

	state := ""
	if values := q["state"]; len(values) == 1 && len(values[0]) <= maxValue && utf8.ValidString(values[0]) {
		state = values[0]
	}
	nonce, challenge := q.Get("nonce"), q.Get("code_challenge")
	scopes, prompts := strings.Fields(q.Get("scope")), strings.Fields(q.Get("prompt"))
	none := slices.Contains(prompts, "none")
	if repeated(q) || q.Get("state") != state || len(nonce) > maxValue || !utf8.ValidString(nonce) ||
		q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || !thirtyTwo(challenge) ||
		!slices.Contains(scopes, "openid") || (none && len(prompts) > 1) {
		return redirect(w, back(to, "invalid_request", state))
	}
	// max_age of OpenID Connect: a sign-in that is older than so many seconds is made again.
	oldest, limited := time.Duration(0), false
	if values, asked := q["max_age"]; asked {
		seconds, ok := secondsOf(values[0])
		if !ok {
			return redirect(w, back(to, "invalid_request", state))
		}
		oldest, limited = seconds, true
	}

	// A caller with no credentials makes transactions here, so it is held to the throttle of sign-in starts.
	ok, retry, err := h.Limits.SignInStart(ctx, httpx.ClientAddress(r, h.Proxies))
	if err != nil {
		return broken(w, r, err)
	}
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(retry.Seconds()))))
		return refusal(w, http.StatusTooManyRequests)
	}

	browser := cookie(r, txnCookie)
	if !thirtyTwo(browser) {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw) // never fails
		browser = base64.RawURLEncoding.EncodeToString(raw)
	}
	// A scope that the client does not have is refused; a name that is no scope of the platform is left out.
	may := client.Allowed()
	if slices.ContainsFunc(scopes, func(s string) bool { return domain.KnownScope(s) && !slices.Contains(may, s) }) {
		return redirect(w, back(to, "invalid_scope", state))
	}
	asked := slices.DeleteFunc(domain.ClientScopes(), func(s string) bool { return !slices.Contains(scopes, s) })
	t, err := h.Txns.Start(ctx, id, txn.ModeOIDC, &txn.OIDC{RedirectURI: to, Scopes: asked, State: state, Nonce: nonce,
		Challenge: challenge, Browser: txn.Hash(browser)}, "")
	if err != nil {
		return broken(w, r, err)
	}

	if !slices.Contains(prompts, "login") {
		held, found, err := h.Sessions.Browser(ctx, cookie(r, ssoCookie))
		if err != nil {
			return broken(w, r, err)
		}
		if found && slices.Contains(held.AMR, "pwd") {
			// A copy of an older release lets a given password in. Who comes back with that has to give it again.
			given, err := h.Users.PasswordGiven(ctx, held.User)
			if err != nil {
				return broken(w, r, err)
			}
			found = !given
		}
		if found && limited {
			// A time that is not known is too old: the person proves again who they are.
			at := held.ProvenAt()
			found = !at.IsZero() && h.Clock.Now().Sub(at) <= oldest
		}
		if found {
			moved, err := h.Txns.PassedElsewhere(ctx, t.ID, held.User, time.UnixMilli(held.AuthTime), held.Proven, held.AMR...)
			switch {
			case err == nil:
				t = moved
			case !errs.Is(err, "invalid_credentials"):
				return broken(w, r, err)
			}
		}
	}

	if none {
		// No page is shown: either everything is done already, or the client is told that it is not.
		if t.State != txn.Ready {
			return redirect(w, back(to, "login_required", state))
		}
		done, err := h.complete(w, r, t)
		if errs.Is(err, "invalid_credentials") {
			return redirect(w, back(to, "login_required", state))
		}
		if err != nil {
			return broken(w, r, err)
		}
		return redirect(w, done)
	}
	setCookie(w, txnCookie, browser, 0)
	// The application showed the providers itself. A person who is signed in here already is not asked again.
	if provider := q.Get("provider"); provider != "" && t.State == txn.FirstFactor {
		err := h.sendToProvider(w, r, t, provider)
		switch {
		case errs.Is(err, "not_found"):
			return redirect(w, back(to, "provider_not_enabled", state))
		case errs.Is(err, "provider_unavailable"):
			return redirect(w, back(to, "provider_unavailable", state))
		case err != nil:
			return broken(w, r, err)
		}
		return nil
	}
	return redirect(w, h.link("/signin", url.Values{"txn": {t.ID}}))
}

// complete finishes a ready transaction of mode oidc: a session with
// no token yet, a code for it, and the browser's sign-in. It returns where the browser goes.
func (h *Handlers) complete(w http.ResponseWriter, r *http.Request, t txn.Transaction) (string, error) {
	ctx := r.Context()
	t, err := h.Txns.Finish(ctx, t.ID)
	if err != nil {
		return "", err
	}
	// No code and no sign-in of the browser for one the client does not admit.
	admitted, err := h.admits(ctx, t.User, t.Client)
	if err != nil {
		return "", err
	}
	if !admitted {
		return back(t.OIDC.RedirectURI, "access_denied", t.OIDC.State), nil
	}
	at := time.UnixMilli(t.AuthTime)
	session, err := h.Sessions.Open(ctx, sess.New{User: t.User, Client: t.Client, AMR: t.AMR,
		AuthTime: at, Proven: t.Proven, UA: family(r.UserAgent()), Scopes: t.OIDC.Scopes})
	if err != nil {
		return "", err
	}
	code, err := h.Links.NewCode(ctx, txn.Code{Session: session, Client: t.Client, RedirectURI: t.OIDC.RedirectURI,
		Challenge: t.OIDC.Challenge, Nonce: t.OIDC.Nonce, Scopes: t.OIDC.Scopes})
	if err != nil {
		return "", err
	}
	browser, life, err := h.Sessions.SetBrowser(ctx, cookie(r, ssoCookie), t.User, t.AMR, at, t.Proven)
	if err != nil {
		return "", err
	}
	if life > 0 {
		setCookie(w, ssoCookie, browser, int(life.Seconds()))
	}
	q := url.Values{"code": {code}}
	if t.OIDC.State != "" {
		q.Set("state", t.OIDC.State)
	}
	return withQuery(t.OIDC.RedirectURI, q), nil
}

// logout is GET /heimdall/logout. The browser leaves for an address the client registered, and for no other.
func (h *Handlers) logout(w http.ResponseWriter, r *http.Request) error {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || repeated(q) || len(r.URL.RawQuery) > maxQuery {
		return refusal(w, http.StatusBadRequest)
	}
	ctx := r.Context()
	if err := h.Sessions.EndBrowser(ctx, cookie(r, ssoCookie)); err != nil {
		return broken(w, r, err)
	}
	setCookie(w, ssoCookie, "", -1)
	to := strings.TrimRight(h.BaseURL, "/") + "/signed-out"
	client, found, err := h.client(ctx, q.Get("client_id"))
	if err != nil {
		return broken(w, r, err)
	}
	if asked := q.Get("post_logout_redirect_uri"); found && domain.RedirectAllowed(client.LogoutURIs, asked) {
		extra := url.Values{}
		if state := q.Get("state"); state != "" {
			extra.Set("state", state)
		}
		to = withQuery(asked, extra)
	}
	return redirect(w, to)
}
