// Package jobs checks the signed statement with which an outside system, such as GitHub Actions, says who a job of it is.
package jobs

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"

	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/netguard"
)

// Why a statement is refused. The administrators read it at the registration, and whoever sent the statement does not.
const (
	WhyForm        = "form"        // no statement, or a signature that is neither RS256 nor ES256
	WhyIssuer      = "issuer"      // another issuer
	WhyAudience    = "audience"    // made for somebody else
	WhyTime        = "time"        // over, not good yet, or made more than ten minutes ago
	WhyClaim       = "claim"       // a registered claim is missing or has another value
	WhyUnreachable = "unreachable" // the keys of the issuer cannot be read
	WhyKey         = "key"         // the issuer publishes no such key
	WhySignature   = "signature"
	WhyUsed        = "used"
	WhySuspended   = "suspended" // the bot is
	WhyScope       = "scope"     // the bot holds none of the scopes any more
)

const (
	// oldest is how long after it was made a statement is taken.
	oldest = 10 * time.Minute
	// ahead is how far the clock of the issuer may be before ours.
	ahead = time.Minute
	// patience is the longest that a request waits for an issuer.
	patience = 5 * time.Second
	// keptFor is how long the keys of an issuer are good without being read again.
	keptFor = time.Hour
	// again is the least time between two readings for a key that is not there, and afterFailure the one after a reading that failed.
	again        = time.Minute
	afterFailure = 10 * time.Second
	mostBytes    = 16 << 10
	mostKeys     = 100
)

var algorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}

// GitHub is the issuer of the statements of GitHub Actions. That of an enterprise has a path behind it.
const (
	GitHub = "https://token.actions.githubusercontent.com"
	GitLab = "https://gitlab.com"
)

// own are the claims that are checked for every statement, so they say nothing of a job.
var own = []string{"iss", "aud", "exp", "nbf", "iat", "jti"}

// Lacking names the claim that a registration must have and has not. An issuer that serves everybody signs statements for everybody, so
// without a claim that names whose job it is anybody could work as the bot. A name can be given to somebody else later, and the numeric
// ids cannot.
func Lacking(issuer string, claims map[string]string) string {
	need := func(names ...string) string {
		for _, name := range names {
			if claims[name] == "" {
				return name
			}
		}
		return ""
	}
	for name := range claims {
		if slices.Contains(own, name) {
			return name
		}
	}
	switch issuer = strings.TrimRight(issuer, "/"); {
	case len(claims) == 0:
		return "claims"
	case issuer == GitHub || strings.HasPrefix(issuer, GitHub+"/"):
		if missing := need("repository_owner_id", "repository_id"); missing != "" {
			return missing
		}
		if claims["ref"] == "" && claims["environment"] == "" {
			return "ref"
		}
	case issuer == GitLab:
		return need("project_id")
	}
	return ""
}

// ValidIssuer tells whether an address can be that of an issuer.
func ValidIssuer(address string) bool {
	u, err := url.Parse(address)
	return err == nil && len(address) <= 500 && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery &&
		!strings.Contains(address, "#")
}

// Issuers reads the keys of issuers and keeps them for an hour. One that does not answer holds up only the requests that need it.
type Issuers struct {
	Public, Private *http.Client
	Clock           clock.Clock

	mu    sync.Mutex
	known map[string]*issuer
}

type issuer struct {
	turn chan struct{} // whoever holds it reads the keys

	mu     sync.Mutex
	keys   []jose.JSONWebKey
	read   time.Time
	tried  time.Time
	failed bool
}

// New makes the one of a running installation. Every request goes through netguard, follows no redirect and reads no more than a bound.
func New(c clock.Clock) *Issuers {
	client := func(private bool) *http.Client {
		out := netguard.Client(private)
		out.Transport = sso.Bounded(out.Transport)
		return out
	}
	return &Issuers{Public: client(false), Private: client(true), Clock: c}
}

// Job is what a good statement says.
type Job struct {
	// Once stands for the statement where it is remembered that it came, for Life.
	Once string
	Life time.Duration
}

// Check judges a statement for a registration. why is empty when it is good. What costs nothing is checked first, so that a statement for
// somebody else makes no request to the issuer.
func (i *Issuers) Check(ctx context.Context, statement string, r store.Registration) (job Job, why string) {
	if len(statement) > mostBytes {
		return job, WhyForm
	}
	signed, err := jose.ParseSignedCompact(statement, algorithms)
	if err != nil || len(signed.Signatures) != 1 {
		return job, WhyForm
	}
	payload := signed.UnsafePayloadWithoutVerification()
	var (
		said   jwt.RegisteredClaims
		claims map[string]any
	)
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	if json.Unmarshal(payload, &said) != nil || d.Decode(&claims) != nil {
		return job, WhyForm
	}
	now := i.Clock.Now()
	switch {
	case said.Issuer != r.Issuer:
		return job, WhyIssuer
	case !slices.Contains(said.Audience, r.Audience):
		return job, WhyAudience
	case said.ExpiresAt == nil || !now.Before(said.ExpiresAt.Time), said.NotBefore != nil && said.NotBefore.After(now.Add(ahead)),
		said.IssuedAt == nil || said.IssuedAt.After(now.Add(ahead)) || said.IssuedAt.Before(now.Add(-oldest)):
		return job, WhyTime
	}
	for name, want := range r.Claims {
		if got, ok := text(claims[name]); !ok || got != want {
			return job, WhyClaim
		}
	}
	header := signed.Signatures[0].Protected
	keys, why := i.keys(ctx, r, header.KeyID, header.Algorithm)
	if why != "" {
		return job, why
	}
	if !slices.ContainsFunc(keys, func(k jose.JSONWebKey) bool { _, err := signed.Verify(k.Key); return err == nil }) {
		return job, WhySignature
	}
	// Without an id the signed text stands for the statement, and not the signature, which somebody else can write in another way.
	id := said.ID
	if id == "" {
		id = statement[:strings.LastIndexByte(statement, '.')]
	}
	sum := sha256.Sum256([]byte(r.ID + "\x00" + said.Issuer + "\x00" + id))
	return Job{Once: hex.EncodeToString(sum[:16]), Life: said.IssuedAt.Add(oldest + ahead).Sub(now)}, ""
}

// text is the value of a claim as a registration writes it. A list or an object is none.
func text(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case bool:
		if v {
			return "true", true
		}
		return "false", true
	}
	return "", false
}

func (i *Issuers) of(r store.Registration) (*issuer, *http.Client) {
	client, key := i.Public, r.Issuer
	if r.Private {
		client, key = i.Private, "private "+key
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.known == nil {
		i.known = map[string]*issuer{}
	}
	if i.known[key] == nil {
		i.known[key] = &issuer{turn: make(chan struct{}, 1)}
	}
	return i.known[key], client
}

// keys gives the keys of the issuer that may have signed.
func (i *Issuers) keys(ctx context.Context, r store.Registration, id, algorithm string) ([]jose.JSONWebKey, string) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	of, client := i.of(r)
	if found, why, done := of.look(i.Clock.Now(), id, algorithm); done {
		return found, why
	}
	select {
	case of.turn <- struct{}{}:
		defer func() { <-of.turn }()
	case <-ctx.Done():
		return nil, WhyUnreachable
	}
	// Somebody may have read them while this one waited.
	if found, why, done := of.look(i.Clock.Now(), id, algorithm); done {
		return found, why
	}
	keys, err := read(ctx, client, r.Issuer)
	of.mu.Lock()
	of.tried, of.failed = i.Clock.Now(), err != nil
	if err == nil {
		of.keys, of.read = keys, of.tried
	}
	of.mu.Unlock()
	if err != nil {
		return nil, WhyUnreachable
	}
	if found := fitting(keys, id, algorithm); len(found) > 0 {
		return found, ""
	}
	return nil, WhyKey
}

// look answers from what is kept. done is false when the keys have to be read.
func (of *issuer) look(now time.Time, id, algorithm string) (found []jose.JSONWebKey, why string, done bool) {
	of.mu.Lock()
	defer of.mu.Unlock()
	fresh := !of.read.IsZero() && now.Sub(of.read) < keptFor
	if found = fitting(of.keys, id, algorithm); fresh && len(found) > 0 {
		return found, "", true
	}
	switch since := now.Sub(of.tried); {
	case of.failed && since < afterFailure:
		return nil, WhyUnreachable, true
	case fresh && !of.failed && since < again:
		return nil, WhyKey, true
	}
	return nil, "", false
}

// fitting are the keys with the id that can make such a signature. A statement without an id is tried with each.
func fitting(keys []jose.JSONWebKey, id, algorithm string) (out []jose.JSONWebKey) {
	for _, k := range keys {
		if id != "" && k.KeyID != id || k.Use != "" && k.Use != "sig" || k.Algorithm != "" && k.Algorithm != algorithm {
			continue
		}
		switch public := k.Key.(type) {
		case *rsa.PublicKey:
			if algorithm == string(jose.RS256) && public.N.BitLen() >= 2048 {
				out = append(out, k)
			}
		case *ecdsa.PublicKey:
			if algorithm == string(jose.ES256) && public.Curve == elliptic.P256() {
				out = append(out, k)
			}
		}
	}
	return out
}

var errIssuer = errors.New("jobs: the issuer does not answer as one")

// read reads the keys of an issuer by its discovery document.
func read(ctx context.Context, client *http.Client, address string) ([]jose.JSONWebKey, error) {
	var found struct {
		Issuer string `json:"issuer"`
		Keys   string `json:"jwks_uri"`
	}
	if err := get(ctx, client, strings.TrimRight(address, "/")+"/.well-known/openid-configuration", &found); err != nil {
		return nil, err
	}
	if u, err := url.Parse(found.Keys); found.Issuer != address || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errIssuer
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := get(ctx, client, found.Keys, &set); err != nil {
		return nil, err
	}
	var out []jose.JSONWebKey
	for _, raw := range set.Keys[:min(len(set.Keys), mostKeys)] {
		// A key of a kind that is not known here takes nothing from the others.
		var k jose.JSONWebKey
		if k.UnmarshalJSON(raw) == nil && k.Valid() && k.IsPublic() {
			out = append(out, k)
		}
	}
	return out, nil
}

func get(ctx context.Context, client *http.Client, address string, v any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	r.Header.Set("Accept", "application/json")
	w, err := client.Do(r)
	if err != nil {
		return err
	}
	defer func() { _ = w.Body.Close() }()
	if w.StatusCode != http.StatusOK {
		return errIssuer
	}
	return json.NewDecoder(w.Body).Decode(v)
}
