package jobs

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/sso/ssotest"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/testkit"
)

func TestLacking(t *testing.T) {
	github := map[string]string{"repository_owner_id": "1", "repository_id": "2", "ref": "refs/heads/main"}
	without := func(name, and, value string) map[string]string {
		out := map[string]string{}
		for k, v := range github {
			if k != name {
				out[k] = v
			}
		}
		if and != "" {
			out[and] = value
		}
		return out
	}
	for name, c := range map[string]struct {
		issuer string
		claims map[string]string
		want   string
	}{
		"nothing":              {"https://k8s.test.invalid", nil, "claims"},
		"only the audience":    {"https://k8s.test.invalid", map[string]string{"aud": "x"}, "aud"},
		"a cluster":            {"https://k8s.test.invalid", map[string]string{"sub": "system:serviceaccount:a:b"}, ""},
		"github":               {GitHub, github, ""},
		"github, environment":  {GitHub, without("ref", "environment", "production"), ""},
		"github, no branch":    {GitHub, without("ref", "", ""), "ref"},
		"github, by name":      {GitHub, without("repository_id", "repository", "a/b"), "repository_id"},
		"github, no owner":     {GitHub + "/", without("repository_owner_id", "", ""), "repository_owner_id"},
		"github of a business": {GitHub + "/acme", without("repository_id", "", ""), "repository_id"},
		"gitlab":               {GitLab, map[string]string{"ref": "main"}, "project_id"},
		"gitlab, a project":    {GitLab, map[string]string{"project_id": "1"}, ""},
		"gitlab of one's own":  {"https://gitlab.test.invalid", map[string]string{"namespace_path": "a"}, ""},
	} {
		require.Equal(t, c.want, Lacking(c.issuer, c.claims), name)
	}
}

func TestValidIssuer(t *testing.T) {
	for address, want := range map[string]bool{GitHub: true, "https://a.test/b": true, "http://a.test": false, "https://": false, "https://a@b.test": false,
		"https://a.test?x": false, "https://a.test?": false, "https://a.test#": false, "a.test": false} {
		require.Equal(t, want, ValidIssuer(address), address)
	}
}

type world struct {
	t      *testing.T
	clock  *testkit.FakeClock
	issuer *ssotest.Issuer
	all    *Issuers
	reg    store.Registration
	asked  *atomic.Int64
}

type counted struct {
	next http.RoundTripper
	n    *atomic.Int64
}

func (c counted) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.next.RoundTrip(r)
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, clock: testkit.Clock(time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)), asked: &atomic.Int64{}}
	w.issuer = ssotest.New(t, w.clock.Now)
	client := w.issuer.Server.Client()
	client.Transport = counted{client.Transport, w.asked}
	w.all = &Issuers{Public: client, Clock: w.clock}
	w.reg = store.Registration{ID: "reg_1", Issuer: w.issuer.URL, Audience: "odin", Claims: map[string]string{"repository_id": "42", "ref": "refs/heads/main"}}
	return w
}

func (w *world) claims(change jwt.MapClaims) jwt.MapClaims {
	at := w.clock.Now()
	out := jwt.MapClaims{"iss": w.issuer.URL, "aud": "odin", "iat": at.Unix(), "nbf": at.Unix(), "exp": at.Add(5 * time.Minute).Unix(), "jti": "one",
		"sub": "x", "repository_id": "42", "repository": "acme/app", "ref": "refs/heads/main"}
	for k, v := range change {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

func (w *world) why(change jwt.MapClaims) string {
	w.t.Helper()
	_, why := w.all.Check(w.t.Context(), w.issuer.Statement(w.t, w.claims(change)), w.reg)
	return why
}

func TestCheck(t *testing.T) {
	w := newWorld(t)
	at := w.clock.Now()
	for name, c := range map[string]struct {
		change jwt.MapClaims
		why    string
	}{
		"good":                        {nil, ""},
		"renamed":                     {jwt.MapClaims{"repository": "acme/other-name"}, ""},
		"a number":                    {jwt.MapClaims{"repository_id": 42}, ""},
		"several audiences":           {jwt.MapClaims{"aud": []string{"other", "odin"}}, ""},
		"nine minutes old":            {jwt.MapClaims{"iat": at.Add(-9 * time.Minute).Unix()}, ""},
		"another with the old name":   {jwt.MapClaims{"repository_id": "43"}, WhyClaim},
		"another branch":              {jwt.MapClaims{"ref": "refs/heads/main2"}, WhyClaim},
		"no branch":                   {jwt.MapClaims{"ref": nil}, WhyClaim},
		"a list of branches":          {jwt.MapClaims{"ref": []string{"refs/heads/main"}}, WhyClaim},
		"another audience":            {jwt.MapClaims{"aud": "https://github.com/acme"}, WhyAudience},
		"no audience":                 {jwt.MapClaims{"aud": nil}, WhyAudience},
		"another issuer":              {jwt.MapClaims{"iss": w.issuer.URL + "/"}, WhyIssuer},
		"over":                        {jwt.MapClaims{"exp": at.Unix()}, WhyTime},
		"without an end":              {jwt.MapClaims{"exp": nil}, WhyTime},
		"eleven minutes old":          {jwt.MapClaims{"iat": at.Add(-11 * time.Minute).Unix()}, WhyTime},
		"without the time it is from": {jwt.MapClaims{"iat": nil}, WhyTime},
		"from tomorrow":               {jwt.MapClaims{"iat": at.Add(24 * time.Hour).Unix(), "exp": at.Add(25 * time.Hour).Unix()}, WhyTime},
		"not good yet":                {jwt.MapClaims{"nbf": at.Add(2 * time.Minute).Unix()}, WhyTime},
	} {
		require.Equal(t, c.why, w.why(c.change), name)
	}
	// All of it cost one reading: the discovery document and the keys.
	require.EqualValues(t, 2, w.asked.Load())
}

func TestCheck_Signatures(t *testing.T) {
	w := newWorld(t)
	good := w.issuer.Statement(t, w.claims(nil))
	part := strings.Split(good, ".")
	part[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(func() string { b, _ := json.Marshal(w.claims(nil)); return string(b) }(), `"jti":"one"`, `"jti":"two"`, 1)))
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, w.claims(nil)).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	hmac, err := jwt.NewWithClaims(jwt.SigningMethodHS256, w.claims(nil)).SignedString([]byte("x"))
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	strange := jwt.NewWithClaims(jwt.SigningMethodRS256, w.claims(nil))
	strange.Header["kid"] = "99"
	unknown, err := strange.SignedString(key)
	require.NoError(t, err)
	strange.Header["kid"] = "1" // the id of a key of the issuer, of another kind
	mixed, err := strange.SignedString(key)
	require.NoError(t, err)
	for name, c := range map[string][2]string{
		"none": {none, WhyForm}, "a shared secret": {hmac, WhyForm}, "no statement": {"x", WhyForm}, "too long": {strings.Repeat("a", mostBytes+1), WhyForm},
		"changed after it was signed": {strings.Join(part, "."), WhySignature}, "not in the set": {unknown, WhyKey}, "another kind of key": {mixed, WhyKey},
	} {
		_, why := w.all.Check(t.Context(), c[0], w.reg)
		require.Equal(t, c[1], why, name)
	}
	require.LessOrEqual(t, w.asked.Load(), int64(4), "a stranger does not make this service ask again and again")
}

func TestCheck_OnceStandsForTheStatement(t *testing.T) {
	w := newWorld(t)
	once := func(change jwt.MapClaims) Job {
		t.Helper()
		job, why := w.all.Check(t.Context(), w.issuer.Statement(t, w.claims(change)), w.reg)
		require.Empty(t, why)
		return job
	}
	first := once(nil)
	require.Equal(t, 11*time.Minute, first.Life)
	require.Equal(t, first.Once, once(jwt.MapClaims{"sub": "y"}).Once, "the id counts")
	require.NotEqual(t, first.Once, once(jwt.MapClaims{"jti": "two"}).Once)
	// Two signatures of one text are one statement.
	bare := jwt.MapClaims{"jti": nil}
	require.Equal(t, once(bare).Once, once(bare).Once)
	require.NotEqual(t, once(bare).Once, once(jwt.MapClaims{"jti": nil, "sub": "y"}).Once)
}

func TestIssuers_KeysAreKeptAndReadAgain(t *testing.T) {
	w := newWorld(t)
	require.Empty(t, w.why(nil))
	w.issuer.Down = true
	w.clock.Add(59 * time.Minute)
	require.Empty(t, w.why(nil))
	w.clock.Add(2 * time.Minute)
	require.Equal(t, WhyUnreachable, w.why(nil), "no key is good for longer than an hour")
	asked := w.asked.Load()
	require.Equal(t, WhyUnreachable, w.why(nil))
	require.Equal(t, asked, w.asked.Load(), "not asked again at once")
	w.issuer.Down = false
	w.clock.Add(afterFailure)
	require.Empty(t, w.why(nil))
	// A new key is read when a statement names it, and not more often than once a minute.
	w.issuer.Rotate(t)
	require.Equal(t, WhyKey, w.why(nil))
	w.clock.Add(again)
	require.Empty(t, w.why(nil))
	// Another name in the discovery document, and a redirect, are no issuer.
	w.clock.Add(keptFor)
	w.issuer.Named = "https://other.test.invalid"
	require.Equal(t, WhyUnreachable, w.why(nil))
}

func TestIssuers_OneThatHangsHoldsUpNoOther(t *testing.T) {
	w := newWorld(t)
	stop := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(stop) })
	hung := w.reg
	hung.Issuer = slow.URL
	w.all.Public.Transport = http.DefaultTransport.(*http.Transport).Clone()
	w.all.Public.Transport.(*http.Transport).TLSClientConfig = slow.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	w.all.Public.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(w.issuer.Server.Certificate())
	said := w.issuer.Statement(t, w.claims(jwt.MapClaims{"iss": slow.URL}))
	began := time.Now()
	done := make(chan string, 2)
	for range 2 {
		go func() {
			_, why := w.all.Check(context.Background(), said, hung)
			done <- why
		}()
	}
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, w.why(nil))
	require.Less(t, time.Since(began), 2*time.Second)
	for range 2 {
		require.Equal(t, WhyUnreachable, <-done)
	}
	require.Less(t, time.Since(began), patience+2*time.Second)
}
