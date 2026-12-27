//go:build integration

package app

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// Many people of an office share one address. What their open pages ask for by themselves uses up neither its own
// limit nor the 60 a minute that all other anonymous routes share.
func TestRateLimits_OneAddressOfManyPeople(t *testing.T) {
	w := newWorld(t)
	ask := func(method, path, body string) reply {
		return w.call(method, path, "", body, "Origin", w.base, "X-Forwarded-For", "10.9.0.1")
	}
	for path, method := range map[string]string{
		"/heimdall/.well-known/jwks.json":            http.MethodGet,
		"/heimdall/.well-known/openid-configuration": http.MethodGet,
		"/heimdall/token":                            http.MethodPost,
		"/heimdall/revoke":                           http.MethodPost,
		"/heimdall/v1/signin/transaction/txn_none":   http.MethodGet,
	} {
		for range 100 {
			require.NotEqual(t, http.StatusTooManyRequests, ask(method, path, "").status, path)
		}
	}
	// A password is still counted with the rest: over two minutes at most 120 of these 130 are let through.
	refused := 0
	for range 130 {
		if ask(http.MethodPost, "/heimdall/v1/signin/password", "{}").status == http.StatusTooManyRequests {
			refused++
		}
	}
	require.GreaterOrEqual(t, refused, 10)
}
