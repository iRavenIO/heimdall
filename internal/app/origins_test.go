package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The routes that a script of another origin may call. A new route is closed; this list says when one is opened.
func TestRoutes_OpenedToOtherOrigins(t *testing.T) {
	var opened []string
	for _, service := range []string{"auth", "members", "keys"} {
		rt, err := (&program{service: service, boot: boot{baseURL: "https://heimdall.test"}}).router()
		require.NoError(t, err)
		for _, r := range rt.Routes() {
			if r.OtherOrigins {
				require.False(t, r.Cookie, r.Pattern)
				opened = append(opened, r.Pattern)
			}
		}
	}
	require.ElementsMatch(t, []string{"GET /heimdall/.well-known/jwks.json", "GET /heimdall/.well-known/openid-configuration",
		"POST /heimdall/token", "POST /heimdall/revoke", "GET /heimdall/userinfo"}, opened)
}
