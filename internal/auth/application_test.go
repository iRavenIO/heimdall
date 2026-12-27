package auth_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A scope of the platform that the client's list does not hold is refused; the consent page is told the rest.
func TestAuthorize_ScopesOfTheClient(t *testing.T) {
	f := relying(t)
	ask := func(scope string) (errorOf, txn string) {
		to := location(t, f.browser().authorize(t, query(third, thirdURI, "scope", scope)))
		return to.Query().Get("error"), to.Query().Get("txn")
	}
	for _, scope := range []string{"openid huginn.call", "openid muninn.user", "openid act_for_user",
		"openid saga.ingest", "openid heimdall.users.write"} {
		code, _ := ask(scope)
		require.Equal(t, "invalid_scope", code, scope)
	}
	c := f.db.Clients[third]
	c.Scopes = []string{"openid", "huginn.call"}
	f.db.Clients[third] = c
	code, _ := ask("openid email")
	require.Equal(t, "invalid_scope", code)
	code, id := ask("openid huginn.call")
	require.Empty(t, code)
	require.NotEmpty(t, id)
	code, _ = ask("openid muninn.user")
	require.Equal(t, "invalid_scope", code, "a list of before does not hold it")
}
