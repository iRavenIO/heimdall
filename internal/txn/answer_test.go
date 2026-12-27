package txn_test

import (
	"testing"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/stretchr/testify/require"
)

type noSettings struct{}

func (noSettings) Int(string) int64     { return 0 }
func (noSettings) Text(string) string   { return "" }
func (noSettings) Bool(string) bool     { return false }
func (noSettings) List(string) []string { return nil }

// The consent page shows where the user returns to: the true host, whatever the address is made to look like.
func TestAnswer_RedirectHost(t *testing.T) {
	for uri, host := range map[string]string{
		"https://app.example/cb":                       "app.example",
		"https://app.example:443/cb":                   "app.example",
		"https://app.example:8443/cb":                  "app.example:8443",
		"http://127.0.0.1:80/cb":                       "127.0.0.1",
		"http://[::1]:5000/cb":                         "[::1]:5000",
		"https://trusted.example@evil.example/cb":      "evil.example",
		"https://evil.example/https://trusted.example": "evil.example",
		"com.example.app:/cb":                          "com.example.app",
	} {
		tx := txn.Transaction{OIDC: &txn.OIDC{RedirectURI: uri}}
		require.Equal(t, host, txn.Answer(tx, domain.SignInClient{}, nil, noSettings{}).Client.RedirectHost, uri)
		require.Empty(t, txn.Answer(tx, domain.SignInClient{FirstParty: true}, nil, noSettings{}).Client.RedirectHost, uri)
	}
	require.Empty(t, txn.Answer(txn.Transaction{}, domain.SignInClient{}, nil, noSettings{}).Client.RedirectHost)
}
