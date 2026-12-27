package domain

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedirectUri_Rules(t *testing.T) {
	for _, good := range []string{"https://app.example.com/callback", "https://app.example.com:8443/cb?x=1",
		"http://localhost/cb", "http://localhost:5173/cb", "http://127.0.0.1:9/cb", "com.example.app:/callback"} {
		require.True(t, ValidRedirect(good), good)
	}
	for _, bad := range []string{"", "/cb", "https://", "http://app.example.com/cb", "http://localhost.evil.test/cb",
		"http://127.0.0.2/cb", "https://app.example.com/cb#f", "https://app.example.com/cb#", "https://*.example.com/cb",
		"https://app.example.com/*", "https://user@app.example.com/cb", "http://u:p@localhost/cb", "javascript:alert(1)",
		"data:text/html,x", "file:///etc/passwd", "vbscript:x", "about:blank", "myapp:/cb", "com.example.app://host/cb",
		"com.example.app:cb", "Com.Example:/cb", "HTTPS://app.example.com/cb", "https://app.example.com/a b",
		"https://app.example.com\\@evil.test/", "https://exämple.com/", "https://app.example.com:/cb",
		"https://app.example.com:99999/", "https:/app.example.com", "https://app.example.com/" + strings.Repeat("a", 2000)} {
		require.False(t, ValidRedirect(bad), bad)
	}

	registered := []string{"https://app.example.com/cb", "http://localhost/cb", "http://127.0.0.1:80/x?y=1"}
	for _, asked := range []string{"https://app.example.com/cb", "http://localhost/cb", "http://localhost:50000/cb",
		"http://127.0.0.1:50000/x?y=1"} {
		require.True(t, RedirectAllowed(registered, asked), asked)
	}
	for _, asked := range []string{"https://app.example.com:444/cb", "https://app.example.com/cb/", "https://app.example.com/CB",
		"https://app.example.com/cb?x=1", "http://localhost:5/other", "http://localhost:5/cb#f", "http://u@localhost:5/cb",
		"http://127.0.0.1:5/cb", "https://localhost:5/cb", "http://localhost.evil.test:5/cb", ""} {
		require.False(t, RedirectAllowed(registered, asked), asked)
	}
}

func TestOrigin_Rules(t *testing.T) {
	for _, good := range []string{"https://app.example.com", "https://example.com:8443", "http://localhost",
		"http://localhost:3000", "https://xn--exmple-cua.com", "https://10.0.0.1", "https://[::1]:8443", "https://my_host"} {
		require.True(t, ValidOrigin(good), good)
	}
	for _, bad := range []string{"", "null", "*", "https://*.example.com", "https://example.com/", "https://example.com/p",
		"https://example.com?q", "https://example.com#f", "https://u@example.com", "http://example.com",
		"http://127.0.0.1", "https://Example.com", "HTTPS://example.com", "https://example.com.", "https://exämple.com",
		"https://example.com:443", "http://localhost:80", "https://example.com:0443", "https://example.com:",
		"https://example.com:70000", "ftp://example.com", "https://", "https://a..b", "https://127.1", "https://[0:0::1]",
		"https://example.com https://evil.test", "https://%65xample.com", "https://" + strings.Repeat("a.", 140) + "com"} {
		require.False(t, ValidOrigin(bad), bad)
	}
}
