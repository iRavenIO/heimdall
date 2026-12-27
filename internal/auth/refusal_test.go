package auth

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// The one page heimdall writes itself is read on a phone and in the dark too, and needs no style for it.
func TestRefusal_FitsThePhoneAndTheDark(t *testing.T) {
	w := httptest.NewRecorder()
	require.NoError(t, refusal(w, 400))
	require.Contains(t, w.Body.String(), `<meta name="viewport" content="width=device-width, initial-scale=1">`)
	require.Contains(t, w.Body.String(), `<meta name="color-scheme" content="light dark">`)
	require.Equal(t, "default-src 'none'; frame-ancestors 'none'", w.Header().Get("Content-Security-Policy"))
}
