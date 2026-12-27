package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/httpx"
)

func TestFailed_CallerWhoLeftIsNoFault(t *testing.T) {
	gone, leave := context.WithCancel(t.Context())
	leave()
	for name, c := range map[string]struct {
		ctx  context.Context
		want int
	}{"left": {gone, httpx.StatusCallerLeft}, "still there": {t.Context(), http.StatusInternalServerError}} {
		w := httptest.NewRecorder()
		h := httpx.Handle(func(w http.ResponseWriter, r *http.Request) error {
			return failed(w, r, fmt.Errorf("read: %w", context.Canceled))
		})
		h.ServeHTTP(w, httptest.NewRequestWithContext(c.ctx, http.MethodPost, tokenPath, nil))
		require.Equal(t, c.want, w.Code, name)
	}
}
