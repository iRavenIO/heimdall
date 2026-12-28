package sess

import (
	"net/http"

	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
)

// Proved asks that the person who calls proved who they are not longer ago than ProofLife. There is no exception.
// A key is a program and no person: it has its scopes and nothing to prove.
func (m *Manager) Proved(r *http.Request) error {
	c := credential.From(r.Context())
	if c.Kind == credential.Key {
		return nil
	}
	s, found, err := m.Session(r.Context(), c.Session)
	if err != nil {
		return err
	}
	if !found || s.User != c.User || m.Clock.Now().Sub(s.Proven) >= ProofLife {
		return errs.New("forbidden", map[string]any{"reason": "sign_in_again"})
	}
	return nil
}

// Giving is a route that gives somebody rights, or a way in that outlives the session: an open browser alone must not do
// it, so it asks for Proved first. What only takes away needs none. TestProofs in internal/app names every route.
func (m *Manager) Giving(f httpx.HandlerFunc) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if err := m.Proved(r); err != nil {
			return err
		}
		return f(w, r)
	}
}
