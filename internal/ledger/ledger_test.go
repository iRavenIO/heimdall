package ledger_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/ledger/ledgertest"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
)

func text(t *testing.T, told ledgertest.Told) string {
	t.Helper()
	s, err := ledgertest.Text(told.Event)
	require.NoError(t, err)
	return s
}

func TestCredential_SaysForWhomByWhomAndHowFar(t *testing.T) {
	b := &ledgertest.Book{}
	l := ledger.Ledger{Teller: b, Installation: "tnt_one"}
	ctx := credential.With(t.Context(), credential.Caller{Kind: credential.Key, Key: "key_one", Client: "kcl_one"})
	c := ledger.Credential{Run: "run_one", Service: "kcl_one", User: "usr_one", Scopes: []string{"huginn.call"}, Ends: time.UnixMilli(7)}
	require.NoError(t, l.Given(ctx, c, func() error { return nil }))
	got := text(t, b.Acts()[0])
	for _, part := range []string{`"action":"credential.given"`, `"kind":"key"`, `"id":"key_one"`, `"id":"usr_one"`, `"id":"run_one"`,
		`"scopes":["huginn.call"]`, `"ends_at":7`, `"voucher_id":"tnt_one"`} {
		require.Contains(t, got, part)
	}

	// A refusal is the end of the act. After another error nobody knows its end.
	refusal, lost := errs.New("in_use"), errors.New("the answer was lost")
	require.ErrorIs(t, l.Given(ctx, c, func() error { return refusal }), refusal)
	require.ErrorIs(t, l.Given(ctx, c, func() error { return lost }), lost)
	require.Equal(t, error(refusal), b.Acts()[1].Err)
	require.NotEqual(t, lost, b.Acts()[2].Err)

	// A list of any length makes a record.
	for i := range 5000 {
		c.Scopes = append(c.Scopes, fmt.Sprintf("huginn.scope_%d", i))
	}
	require.NoError(t, l.Given(ctx, c, func() error { return nil }))
	require.Contains(t, text(t, b.Acts()[3]), `"scopes_count":5001`)
}

func TestSessions(t *testing.T) {
	b := &ledgertest.Book{}
	l := ledger.Ledger{Teller: b, Installation: "tnt_one"}
	require.NoError(t, l.SignedIn(t.Context(), ledger.Session{ID: "ses_one", User: "usr_one", Client: "portal", Methods: []string{"pwd"}}, func() error { return nil }))
	l.Failed(t.Context(), "", "wrong_password")
	l.Ended(t.Context(), "usr_one", []string{"ses_one", "ses_two"})
	acts := b.Acts()
	require.Len(t, acts, 4)
	require.Contains(t, text(t, acts[0]), `"kind":"person"`)
	require.Contains(t, text(t, acts[1]), `"reason":"wrong_password"`)
	require.Equal(t, "ended.ses_two", acts[3].Event.SourceID)

	// Nobody to tell.
	done := false
	require.NoError(t, ledger.Ledger{}.SignedIn(t.Context(), ledger.Session{}, func() error { done = true; return nil }))
	require.True(t, done)
	ledger.Ledger{}.Failed(t.Context(), "", "wrong_password")
}
