//go:build integration

package app

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/ledger/ledgertest"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/vor/tell"
)

// records gives the acts that were told since the first one of them.
func (w *world) records(from int) (out []string) {
	for _, a := range w.book.Acts()[from:] {
		line := a.Event.Action
		if a.Err != nil {
			line += " refused"
		}
		out = append(out, line)
	}
	return out
}

// sound says that every act made a record, and that none has an address, a password, a token or a secret in it.
func (w *world) sound() {
	for _, a := range w.book.Acts() {
		got, err := ledgertest.Text(a.End)
		require.NoError(w.t, err, a.Event.Action)
		for _, never := range []string{"@", "password\":", "eyJ", "odn_", "argon2", "secret\":"} {
			require.NotContains(w.t, strings.ReplaceAll(got, `"reason":"wrong_password"`, ""), never)
		}
	}
}

func TestLedger_EachActIsTold(t *testing.T) {
	w := newWorld(t)
	owner, user := w.person("owner"), w.person("")
	at := w.signIn(owner)
	from := len(w.book.Acts())
	require.Equal(t, 200, w.call("PUT", membersPath+"/"+user, at, `{"role":"admin"}`).status)
	id, _ := w.makeKey(at, `{"name":"one","scopes":["huginn.call"]}`)
	require.Equal(t, 204, w.call("DELETE", "/heimdall/v1/keys/"+id, at, "").status)
	require.Equal(t, 204, w.call("DELETE", membersPath+"/"+user, at, "").status)
	require.Equal(t, []string{"member.changed", "key.created", "key.revoked", "member.changed"}, w.records(from))
	for _, a := range w.book.Acts()[from:] {
		require.Equal(t, owner, a.Event.Actor.ID)
	}
	w.clk.Add(6 * time.Second) // after the sessions of the role were ended
	w.signIn(user)
	require.Equal(t, "signin.ok", w.records(from + 4)[0])
	require.Equal(t, user, w.book.Acts()[from+4].Event.Actor.ID)
}

func TestLedger_WhatCannotBeRecordedIsNotDone(t *testing.T) {
	w := newWorld(t)
	owner, user, admin := w.person("owner"), w.person(""), w.person("admin")
	at := w.signIn(owner)
	id, _ := w.makeKey(at, `{"name":"one","scopes":["huginn.call"]}`)
	w.book.Refuse = errs.New(tell.NotRecorded, map[string]any{"cause": tell.CauseDisk})
	w.refused(w.call("PUT", membersPath+"/"+user, at, `{"role":"admin"}`), 503, tell.NotRecorded)
	w.refused(w.call("PUT", membersPath+"/"+admin, at, `{"role":"reader"}`), 503, tell.NotRecorded)
	w.refused(w.call("DELETE", membersPath+"/"+admin, at, ""), 503, tell.NotRecorded)
	w.refused(w.call("POST", "/heimdall/v1/keys", at, `{"name":"two","scopes":["huginn.call"]}`), 503, tell.NotRecorded)
	w.refused(w.call("DELETE", "/heimdall/v1/keys/"+id, at, ""), 503, tell.NotRecorded)
	require.Empty(t, w.role(user))
	require.Equal(t, "admin", w.role(admin))
	k, _, _, err := w.store.Key(t.Context(), id)
	require.NoError(t, err)
	require.True(t, k.RevokedAt.IsZero())
	w.book.Refuse = nil
}

func TestLedger_TheWritesOfTheStore(t *testing.T) {
	w := newWorld(t)
	owner, reader, now := w.person("owner"), w.person("reader"), w.clk.Now()
	from, ctx := len(w.book.Acts()), t.Context()
	// Somebody was faster: the role is no longer the one it was.
	require.NoError(t, w.store.SetRole(ctx, owner, reader, "developer", "admin", now))
	require.NoError(t, w.store.SetAuditor(ctx, owner, reader, "reader", now.Add(time.Hour), now))
	require.NoError(t, w.store.PutGrant(ctx, owner, reader, "heimdall.config.read", now.Add(time.Minute), now))
	require.NoError(t, w.store.RemoveGrant(ctx, owner, reader, "heimdall.config.read"))
	require.NoError(t, w.store.RemoveEnded(ctx, reader, now.Add(2*time.Hour)))
	require.NoError(t, w.store.RevokeKey(ctx, owner, []string{"owner"}, "key_none", now))
	require.Equal(t, []string{"member.changed refused", "member.changed", "grant.given", "grant.ended", "member.changed", "key.revoked refused"}, w.records(from))
}
