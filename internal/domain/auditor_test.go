package domain

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// An auditor ranks with a manager: below a reader, so that no tool for members lets one in.
func TestAuditor_RanksBelowAReader(t *testing.T) {
	require.Equal(t, Rank(RoleManager), Rank(RoleAuditor))
	require.Less(t, Rank(RoleAuditor), Rank(RoleReader))
	require.Positive(t, Rank(RoleAuditor))
}

// The owner may give one auditor the reading of content and of identities, and nothing else.
func TestAuditor_WhatMayBeGranted(t *testing.T) {
	require.Equal(t, []string{"vor.content.read", "vor.identity.read"}, AuditorGrants())
	for _, no := range []string{"vor.reviews.write", "vor.holds.write", "vor.export", "vor.ledger.read", "heimdall.users.read",
		"heimdall.members.write", "act_for_user", "*", ""} {
		require.False(t, AuditorGrant(no), no)
	}
	AuditorGrants()[0] = "changed"
	require.True(t, AuditorGrant("vor.content.read"), "the list is a copy")
}

func TestHeld_TheRoleAndTheGrantsEnd(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	at := func(ms int64) int64 { return now.UnixMilli() + ms }
	grants := []Grant{{"vor.identity.read", at(500)}, {"vor.content.read", at(2000)}, {"vor.content.read", at(-1)},
		{"vor.export", at(9000)}, {"vor.identity.read", at(0)}}

	// A role without an end, and a role that is no auditor's, has no grants.
	role, rights, first := Held(RoleAdmin, 0, grants, now)
	require.Equal(t, RoleAdmin, role)
	require.Empty(t, rights)
	require.True(t, first.IsZero())

	// Before the end: the grants that hold, and the first end of all.
	role, rights, first = Held(RoleAuditor, at(1000), grants, now)
	require.Equal(t, RoleAuditor, role)
	require.Equal(t, []string{"vor.content.read", "vor.identity.read"}, rights)
	require.Equal(t, at(500), first.UnixMilli())

	role, rights, first = Held(RoleAuditor, at(1000), grants[1:], now)
	require.Equal(t, []string{"vor.content.read"}, rights, "a grant that ended, and one that no auditor may have, give nothing")
	require.Equal(t, at(1000), first.UnixMilli())
	require.Equal(t, RoleAuditor, role)

	// At the end and after it: nothing, whatever the grants say.
	for _, ends := range []int64{at(0), at(-1)} {
		role, rights, first = Held(RoleAuditor, ends, grants, now)
		require.Empty(t, role)
		require.Empty(t, rights)
		require.True(t, first.IsZero())
	}
}

// The scopes of Vör that a key may hold, and who may give each. No application and no key of a user holds one.
func TestKeyScopes_OfVorForAnAudit(t *testing.T) {
	top, all := []string{RoleOwner, RoleAdmin}, []string{RoleOwner, RoleAdmin, RoleDeveloper}
	for scope, want := range map[string][]string{"vor.evidence.read": all, "vor.identity.read": top, "vor.holds.write": top,
		"vor.reviews.write": top} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, want, roles, scope)
		require.True(t, KnownScope(scope), scope)
		require.NotContains(t, UserKeyScopes(), scope)
		require.NotContains(t, DefaultKeyScopes(), scope)
		require.NotContains(t, ClientScopes(), scope)
	}
	// An auditor gives no scope to a key.
	for _, s := range KeyScopes() {
		require.NotContains(t, s.Roles, RoleAuditor, s.Scope)
	}
}
