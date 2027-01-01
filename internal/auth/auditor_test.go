package auth_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/stretchr/testify/require"
)

// The token of an auditor names the role and the grants only while they hold, and never outlives the first of them.
func TestAuditorToken_EndsWithTheRoleAndTheGrants(t *testing.T) {
	f := build(t)
	start := f.clk.Now()
	at := func(d time.Duration) int64 { return start.Add(d).UnixMilli() }
	f.db.SetAccount(f.user, domain.Account{Status: "active", Role: domain.RoleAuditor, RoleEnds: at(5 * time.Minute), Attributes: "{}",
		Grants: []domain.Grant{{Permission: "vor.content.read", Ends: at(2 * time.Minute)},
			{Permission: "vor.identity.read", Ends: at(5 * time.Minute)}, {Permission: "vor.export", Ends: at(5 * time.Minute)}}})

	claims := claimsOf(t, f.create(t, public).Access)
	require.Equal(t, "auditor", claims["role"])
	require.Equal(t, []any{"vor.content.read", "vor.identity.read"}, claims["rights"], "a grant that no auditor may have is left out")
	require.EqualValues(t, start.Add(2*time.Minute).Unix(), claims["exp"], "the token ends with the first grant")

	f.clk.Add(2 * time.Minute)
	claims = claimsOf(t, f.create(t, public).Access)
	require.Equal(t, "auditor", claims["role"])
	require.Equal(t, []any{"vor.identity.read"}, claims["rights"])
	require.EqualValues(t, start.Add(5*time.Minute).Unix(), claims["exp"], "and then with the role")

	f.clk.Add(3 * time.Minute)
	claims = claimsOf(t, f.create(t, public).Access)
	require.NotContains(t, claims, "role", "a role that ended is no role")
	require.NotContains(t, claims, "rights")
	require.EqualValues(t, f.clk.Now().Add(10*time.Minute).Unix(), claims["exp"])

	// A role without an end keeps the whole life of a token, and has no rights whatever the record says.
	f.db.SetAccount(f.user, domain.Account{Status: "active", Role: "admin", Attributes: "{}",
		Grants: []domain.Grant{{Permission: "vor.content.read", Ends: f.clk.Now().Add(time.Hour).UnixMilli()}}})
	claims = claimsOf(t, f.create(t, public).Access)
	require.Equal(t, "admin", claims["role"])
	require.NotContains(t, claims, "rights")
	require.EqualValues(t, f.clk.Now().Add(10*time.Minute).Unix(), claims["exp"])
}

// A product that registers the grant lets the auditor in who holds it, and no other auditor. After the end of the
// grant the old token is refused and a new one does not name it.
func TestAuditorToken_AProductDecidesByTheGrant(t *testing.T) {
	authz.RegisterRole(domain.RoleAuditor, "vor.ledger.read")
	for _, permission := range domain.AuditorGrants() {
		authz.RegisterGrant(domain.RoleAuditor, permission)
	}
	f := build(t)
	ends := f.clk.Now().Add(time.Hour).UnixMilli()
	f.db.SetAccount(f.user, domain.Account{Status: "active", Role: domain.RoleAuditor, RoleEnds: ends, Attributes: "{}",
		Grants: []domain.Grant{{Permission: "vor.content.read", Ends: f.clk.Now().Add(time.Minute).UnixMilli()}}})

	first := f.create(t, public)
	status, who := f.caller(first.Access)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, domain.RoleAuditor, who.Role)
	require.True(t, authz.Holds(who, "vor.ledger.read"))
	require.True(t, authz.Holds(who, "vor.content.read"))
	require.False(t, authz.Holds(who, "vor.identity.read"), "a grant that this auditor does not have")
	require.False(t, authz.Holds(who, "vor.reviews.delete"))

	f.clk.Add(time.Minute)
	status, _ = f.caller(first.Access)
	require.Equal(t, http.StatusUnauthorized, status, "the token ended with the grant")
	status, who = f.caller(f.create(t, public).Access)
	require.Equal(t, http.StatusOK, status)
	require.True(t, authz.Holds(who, "vor.ledger.read"))
	require.False(t, authz.Holds(who, "vor.content.read"))

	// After the end of the role the person is a user with no role.
	f.clk.Add(time.Hour)
	status, who = f.caller(f.create(t, public).Access)
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, who.Role)
	require.False(t, authz.Holds(who, "vor.ledger.read"))
}
