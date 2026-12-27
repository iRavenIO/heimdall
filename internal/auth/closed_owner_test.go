package auth_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sso"
)

// An admin chooses the provider, and with it what the provider says. It must not open the owner's account.
func TestSSO_ProviderNeverJoinsTheOwner(t *testing.T) {
	for _, verified := range []bool{true, false} {
		o := outsideFixture(t)
		p := o.provider(sso.OIDC)
		owner := o.person(t, domain.StatusActive, verified)
		o.users.Members[owner.ID] = domain.RoleOwner
		o.issuer.Claims["email"] = owner.Email
		o.refused(t, p, "registration_closed")
		o.jobs.Wait()
		require.Empty(t, o.mails(t))
		require.NotEmpty(t, o.users.Hashes[owner.ID], "the account was claimed")

		// An identity that the owner has linked signs in as before.
		o.users.Identities[p.ID+" subject-1"] = owner.ID
		if verified {
			o.signedIn(t, p)
		}
	}
}

func TestSSO_AJoinedIdentityIsTold(t *testing.T) {
	for _, role := range []string{domain.RoleAdmin, ""} {
		o := outsideFixture(t)
		p := o.provider(sso.OIDC)
		u := o.person(t, domain.StatusActive, true)
		if role != "" {
			o.users.Members[u.ID] = role
		}
		o.issuer.Claims["email"] = u.Email
		o.signedIn(t, p)
		require.Equal(t, u.ID, o.users.Identities[p.ID+" subject-1"])
		o.jobs.Wait()
		sent := o.mails(t)
		require.Len(t, sent, 1, "the person is not told")
		require.Equal(t, "identity_added", sent[0].Data["what"])
		require.Equal(t, u.ID, sent[0].To["user"])
		// The next sign-in joins nothing.
		o.signedIn(t, p)
		o.jobs.Wait()
		require.Len(t, o.mails(t), 1)
	}
}

func TestEmailCode_EightDigits(t *testing.T) {
	f := build(t)
	f.flags.set(emailCodes, true)
	u := f.person(t, domain.StatusActive, true)
	id := f.start(t)
	require.Equal(t, 204, f.sendCode(t, id, u.Email).status)
	require.Regexp(t, `^[0-9]{8}$`, f.code(t))
}
