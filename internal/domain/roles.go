package domain

import (
	"slices"
	"time"

	"github.com/iRavenIO/odin/pkg/authz"
)

// The roles of a member.
const (
	RoleOwner     = "owner"
	RoleAdmin     = "admin"
	RoleDeveloper = "developer"
	RoleReader    = "reader"
	// RoleManager holds only what the owner chose: the setting ManagerRights.
	RoleManager = authz.Manager
	// RoleAuditor is somebody from outside who reads for a time. The role has an end, and gives nothing after it.
	// What it reads is each product's to say; Heimdall gives it no permission of its own.
	RoleAuditor = "auditor"
)

// MaxAuditDays is how far ahead the end of an auditor may lie.
const MaxAuditDays = 366

// auditorGrants are the permissions that the owner may give to one auditor, each with an end of its own. No role
// gives them to an auditor.
var auditorGrants = []string{"vor.content.read", "vor.identity.read"}

// AuditorGrants lists what the owner may give to one auditor.
func AuditorGrants() []string { return slices.Clone(auditorGrants) }

// AuditorGrant tells whether the owner may give this permission to one auditor.
func AuditorGrant(permission string) bool { return slices.Contains(auditorGrants, permission) }

// Grant is a permission that one member holds until its end, in milliseconds.
type Grant struct {
	Permission string
	Ends       int64
}

// Held is what a role with an end, and the grants beside it, give at this moment: the role, the permissions of the
// grants that still hold, and when the first of all of them ends (zero: never). Only an auditor has grants.
func Held(role string, ends int64, grants []Grant, now time.Time) (string, []string, time.Time) {
	at := now.UnixMilli()
	if ends != 0 && ends <= at {
		return "", nil, time.Time{}
	}
	first := ends
	var rights []string
	if role == RoleAuditor {
		for _, g := range grants {
			if g.Ends > at && AuditorGrant(g.Permission) {
				rights = append(rights, g.Permission)
				if first == 0 || g.Ends < first {
					first = g.Ends
				}
			}
		}
	}
	slices.Sort(rights)
	if first == 0 {
		return role, rights, time.Time{}
	}
	return role, rights, time.UnixMilli(first).UTC()
}

// ManagerRights is the setting with the rights of every manager.
const ManagerRights = "heimdall.manager.rights"

// GivenRoles is the setting with the roles that may be given here.
const GivenRoles = "heimdall.members.roles"

// Rights leaves out what no manager may have. The config service has refused it already.
func Rights(chosen []string) []string {
	return slices.DeleteFunc(slices.Clone(chosen), func(one string) bool { return !authz.Right(one) })
}

// Rank orders the roles. No role, and a word that is none, ranks 0. A manager and an auditor hold less than a reader
// in every product: a tool that asks for a reader does not let one in.
func Rank(role string) int {
	switch role {
	case RoleOwner:
		return 5
	case RoleAdmin:
		return 4
	case RoleDeveloper:
		return 3
	case RoleReader:
		return 2
	case RoleManager, RoleAuditor:
		return 1
	}
	return 0
}
