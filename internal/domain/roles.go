package domain

import (
	"slices"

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
)

// ManagerRights is the setting with the rights of every manager.
const ManagerRights = "heimdall.manager.rights"

// GivenRoles is the setting with the roles that may be given here.
const GivenRoles = "heimdall.members.roles"

// Rights leaves out what no manager may have. The config service has refused it already.
func Rights(chosen []string) []string {
	return slices.DeleteFunc(slices.Clone(chosen), func(one string) bool { return !authz.Right(one) })
}

// Rank orders the roles. No role, and a word that is none, ranks 0. A manager holds less than a reader in every
// product: a tool that asks for a reader does not let one in.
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
	case RoleManager:
		return 1
	}
	return 0
}
