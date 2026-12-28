package domain

import (
	"maps"
	"slices"
	"strings"
)

// keyScopes are the scopes an installation key may hold, each with the roles whose members may give it to a
// key: nobody gives a key what they do not hold themself. A service that is not in the
// list brings its scopes in the file of the deployment (declared.go). No scope of the members, of the
// configuration, of the keys or of the owner is in it.
//
// act_for_user is no permission of a role. A key that holds it acts as any user, so only an owner or an admin
// gives it.
var keyScopes = func() map[string][]string {
	all := []string{RoleOwner, RoleAdmin, "developer"}
	top := []string{RoleOwner, RoleAdmin}
	m := map[string][]string{}
	for _, s := range []string{"heimdall.users.create", "heimdall.users.write", "heimdall.users.delete",
		"heimdall.groups.write", "act_for_user", "vor.content.read", "vor.export",
		"gleipnir.run.create", "gleipnir.run.read", "gleipnir.run.control"} {
		m[s] = top
	}
	for _, s := range []string{"heimdall.users.read", "odin.events.read",
		"huginn.call", "huginn.route.override", "huginn.route.any_model", "huginn.usage.read", "huginn.jobs.read", "huginn.jobs.write",
		"saga.ingest", "saga.prompts.read", "saga.traces.read", "saga.content.read",
		"muninn.user", "muninn.shared.read", "muninn.shared.write",
		"vor.senders.read", "vor.records.read", "vor.ledger.read", "vor.send",
		"forseti.effective", "forseti.documents.read", "brokkr.index", "brokkr.read"} {
		m[s] = all
	}
	return m
}()

// KeyScope returns the roles that may give the scope to a key. It reports false for a scope that is not known
// or that no key may hold.
func KeyScope(scope string) ([]string, bool) {
	if roles, ok := keyScopes[scope]; ok {
		return roles, true
	}
	for _, e := range declared {
		if e.Scope == scope {
			return e.Roles, true
		}
	}
	return nil, false
}

// strongScopes let a key decide who has access by group and attribute in every product. Such a key is as strong as an admin
// there. The mark only tells: who may give a scope stands in keyScopes.
var strongScopes = []string{"heimdall.users.write", "heimdall.groups.write"}

// ScopeInfo is what a page shows of a scope before a key with it is made.
type ScopeInfo struct {
	Scope  string   `json:"scope"`
	Roles  []string `json:"roles"`
	Strong bool     `json:"strong"`
	Source string   `json:"source"` // code, or file for one the deployment declares
}

// KeyScopes lists every scope a key of the installation may hold, by name.
func KeyScopes() []ScopeInfo {
	out := []ScopeInfo{}
	for _, scope := range slices.Sorted(maps.Keys(keyScopes)) {
		out = append(out, ScopeInfo{Scope: scope, Roles: slices.Clone(keyScopes[scope]), Strong: slices.Contains(strongScopes, scope), Source: "code"})
	}
	for _, e := range declared {
		out = append(out, ScopeInfo{Scope: e.Scope, Roles: slices.Clone(e.Roles), Strong: e.Strong, Source: "file"})
	}
	slices.SortFunc(out, func(a, b ScopeInfo) int { return strings.Compare(a.Scope, b.Scope) })
	return out
}

// productScopes are what a user can allow to act for them at a product: to a key of their own and to another
// application.
var productScopes = []string{"huginn.call", "muninn.user", "forseti.effective", "brokkr.index"}

// DefaultKeyScopes are what a user's own key holds when it is made without a list. A scope that opens a user's own
// data is given only to a key that asks for it by name.
func DefaultKeyScopes() []string { return []string{"huginn.call"} }

// UserKeyScopes are the scopes a user's own key may hold. saga.ingest is for a key only: a score does not say
// yet which application wrote it, so one application could replace the score of another. vor.send is for a key only
// too: a device hands in its own records with it, and it opens nothing.
func UserKeyScopes() []string {
	return slices.Concat(productScopes, []string{"saga.ingest", "vor.send"}, declaredWhere(func(e DeclaredScope) bool { return e.UserKey }))
}

// ProductScopes are the scopes of a client that open a route of a product.
func ProductScopes() []string { return slices.Concat(productScopes, declaredClient()) }

// SignInScopes are the scopes of OpenID Connect, which every client may have unless its list says less.
func SignInScopes() []string { return []string{"openid", "email", "profile", "offline_access"} }

// ClientScopes are all the scopes a client may have.
func ClientScopes() []string { return append(SignInScopes(), ProductScopes()...) }

// KnownScope says whether the name is a scope of the platform, whoever may have it.
func KnownScope(scope string) bool {
	_, key := KeyScope(scope)
	return key || slices.Contains(ClientScopes(), scope)
}

// OwnApplication says whether the client is one of the platform's own pages, whose tokens act as the user. The
// ids are fixed: no admin and no tool file can give them to another client. A bundled tool is not one.
func OwnApplication(client string) bool { return client == ClientConsole || client == ClientPortal }
