package domain

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/iRavenIO/odin/pkg/product"
)

// keyScopes are the scopes an installation key may hold, each with the roles whose members may give it to a
// key: nobody gives a key what they do not hold themself. A service that is not in the
// list brings its scopes in the file of the deployment (declared.go). No scope of the members, of the
// configuration, of the keys or of the owner is in it.
//
// act_for_user is no permission of a role. A key that holds it acts as any user, so only an owner or an admin
// gives it.
//
// Of Dagr a key reads schedules (dagr.schedule.read) and starts one that names it (dagr.schedule.run). Making,
// changing and confirming a schedule are a person's own acts: no key and no application holds a permission of Dagr
// that writes. sleipnir.run and huginn.ceiling.run are for a program that starts runs which belong to no person: the
// key acts for nobody, and reads no content of a run.
var keyScopes = func() map[string][]string {
	all := []string{RoleOwner, RoleAdmin, "developer"}
	top := []string{RoleOwner, RoleAdmin}
	m := map[string][]string{}
	for _, s := range []string{"heimdall.users.create", "heimdall.users.write", "heimdall.users.delete",
		"heimdall.groups.write", KeyNameScope, actForUser, "vor.content.read", "vor.export",
		"vor.identity.read", "vor.holds.write", "vor.reviews.write",
		"gleipnir.run.create", "gleipnir.run.read", "gleipnir.run.control", offerScope, RunIssue,
		"dagr.schedule.read", "dagr.schedule.run", "sleipnir.run", "huginn.ceiling.run"} {
		m[s] = top
	}
	for _, s := range []string{"heimdall.users.read", "odin.events.read",
		"huginn.call", "huginn.route.override", "huginn.route.any_model", "huginn.usage.read", "huginn.jobs.read", "huginn.jobs.write",
		"saga.ingest", "saga.prompts.read", "saga.traces.read", "saga.content.read",
		"muninn.user", "muninn.shared.read", "muninn.shared.write",
		"vor.senders.read", "vor.records.read", "vor.ledger.read", "vor.evidence.read", "vor.send",
		"forseti.effective", "forseti.documents.read", "brokkr.index", "brokkr.read",
		"bifrost.call", "bifrost.catalogue.read"} {
		m[s] = all
	}
	return m
}()

// KeyNameScope lets a key of a service read the name of a key, and nothing else of it: a record of who did something
// then shows more than an id. It is no permission of a role: a person reads a key with heimdall.keys.read.
const KeyNameScope = "heimdall.keys.name.read"

// offerScope lets a key offer a version at Brokkr for a user. A second person checks each offer, and that may be neither the
// user nor who made the key. So a key without a user cannot hold it, and a user's own key only where the user may publish.
const (
	offerScope    = "brokkr.offer"
	actForUser    = "act_for_user"
	publishRight  = "brokkr_publish"
	roleDeveloper = "developer"
)

// NeedsUser returns a scope of the list that only a key that acts for a user may hold, when the list does not say that the key
// of the installation does.
func NeedsUser(scopes []string) (string, bool) {
	return offerScope, slices.Contains(scopes, offerScope) && !slices.Contains(scopes, actForUser)
}

// Offers says whether the list holds the scope to offer at Brokkr.
func Offers(scopes []string) bool { return slices.Contains(scopes, offerScope) }

// MayPublish says whether a user with this role and these attributes may publish at Brokkr.
func MayPublish(role, attributes string) bool {
	if slices.Contains([]string{RoleOwner, RoleAdmin, roleDeveloper}, role) {
		return true
	}
	var held map[string]json.RawMessage
	return json.Unmarshal([]byte(attributes), &held) == nil && string(held[publishRight]) == "true"
}

// oneScopes open a service for one thing only, which stands behind a colon: `odin.settings.read:huginn`. An owner or an admin gives
// them to a key of the installation. Without the thing they are no scope of a key.
var oneScopes = []oneScope{
	{"forseti.kinds.write", "kind", nil},
	{"odin.settings.read", "product", product.Names(func(product.Product) bool { return true })},
}

type oneScope struct {
	name, thing string
	of          []string // the things there are; nil for any name of the form of kindName
}

// kindName is the name of a kind of document at Forseti.
var kindName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func forOne(scope string) ([]string, bool) {
	name, thing, _ := strings.Cut(scope, ":")
	for _, s := range oneScopes {
		if s.name == name && (s.of == nil && kindName.MatchString(thing) || slices.Contains(s.of, thing)) {
			return []string{RoleOwner, RoleAdmin}, true
		}
	}
	return nil, false
}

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
	if roles, ok := forOne(scope); ok {
		return roles, true
	}
	return forRun(scope)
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
	// Thing says what stands behind the colon of a scope for one thing: a product or a kind. Things are those there are, when the
	// list is known.
	Thing  string   `json:"thing,omitempty"`
	Things []string `json:"things,omitempty"`
}

// KeyScopes lists every scope a key of the installation may hold, by name.
func KeyScopes() []ScopeInfo {
	out := []ScopeInfo{}
	for _, scope := range slices.Sorted(maps.Keys(keyScopes)) {
		out = append(out, ScopeInfo{Scope: scope, Roles: slices.Clone(keyScopes[scope]), Strong: slices.Contains(strongScopes, scope), Source: "code"})
	}
	for _, s := range oneScopes {
		out = append(out, ScopeInfo{Scope: s.name, Roles: []string{RoleOwner, RoleAdmin}, Source: "code", Thing: s.thing, Things: slices.Clone(s.of)})
	}
	for _, scope := range RunScopes() {
		roles, _ := forRun(forRuns + scope)
		source := "code"
		if slices.ContainsFunc(declared, func(e DeclaredScope) bool { return e.Scope == scope }) {
			source = "file"
		}
		out = append(out, ScopeInfo{Scope: forRuns + scope, Roles: roles, Source: source})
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

// appScopes are scopes of a product that a key of the installation and another application may hold, and no key of a
// user's own: a call at an outside service with a person's account is not left to a key that the person made alone.
var appScopes = []string{"bifrost.call", "bifrost.catalogue.read"}

// DefaultKeyScopes are what a user's own key holds when it is made without a list. A scope that opens a user's own
// data is given only to a key that asks for it by name.
func DefaultKeyScopes() []string { return []string{"huginn.call"} }

// UserKeyScopes are the scopes a user's own key may hold. saga.ingest is for a key only: a score does not say
// yet which application wrote it, so one application could replace the score of another. vor.send is for a key only
// too: a device hands in its own records with it, and it opens nothing. brokkr.offer also asks for MayPublish.
func UserKeyScopes() []string {
	return slices.Concat(productScopes, []string{"saga.ingest", "vor.send", offerScope}, declaredWhere(func(e DeclaredScope) bool { return e.UserKey }))
}

// ProductScopes are the scopes of a client that open a route of a product.
func ProductScopes() []string { return slices.Concat(productScopes, appScopes, declaredClient()) }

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
