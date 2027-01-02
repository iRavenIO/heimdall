package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The scopes of a service that this program does not know come from a file of the deployment. Whoever writes that file
// controls the installation. No route changes them.

const (
	// MaxScopeFile is how long the file may be.
	MaxScopeFile = 64 << 10
	mostDeclared = 200
	maxScopeText = 200
	// Every service refuses a token with more scopes than this, or with a longer one (pkg/credential of odin).
	mostTokenScopes = 20
	maxScopeName    = 64
)

// DeclaredScope is one entry of the file. What is left out is the strict answer.
type DeclaredScope struct {
	Scope string `json:"scope"`
	// Roles are those that may give the scope to a key. No role gets a right by it.
	Roles []string `json:"roles"`
	// UserKey: a key of a user's own may hold it.
	UserKey bool `json:"user_key"`
	// Client: an application may ask for it. It counts as a scope of a product, so its token tells the groups.
	Client bool `json:"client"`
	Strong bool `json:"strong"`
	// Text tells a person on the page of consent what they allow. An entry with Client has one.
	Text string `json:"text"`
}

var declaredName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){1,4}$`)

// declared is set once, before the program answers anything.
var declared []DeclaredScope

// DeclareScopes sets the scopes of the file. It takes what ParseScopes gave.
func DeclareScopes(list []DeclaredScope) { declared = list }

func productOf(scope string) string {
	name, _, _ := strings.Cut(scope, ".")
	return name
}

// ownProducts are those whose scopes are in the code. The file says nothing about them.
func ownProducts() []string {
	out := []string{"heimdall", "odin", "yggdrasil", "draupnir"}
	for scope := range keyScopes {
		out = append(out, productOf(scope))
	}
	return out
}

// ParseScopes reads the file. One wrong entry refuses all of it, and the error names the entry.
func ParseScopes(raw []byte) ([]DeclaredScope, error) {
	if len(raw) > MaxScopeFile {
		return nil, fmt.Errorf("longer than %d bytes", MaxScopeFile)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil || len(entries) > mostDeclared {
		return nil, fmt.Errorf("not one list of at most %d entries", mostDeclared)
	}
	out := []DeclaredScope{}
	own, seen := ownProducts(), map[string]bool{}
	clients, mostClients := 0, mostTokenScopes-len(SignInScopes())-len(productScopes)-len(appScopes)
	for i, entry := range entries {
		var e DeclaredScope
		d := json.NewDecoder(bytes.NewReader(entry))
		d.DisallowUnknownFields()
		if err := d.Decode(&e); err != nil {
			return nil, fmt.Errorf("entry %d (%.80q): %w", i+1, e.Scope, err)
		}
		if e.Client {
			clients++
		}
		wrong := ""
		switch {
		case !plainFields(entry):
			wrong = "a field is there twice or not spelled as it is asked, or the entry is no object"
		case len(e.Scope) > maxScopeName:
			wrong = fmt.Sprintf("the scope is longer than %d characters", maxScopeName)
		case !declaredName.MatchString(e.Scope):
			wrong = "the scope is not a name with its product in front"
		case slices.Contains(own, productOf(e.Scope)):
			wrong = "the scopes of this product are in the program"
		case seen[e.Scope]:
			wrong = "the scope is there twice"
		case !slices.Contains(e.Roles, RoleOwner):
			wrong = "the roles do not hold owner"
		case slices.ContainsFunc(e.Roles, func(r string) bool { return !slices.Contains([]string{RoleOwner, RoleAdmin, "developer"}, r) }):
			wrong = "a role is none of owner, admin and developer"
		case len(slices.Compact(slices.Sorted(slices.Values(e.Roles)))) != len(e.Roles):
			wrong = "a role is there twice"
		case e.Strong && slices.Contains(e.Roles, "developer"):
			wrong = "a strong scope is not for a developer to give"
		case clients > mostClients:
			wrong = fmt.Sprintf("more than %d scopes for applications", mostClients)
		case e.Client && strings.TrimSpace(e.Text) == "":
			wrong = "a scope for applications has no text"
		case utf8.RuneCountInString(e.Text) > maxScopeText:
			wrong = fmt.Sprintf("the text is longer than %d characters", maxScopeText)
		case strings.ContainsFunc(e.Text, func(r rune) bool { return r == utf8.RuneError || unicode.In(r, unicode.C, unicode.Zl, unicode.Zp) }):
			wrong = "the text holds a character that is not shown"
		}
		if wrong != "" {
			return nil, fmt.Errorf("entry %d (%.80q): %s", i+1, e.Scope, wrong)
		}
		seen[e.Scope] = true
		out = append(out, e)
	}
	return out, nil
}

// plainFields says whether the entry is an object that has each field once, in the spelling asked for. The decoder alone takes
// STRONG for strong, and the last of two.
func plainFields(entry []byte) bool {
	d := json.NewDecoder(bytes.NewReader(entry))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return false
	}
	left := []string{"scope", "roles", "user_key", "client", "strong", "text"}
	for d.More() {
		field, err := d.Token()
		name, _ := field.(string)
		at := slices.Index(left, name)
		var value json.RawMessage
		if err != nil || at < 0 || d.Decode(&value) != nil {
			return false
		}
		left = slices.Delete(left, at, at+1)
	}
	return true
}

// declaredWhere are the names of the declared scopes that hold.
func declaredWhere(holds func(DeclaredScope) bool) []string {
	var out []string
	for _, e := range declared {
		if holds(e) {
			out = append(out, e.Scope)
		}
	}
	return out
}

func declaredClient() []string { return declaredWhere(func(e DeclaredScope) bool { return e.Client }) }

// ScopeTexts are the texts of those of the scopes that the file describes.
func ScopeTexts(scopes []string) map[string]string {
	out := map[string]string{}
	for _, e := range declared {
		if e.Text != "" && slices.Contains(scopes, e.Scope) {
			out[e.Scope] = e.Text
		}
	}
	return out
}
