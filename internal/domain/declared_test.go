package domain

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseScopes_Refuses(t *testing.T) {
	// The wrong entry is the second, so that the number in the error is its own.
	const first = `{"scope":"example.first","roles":["owner"]},`
	second := func(entry string) string { return `[` + first + entry + `]` }
	entry := func(more string) string { return second(`{"scope":"example.a","roles":["owner"]` + more + `}`) }
	roles := func(list string) string { return second(`{"scope":"example.a","roles":` + list + `}`) }
	many := func(n int, more string) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(`{"scope":"example.s%d","roles":["owner"]%s}`, i, more))
		}
		return `[` + strings.Join(out, ",") + `]`
	}
	const client = `,"client":true,"text":"Read"`
	const list, a = "not one list of at most 200 entries", `entry 2 ("example.a"): `
	for name, c := range map[string]struct{ raw, want string }{
		"empty":                {``, list},
		"null":                 {`null`, list},
		"an object":            {`{}`, list},
		"two lists":            {`[] []`, list},
		"too many":             {many(mostDeclared+1, ""), list},
		"too long":             {`[` + strings.Repeat(" ", MaxScopeFile) + `]`, "longer than 65536 bytes"},
		"null entry":           {second(`null`), `entry 2 (""): a field`},
		"a name for an entry":  {second(`"example.a"`), `entry 2 (""): json`},
		"unknown field":        {entry(`,"admin":true`), a + `json: unknown field "admin"`},
		"wrong type":           {entry(`,"client":"yes"`), a + "json"},
		"field twice":          {entry(`,"user_key":false,"user_key":true`), a + "a field"},
		"other spelling":       {entry(`,"USER_KEY":true`), a + "a field"},
		"both spellings":       {entry(`,"user_key":false,"USER_KEY":true`), a + "a field"},
		"scope twice in one":   {second(`{"scope":"example.b","roles":["owner"],"scope":"example.a"}`), a + "a field"},
		"scope of two entries": {second(`{"scope":"example.first","roles":["owner"]}`), `entry 2 ("example.first"): the scope is there twice`},
		"no roles":             {second(`{"scope":"example.a"}`), a + "the roles do not hold owner"},
		"without owner":        {roles(`["admin"]`), a + "the roles do not hold owner"},
		"a reader":             {roles(`["owner","reader"]`), a + "a role is none of"},
		"a manager":            {roles(`["owner","manager"]`), a + "a role is none of"},
		"role twice":           {roles(`["owner","owner"]`), a + "a role is there twice"},
		"strong, developer":    {second(`{"scope":"example.a","roles":["owner","developer"],"strong":true}`), a + "a strong scope"},
		"client without text":  {entry(`,"client":true`), a + "a scope for applications has no text"},
		"client, blank text":   {entry(`,"client":true,"text":"  "`), a + "a scope for applications has no text"},
		"text of two lines":    {entry(`,"text":"a\nb"`), a + "the text holds"},
		"text that turns":      {entry(`,"text":"a\u202eb"`), a + "the text holds"},
		"long text":            {entry(`,"text":"` + strings.Repeat("a", maxScopeText+1) + `"`), a + "the text is longer"},
		"client scopes":        {many(11, client), `entry 11 ("example.s10"): more than 10 scopes`},
	} {
		_, err := ParseScopes([]byte(c.raw))
		require.ErrorContains(t, err, c.want, name)
	}
	for want, scopes := range map[string][]string{
		"is longer than 64": {"example." + strings.Repeat("a", 28) + "." + strings.Repeat("b", 28)},
		"is not a name":     {"", "act_for_user", "openid", "example", "Example.a", "example.", ".a", "example..a", "example a.b", "example.a b", "example.*"},
		"of this product are in the program": {"heimdall.users.write", "heimdall.members.write", "heimdall.new", "odin.settings.write", "huginn.call", "huginn.new", "saga.new",
			"muninn.new", "vor.senders.write", "gleipnir.new", "forseti.documents.write", "brokkr.publish", "yggdrasil.a", "draupnir.a"},
	} {
		for _, scope := range scopes {
			_, err := ParseScopes([]byte(second(`{"scope":"` + scope + `","roles":["owner"]}`)))
			require.ErrorContains(t, err, fmt.Sprintf("entry 2 (%q): the scope", scope), scope)
			require.ErrorContains(t, err, want, scope)
		}
	}

	// What is just within the limits.
	for name, raw := range map[string]string{"none": `[]`, "entries": many(mostDeclared, ""), "client scopes": many(10, client),
		"name": second(`{"scope":"example.` + strings.Repeat("a", 28) + `.` + strings.Repeat("b", 27) + `","roles":["owner"]}`),
		"text": entry(`,"text":"` + strings.Repeat("a", maxScopeText) + `"`)} {
		_, err := ParseScopes([]byte(raw))
		require.NoError(t, err, name)
	}
}

func TestDeclaredScopes(t *testing.T) {
	before := KeyScopes()
	keys, clients, products, defaults := UserKeyScopes(), ClientScopes(), ProductScopes(), DefaultKeyScopes()
	list, err := ParseScopes([]byte(`[{"scope":"example.strict","roles":["owner","admin"],"strong":true},
		{"scope":"example.own","roles":["owner","admin","developer"],"user_key":true},
		{"scope":"example.app","roles":["owner"],"client":true,"text":"Read your items"}]`))
	require.NoError(t, err)
	DeclareScopes(list)
	t.Cleanup(func() { DeclareScopes(nil) })

	for scope, want := range map[string][]string{"example.strict": {"owner", "admin"}, "example.own": {"owner", "admin", "developer"}, "example.app": {"owner"}} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.Equal(t, want, roles, scope)
		require.True(t, KnownScope(scope), scope)
	}
	// What is in the code is as before, and what an entry leaves out is no.
	require.Equal(t, append(keys, "example.own"), UserKeyScopes())
	require.Equal(t, append(clients, "example.app"), ClientScopes())
	require.Equal(t, append(products, "example.app"), ProductScopes())
	require.Equal(t, defaults, DefaultKeyScopes())
	var code, file []ScopeInfo
	for _, s := range KeyScopes() {
		if s.Source == "file" {
			file = append(file, s)
		} else {
			code = append(code, s)
		}
	}
	require.Equal(t, before, code)
	require.Equal(t, `[{example.app [owner] false file  []} {example.own [owner admin developer] false file  []} {example.strict [owner admin] true file  []} {run:example.own [owner admin] false file  []}]`, fmt.Sprint(file))
	require.Equal(t, map[string]string{"example.app": "Read your items"}, ScopeTexts([]string{"openid", "example.app", "example.own"}))

	DeclareScopes(nil)
	require.Equal(t, before, KeyScopes())
	require.False(t, KnownScope("example.own"))
	require.Empty(t, ScopeTexts([]string{"example.app"}))
}
