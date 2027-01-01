//go:build integration

package app

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// own makes a provider of the kind oidc at the issuer of the test, with what extra names.
func (w *world) own(admin, issuer, extra string) string {
	w.t.Helper()
	return w.provider(admin, `{"kind":"oidc","name":"Own","issuer":"`+issuer+`","client_id":"c","client_secret":"the-client-secret-value"`+extra+`}`)
}

// memberships lists the groups of a user with where each came from: "group|source".
func (w *world) memberships(user string) []string {
	return read(w.t, w.db, `SELECT group_id || '|' || source FROM heimdall_group_member WHERE user_id = '`+user+`' ORDER BY group_id`)
}

func (w *world) table(provider string) []string {
	return read(w.t, w.db, `SELECT outside || '|' || group_id FROM heimdall_provider_group WHERE provider_id = '`+provider+`' ORDER BY outside`)
}

// The groups of a person come from the claim of their provider, through the table of that provider. A name that the
// table does not hold gives nothing, a membership by hand is never touched, and what the claim no longer names goes.
func TestProviderGroups_Sync(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	issuer := w.withIssuer()
	admin := w.signIn(w.person("admin"))
	eng, sales, hand := w.group(admin, "engineering"), w.group(admin, "sales"), w.group(admin, "by hand")
	p := w.own(admin, issuer.URL, `,"groups_claim":"groups","groups":[{"outside":"Engineering","group":"`+eng+
		`"},{"outside":"Sales","group":"`+sales+`"},{"outside":"Also sales","group":"`+sales+`"}]`)
	other := w.own(admin, issuer.URL, `,"groups_claim":"groups","groups":[{"outside":"Engineering","group":"`+hand+`"}]`)
	user := w.person("")
	require.Equal(t, 200, w.call("PATCH", usersPath+"/"+user, admin, `{"version":1,"groups":["`+hand+`"]}`).status)
	groups := len(read(t, w.db, `SELECT id FROM heimdall_group`))
	sync := func(provider string, names ...string) bool {
		t.Helper()
		changed, err := w.store.SyncGroups(ctx, user, provider, names, w.clk.Now())
		require.NoError(t, err)
		return changed
	}
	byName := func(ids ...string) []string {
		out := []string{}
		for _, row := range w.memberships(user) {
			for i := 0; i < len(ids); i += 2 {
				if row == ids[i]+"|"+ids[i+1] {
					out = append(out, row)
				}
			}
		}
		return out
	}

	// A name of the table gives its group. One that the table does not hold gives no group and no membership.
	require.True(t, sync(p, "Engineering", "A name the table does not hold", "engineering"))
	require.Len(t, w.memberships(user), 2)
	require.Len(t, byName(eng, p, hand, ""), 2)
	require.Len(t, read(t, w.db, `SELECT id FROM heimdall_group`), groups, "no group is made")
	require.Empty(t, read(t, w.db, `SELECT user_id FROM heimdall_member WHERE user_id = '`+user+`'`), "no role is given")
	require.False(t, sync(p, "Engineering"), "the same again changes nothing")

	// What a token of the person names, and what an administrator sees.
	mine := w.call("GET", me, w.signIn(user), "")
	require.Equal(t, 200, mine.status, mine.raw)
	require.Len(t, mine.body["groups"].([]any), 2)
	shown := w.call("GET", usersPath+"/"+user, admin, "")
	require.Equal(t, map[string]any{eng: p}, shown.body["groups_from"])

	// What the claim no longer names goes, and what it names now comes. Two names of one group give it once.
	require.True(t, sync(p, "Sales", "Also sales"))
	require.Len(t, w.memberships(user), 2)
	require.Len(t, byName(sales, p, hand, ""), 2)

	// Another provider does not touch what this one gave, and a membership by hand stays when a provider names it.
	require.False(t, sync(other, "Engineering"), "the group is held by hand already")
	require.Len(t, byName(sales, p, hand, ""), 2)
	require.False(t, sync(other))
	require.Len(t, byName(sales, p, hand, ""), 2, "a sync never removes a membership by hand")

	// A membership by hand wins: an administrator who names the groups makes them their own.
	at := w.call("GET", usersPath+"/"+user, admin, "").body["version"].(float64)
	changed := w.call("PATCH", usersPath+"/"+user, admin, fmt.Sprintf(`{"version":%d,"groups":["%s","%s"]}`, int(at), sales, hand))
	require.Equal(t, 200, changed.status, changed.raw)
	require.Nil(t, changed.body["groups_from"])
	require.False(t, sync(p))
	require.Len(t, byName(sales, "", hand, ""), 2, "an empty claim leaves what was given by hand")

	// An empty claim takes away all that came from the provider.
	second := w.person("")
	_, err := w.store.SyncGroups(ctx, second, p, []string{"Engineering", "Sales"}, w.clk.Now())
	require.NoError(t, err)
	require.Len(t, w.memberships(second), 2)
	gone, err := w.store.SyncGroups(ctx, second, p, nil, w.clk.Now())
	require.NoError(t, err)
	require.True(t, gone)
	require.Empty(t, w.memberships(second))

	// Nobody who is not there gets a membership.
	nobody, err := w.store.SyncGroups(ctx, "usr_nobody", p, []string{"Engineering"}, w.clk.Now())
	require.NoError(t, err)
	require.False(t, nobody)
	require.Empty(t, w.memberships("usr_nobody"))
}

func TestProviderGroups_Routes(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	issuer := w.withIssuer()
	admin := w.signIn(w.person("admin"))
	eng, sales := w.group(admin, "engineering"), w.group(admin, "sales")
	own := func(extra string) string {
		return `{"kind":"oidc","name":"Own","issuer":"` + issuer.URL + `","client_id":"c","client_secret":"the-client-secret-value"` + extra + `}`
	}
	one := func(outside, group string) string { return `{"outside":"` + outside + `","group":"` + group + `"}` }
	var many []string
	for i := range 501 {
		many = append(many, one(fmt.Sprintf("team-%d", i), eng))
	}
	for name, bad := range map[string]string{
		"a claim of 101 characters": own(`,"groups_claim":"` + strings.Repeat("c", 101) + `"`),
		"a control character":       own(`,"groups_claim":"gro\tups"`),
		"an outside name twice":     own(`,"groups":[` + one("a", eng) + `,` + one("a", sales) + `]`),
		"an empty outside name":     own(`,"groups":[` + one("", eng) + `]`),
		"a long outside name":       own(`,"groups":[` + one(strings.Repeat("n", 201), eng) + `]`),
		"a group that is not there": own(`,"groups":[` + one("a", "grp_none") + `]`),
		"no group":                  own(`,"groups":[` + one("a", "") + `]`),
		"501 entries":               own(`,"groups":[` + strings.Join(many, ",") + `]`),
		"an unknown field":          own(`,"groups":[{"outside":"a","group":"` + eng + `","role":"admin"}]`),
		"another kind, the claim":   `{"kind":"google","name":"G","client_id":"c","client_secret":"the-client-secret-value","groups_claim":"groups"}`,
		"another kind, the table":   `{"kind":"google","name":"G","client_id":"c","client_secret":"the-client-secret-value","groups":[]}`,
	} {
		got := w.call(http.MethodPost, providers, admin, bad)
		require.Equal(t, 400, got.status, name+": "+got.raw)
		require.Equal(t, "invalid_request", got.code(), name)
	}
	require.Empty(t, read(t, w.db, `SELECT id FROM heimdall_provider`))
	require.Empty(t, read(t, w.db, `SELECT outside FROM heimdall_provider_group`))

	// A provider without the two fields is as before.
	plain := w.provider(admin, own(""))
	listed := w.call(http.MethodGet, providers, admin, "").body["providers"].([]any)[0].(map[string]any)
	require.Equal(t, "", listed["groups_claim"])
	require.Equal(t, []any{}, listed["groups"])

	made := w.call(http.MethodPost, providers, admin, own(`,"groups_claim":"groups","groups":[`+one("Sales", sales)+`,`+one("Engineering", eng)+`]`))
	require.Equal(t, 201, made.status, made.raw)
	p := made.body["id"].(string)
	table := []any{map[string]any{"outside": "Engineering", "group": eng}, map[string]any{"outside": "Sales", "group": sales}}
	require.Equal(t, "groups", made.body["groups_claim"])
	require.Equal(t, table, made.body["groups"])

	// A change that does not name the table leaves it. One that names it replaces it.
	got := w.call(http.MethodPatch, providers+"/"+p, admin, `{"version":1,"name":"Ours","groups_claim":"teams"}`)
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, "teams", got.body["groups_claim"])
	require.Equal(t, table, got.body["groups"])
	w.refused(w.call(http.MethodPatch, providers+"/"+p, admin, `{"version":1,"groups":[]}`), 409, "version_conflict")
	require.Len(t, w.table(p), 2, "a refused change writes no table")
	w.refused(w.call(http.MethodPatch, providers+"/"+p, admin, `{"version":2,"groups":[`+one("a", "grp_none")+`]}`), 400, "invalid_request")
	got = w.call(http.MethodPatch, providers+"/"+p, admin, `{"version":2,"groups":[`+one("Staff", sales)+`]}`)
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, []string{"Staff|" + sales}, w.table(p))
	require.Equal(t, "teams", got.body["groups_claim"], "the claim stays")
	google := w.provider(admin, `{"kind":"google","name":"G","client_id":"c","client_secret":"the-client-secret-value"}`)
	w.refused(w.call(http.MethodPatch, providers+"/"+google, admin, `{"version":1,"groups_claim":"groups"}`), 400, "invalid_request")

	// A group that goes takes its rows of the tables with it.
	user := w.person("")
	_, err := w.store.SyncGroups(ctx, user, p, []string{"Staff"}, w.clk.Now())
	require.NoError(t, err)
	require.Equal(t, []string{sales + "|" + p}, w.memberships(user))
	require.Equal(t, 204, w.call(http.MethodDelete, groupsPath+"/"+sales, admin, "").status)
	require.Empty(t, w.table(p))
	require.Empty(t, w.memberships(user))

	// A provider that goes takes its table and the memberships that came from it, and leaves those by hand.
	got = w.call(http.MethodPatch, providers+"/"+p, admin, `{"version":3,"groups":[`+one("Engineering", eng)+`]}`)
	require.Equal(t, 200, got.status, got.raw)
	hand := w.person("")
	require.Equal(t, 200, w.call("PATCH", usersPath+"/"+hand, admin, `{"version":1,"groups":["`+eng+`"]}`).status)
	_, err = w.store.SyncGroups(ctx, user, p, []string{"Engineering"}, w.clk.Now())
	require.NoError(t, err)
	_, err = w.store.SyncGroups(ctx, hand, p, []string{"Engineering"}, w.clk.Now())
	require.NoError(t, err)
	require.Equal(t, []string{eng + "|" + p}, w.memberships(user))
	require.Equal(t, 204, w.call(http.MethodDelete, providers+"/"+p, admin, "").status)
	require.Empty(t, w.table(p))
	require.Empty(t, w.memberships(user))
	require.Equal(t, []string{eng + "|"}, w.memberships(hand))
	require.Len(t, read(t, w.db, `SELECT id FROM heimdall_provider`), 2)
	require.Empty(t, w.table(plain))
}
