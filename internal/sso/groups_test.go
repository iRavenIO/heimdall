package sso

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGroupsOf(t *testing.T) {
	many := func(n int) string {
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf("team-%d", i)
		}
		raw, err := json.Marshal(names)
		require.NoError(t, err)
		return string(raw)
	}
	for name, c := range map[string]struct {
		claims string
		want   []string
		known  bool
	}{
		"a list":                  {`{"groups":["engineering","sales"]}`, []string{"engineering", "sales"}, true},
		"one string":              {`{"groups":"engineering"}`, []string{"engineering"}, true},
		"an empty list":           {`{"groups":[]}`, []string{}, true},
		"empty and equal names":   {`{"groups":["a","","a","b"]}`, []string{"a", "b"}, true},
		"an empty string":         {`{"groups":""}`, []string{}, true},
		"200 names":               {`{"groups":` + many(200) + `}`, nil, true},
		"missing":                 {`{"other":["a"]}`, nil, false},
		"a number":                {`{"groups":7}`, nil, false},
		"null":                    {`{"groups":null}`, nil, false},
		"an object":               {`{"groups":{"a":true}}`, nil, false},
		"a list with a number":    {`{"groups":["a",7]}`, nil, false},
		"a list of lists":         {`{"groups":[["a"]]}`, nil, false},
		"201 names":               {`{"groups":` + many(201) + `}`, nil, false},
		"another claim's name":    {`{"Groups":["a"]}`, nil, false},
		"201 with equal names in": {`{"groups":` + many(200)[:len(many(200))-1] + `,"team-0"]}`, nil, true},
	} {
		var all map[string]json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(c.claims), &all), name)
		got, known := groupsOf(all, "groups")
		require.Equal(t, c.known, known, name)
		switch {
		case !known:
			require.Empty(t, got, name)
		case c.want != nil:
			require.Equal(t, c.want, got, name)
		default:
			require.Len(t, got, 200, name)
		}
	}
}
