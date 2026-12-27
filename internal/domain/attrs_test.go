package domain

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAttrs_Validation(t *testing.T) {
	for _, bad := range []string{``, `null`, `[]`, `"a"`, `{"a":{}}`, `{"a":[1]}`, `{"A":1}`, `{"1a":1}`, `{"a-b":1}`,
		`{"` + strings.Repeat("a", 41) + `":1}`, `{"a":1} {}`, `{"a":"` + strings.Repeat("x", 4089) + `"}`} {
		_, err := ValidAttrs([]byte(bad))
		require.Error(t, err, "%.60s", bad)
	}
	for _, good := range []string{`{}`, `{"a":"s","b_2":1.50,"c":true,"d":null}`, `{"` + strings.Repeat("a", 40) + `":1}`,
		`{"a":"` + strings.Repeat("<", 4088) + `"}`} {
		_, err := ValidAttrs([]byte(good))
		require.NoError(t, err, "%.60s", good)
	}
	kept, err := ValidAttrs([]byte(`{ "n" : 12345678901234567890 }`))
	require.NoError(t, err)
	require.Equal(t, `{"n":12345678901234567890}`, kept)
}
