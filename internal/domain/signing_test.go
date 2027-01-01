package domain

import (
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/stretchr/testify/require"
)

func use(change ...string) string {
	fields := map[string]string{"service": `"muninn"`, "use": `"s3"`, "id_form": `"ODSK[0-9A-Z]{16}"`, "secret_bytes": `30`,
		"max_days": `365`, "text": `"Signs requests."`}
	for i := 0; i+1 < len(change); i += 2 {
		fields[change[i]] = change[i+1]
	}
	var parts []string
	for _, name := range []string{"service", "use", "id_form", "secret_bytes", "max_days", "text"} {
		if fields[name] != "" {
			parts = append(parts, `"`+name+`":`+fields[name])
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func TestSigningUses_TheFirstContent(t *testing.T) {
	uses, wrong := ParseSigningUses(DefaultSigningUses())
	require.Empty(t, wrong)
	require.Len(t, uses, 1)
	require.Equal(t, "muninn", uses[0].Service)
	require.Equal(t, "s3", uses[0].Use)
	id := uses[0].NewPublicID()
	require.Len(t, id, 20, "what S3 tools take")
	require.Len(t, uses[0].NewSecret(), 45)
}

func TestParseSigningUse_Refuses(t *testing.T) {
	for name, c := range map[string]struct{ line, want string }{
		"no object":          {`"muninn"`, "not one object"},
		"another field":      {strings.Replace(use(), "{", `{"more":1,`, 1), "not one object"},
		"two objects":        {use() + use(), "not one object"},
		"no service":         {use("service", ""), "service"},
		"a service in caps":  {use("service", `"Muninn"`), "service"},
		"a use with a dash":  {use("use", `"s-3"`), "use"},
		"a use from a digit": {use("use", `"3s"`), "use"},
		"a free pattern":     {use("id_form", `"[A-Z]{20}"`), "id_form"},
		"a short id":         {use("id_form", `"ODSK[0-9A-Z]{11}"`), "id_form"},
		"a long id":          {use("id_form", `"ODSK[0-9A-Z]{61}"`), "id_form"},
		"another alphabet":   {use("id_form", `"ODSK[0-9a-z]{16}"`), "id_form"},
		"a weak secret":      {use("secret_bytes", `15`), "secret_bytes"},
		"a long secret":      {use("secret_bytes", `65`), "secret_bytes"},
		"no days":            {use("max_days", `0`), "max_days"},
		"more than a year":   {use("max_days", `367`), "max_days"},
		"no text":            {use("text", `""`), "text"},
		"a long text":        {use("text", `"`+strings.Repeat("a", 201)+`"`), "text"},
		"a text with a line": {use("text", `"a\nb"`), "text"},
	} {
		_, err := ParseSigningUse(c.line)
		require.ErrorContains(t, err, c.want, name)
	}
	for name, line := range map[string]string{
		"the limits below": use("id_form", `"ODSK[0-9A-Z]{12}"`, "secret_bytes", `16`, "max_days", `1`, "text", `"a"`),
		"the limits above": use("id_form", `"ODSK[0-9A-Z]{60}"`, "secret_bytes", `64`, "max_days", `366`, "text", `"`+strings.Repeat("a", 200)+`"`),
	} {
		_, err := ParseSigningUse(line)
		require.NoError(t, err, name)
	}
}

// A wrong entry does not take the right ones with it.
func TestParseSigningUses_LeavesOutWhatIsWrong(t *testing.T) {
	uses, wrong := ParseSigningUses([]string{use(), use("use", `"links"`), `nothing`, use(), use("service", `"brokkr"`, "use", `"links"`)})
	require.Len(t, uses, 3)
	require.Equal(t, []string{"entry 3: not one object with service, use, id_form, secret_bytes, max_days and text",
		"entry 4: the service and the use are there twice"}, wrong)
	got, found := SigningUseOf([]string{use(), use("use", `"links"`, "max_days", `7`)}, "muninn", "links")
	require.True(t, found)
	require.Equal(t, 7, got.MaxDays)
	_, found = SigningUseOf([]string{use()}, "muninn", "links")
	require.False(t, found)
	_, found = SigningUseOf([]string{use()}, "brokkr", "s3")
	require.False(t, found)

	var many []string
	for i := range MostSigningUses + 1 {
		many = append(many, use("use", `"u`+string(rune('a'+i/26))+string(rune('a'+i%26))+`"`))
	}
	uses, wrong = ParseSigningUses(many)
	require.Len(t, uses, MostSigningUses)
	require.Equal(t, []string{"entry 51: more than 50 uses"}, wrong)
}

// What is made has the forms that odin knows: the check of credentials refuses both by name as a bearer value.
func TestSigningUse_MakesTheFormsOfOdin(t *testing.T) {
	for _, line := range []string{use(), use("id_form", `"ODSK[0-9A-Z]{12}"`, "secret_bytes", `16`),
		use("id_form", `"ODSK[0-9A-Z]{60}"`, "secret_bytes", `64`)} {
		u, err := ParseSigningUse(line)
		require.NoError(t, err)
		seen := map[string]bool{}
		for range 200 {
			id, secret := u.NewPublicID(), u.NewSecret()
			require.True(t, credential.SigningPublicID(id), id)
			require.True(t, credential.SigningSecret(secret), "a secret of %d bytes", u.SecretBytes)
			require.False(t, seen[id] || seen[secret])
			seen[id], seen[secret] = true, true
		}
	}
	u, _ := ParseSigningUse(use("id_form", `"ODSK[0-9A-Z]{60}"`))
	letters := map[rune]bool{}
	for range 100 {
		for _, r := range u.NewPublicID()[4:] {
			letters[r] = true
		}
	}
	require.Len(t, letters, 36, "every letter and digit comes")
}

func TestSigningUse_TheEnd(t *testing.T) {
	u, _ := ParseSigningUse(use("max_days", `30`))
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	require.True(t, u.SigningEnd(now, now.Add(time.Second)))
	require.True(t, u.SigningEnd(now, now.Add(30*24*time.Hour)))
	require.False(t, u.SigningEnd(now, now.Add(30*24*time.Hour+time.Second)))
	require.False(t, u.SigningEnd(now, now))
	require.False(t, u.SigningEnd(now, now.Add(-time.Hour)))
	require.False(t, u.SigningEnd(now, time.Time{}))
}
