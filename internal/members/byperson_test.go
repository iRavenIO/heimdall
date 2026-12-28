package members

import (
	"testing"

	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/stretchr/testify/require"
)

func TestByPerson(t *testing.T) {
	authz.RegisterRole("admin", usersWrite)
	authz.RegisterRole("reader", "heimdall.users.read")
	person := func(role string, rights ...string) credential.Caller {
		return credential.Caller{Kind: credential.User, User: "usr_a", Role: role, Rights: rights}
	}
	const right = attributeWrite + ":brokkr_publish"
	app, ownKey := person("admin"), person("admin")
	app.App, ownKey.Key = true, "key_a"
	may := map[string]credential.Caller{"admin": person("admin"), "manager": person("manager", right), "both": person("manager", usersWrite, right)}
	mayNot := map[string]credential.Caller{"key": {Kind: credential.Key, Key: "key_a", Scopes: []string{usersWrite, right}},
		"key for a user": {Kind: credential.Key, Key: "key_a", User: "usr_a", ActingRole: "admin", Scopes: []string{usersWrite}},
		"wide manager":   person("manager", usersWrite), "other manager": person("manager", attributeWrite+":team"), "reader": person("reader"),
		"application": app, "a key of one's own": ownKey, "nobody": {}}
	const on, off, none = `{"brokkr_publish":true}`, `{"brokkr_publish":false}`, `{}`
	for _, c := range [][2]string{{none, on}, {none, off}, {on, off}, {on, none}, {on, `{"brokkr_publish":"true"}`}, {none, `{"brokkr_publish":null}`}, {none, `{"team":"a","brokkr_publish":true}`}} {
		for name, who := range may {
			require.NoError(t, byPerson(who, c[0], c[1]), "%s %v", name, c)
		}
		for name, who := range mayNot {
			require.Error(t, byPerson(who, c[0], c[1]), "%s %v", name, c)
		}
	}
	for name, who := range mayNot {
		require.NoError(t, byPerson(who, on, `{"team":"a","brokkr_publish":true}`), name)
		require.NoError(t, byPerson(who, none, `{"team":"a"}`), name)
	}
}
