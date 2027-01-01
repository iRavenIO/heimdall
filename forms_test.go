package heimdall

import (
	"testing"

	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/odin/pkg/version/formstest"
)

func TestFormsFile_MatchesCode(t *testing.T) {
	formstest.Check(t, ".", map[string]formstest.Form{
		"cache.heimdall.user":    {Number: publish.UserForm},
		"cache.heimdall.groups":  {Number: publish.GroupsForm},
		"cache.heimdall.key":     {Number: publish.KeyForm},
		"cache.heimdall.signing": {Number: publish.SigningForm},
		"cache.heimdall.run":     {Number: publish.RunForm},
	})
}
