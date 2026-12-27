package app

import (
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/require"
)

// The file and the routes that the services register describe the same thing.
func TestOpenAPI_AgreesWithRoutes(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../openapi.yaml")
	require.NoError(t, err)
	require.NoError(t, doc.Validate(t.Context()))
	var described, served []string
	for path, item := range doc.Paths.Map() {
		for method := range item.Operations() {
			described = append(described, strings.ToUpper(method)+" "+path)
		}
	}
	for _, service := range []string{"auth", "members", "keys"} {
		rt, err := (&program{service: service, boot: boot{baseURL: "https://heimdall.test"}}).router()
		require.NoError(t, err)
		for _, r := range rt.Routes() {
			served = append(served, r.Pattern)
		}
	}
	require.ElementsMatch(t, served, described)
}
