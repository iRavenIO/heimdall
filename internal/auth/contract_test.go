package auth_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/contracts"
	"github.com/iRavenIO/odin/pkg/queue"
)

// The events of Heimdall have the form that the products agreed on: the contract event-envelope of odin, in the version
// that this repository has pinned.
func TestEvents_HaveTheFormOfTheContract(t *testing.T) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(contracts.Schema("event-envelope", queue.Form)))
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("schema.json", doc))
	schema, err := c.Compile("schema.json")
	require.NoError(t, err)
	valid := func(raw []byte) error {
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return err
		}
		return schema.Validate(v)
	}

	f := build(t)
	f.create(t, public)
	sent := f.queue.Sent("odin.heimdall.user.signed_in")
	require.NotEmpty(t, sent)
	for _, one := range sent {
		raw, err := json.Marshal(one.Message)
		require.NoError(t, err)
		require.NoError(t, valid(raw), "%s", raw)
		require.Equal(t, "heimdall.user.signed_in", one.Type)
	}

	// An example of the contract is an event as Heimdall reads and writes one, and what the contract refuses stays refused.
	pass, fail := contracts.Pass("event-envelope", queue.Form), contracts.Fail("event-envelope", queue.Form)
	require.NotEmpty(t, pass)
	require.NotEmpty(t, fail)
	for _, e := range pass {
		require.NoError(t, valid(e.JSON), e.Name)
		var m queue.Message
		dec := json.NewDecoder(bytes.NewReader(e.JSON))
		dec.DisallowUnknownFields()
		require.NoError(t, dec.Decode(&m), e.Name)
		again, err := json.Marshal(m)
		require.NoError(t, err, e.Name)
		require.JSONEq(t, string(e.JSON), string(again), e.Name)
	}
	for _, e := range fail {
		require.Error(t, valid(e.JSON), e.Name)
	}
}
