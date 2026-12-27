package webauthn_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/iRavenIO/heimdall/internal/webauthn"
	"github.com/iRavenIO/heimdall/internal/webauthn/webauthntest"
	"github.com/stretchr/testify/require"
)

const (
	origin = "https://odin.test.invalid"
	host   = "odin.test.invalid"
)

func party(t testing.TB) webauthn.Party {
	p, err := webauthn.New(origin + "/")
	require.NoError(t, err)
	return p
}

// registered is a passkey of usr_a in an authenticator, as the party keeps it.
func registered(t testing.TB, p webauthn.Party) (*webauthntest.Authenticator, webauthn.Credential) {
	a := webauthntest.New(t, origin, host)
	options, session, err := p.CreationOptions("usr_a", "a", "A", nil)
	require.NoError(t, err)
	c, err := p.Register(session, "usr_a", a.Register(t, options))
	require.NoError(t, err)
	return a, c
}

func assert(t testing.TB, p webauthn.Party, a *webauthntest.Authenticator, kept webauthn.Credential, owner string,
	change func([]byte) []byte) (uint32, error) {
	options, session, err := p.RequestOptions()
	require.NoError(t, err)
	answer := a.Assert(t, options)
	if change != nil {
		answer = change(answer)
	}
	return p.Assert(session, answer, func([]byte) (webauthn.Credential, string, error) { return kept, owner, nil })
}

func TestPasskey_Assert(t *testing.T) {
	p := party(t)
	a, kept := registered(t, p)
	require.Equal(t, a.ID, kept.ID)
	require.Equal(t, []string{"internal"}, kept.Transports)
	a.Counter = 5
	count, err := assert(t, p, a, kept, "usr_a", nil)
	require.NoError(t, err)
	require.EqualValues(t, 5, count)
	kept.SignCount = count

	_, other := registered(t, p)
	for name, fault := range map[string]func(a *webauthntest.Authenticator){
		"origin": func(a *webauthntest.Authenticator) { a.Origin = "https://evil.test.invalid" },
		"rp id":  func(a *webauthntest.Authenticator) { a.RPID = "evil.test.invalid" },
		"type":   func(a *webauthntest.Authenticator) { a.Type = "webauthn.create" },
		"challenge": func(a *webauthntest.Authenticator) {
			a.Challenge = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		},
		"not present":       func(a *webauthntest.Authenticator) { a.Flags = webauthntest.Verified },
		"not verified":      func(a *webauthntest.Authenticator) { a.Flags = webauthntest.Present },
		"counter goes back": func(a *webauthntest.Authenticator) { a.Counter = 4 },
		"counter stands":    func(a *webauthntest.Authenticator) { a.Counter = 5 },
		"user handle":       func(a *webauthntest.Authenticator) { a.Handle = []byte("usr_b") },
	} {
		bad := *a
		bad.Counter = 6
		fault(&bad)
		_, err := assert(t, p, &bad, kept, "usr_a", nil)
		require.ErrorIs(t, err, webauthn.ErrRefused, name)
	}
	a.Counter = 6
	_, err = assert(t, p, a, kept, "usr_b", nil)
	require.ErrorIs(t, err, webauthn.ErrRefused, "the credential of another person")
	_, err = assert(t, p, a, other, "usr_a", nil)
	require.ErrorIs(t, err, webauthn.ErrRefused, "another key")
	// The algorithm is the kept key's: an answer cannot bring its own.
	_, err = assert(t, p, a, kept, "usr_a", func(b []byte) []byte {
		return edit(t, b, "signature", func([]byte) []byte { return []byte("no signature") })
	})
	require.ErrorIs(t, err, webauthn.ErrRefused)
	gone := errors.New("the store does not answer")
	options, session, err := p.RequestOptions()
	require.NoError(t, err)
	_, err = p.Assert(session, a.Assert(t, options), func([]byte) (webauthn.Credential, string, error) {
		return webauthn.Credential{}, "", gone
	})
	require.ErrorIs(t, err, gone)
}

func TestPasskey_ChallengeOfAnotherCall(t *testing.T) {
	p := party(t)
	a, kept := registered(t, p)
	options, _, err := p.RequestOptions()
	require.NoError(t, err)
	_, session, err := p.RequestOptions()
	require.NoError(t, err)
	_, err = p.Assert(session, a.Assert(t, options),
		func([]byte) (webauthn.Credential, string, error) { return kept, "usr_a", nil })
	require.ErrorIs(t, err, webauthn.ErrRefused)

	creation, session, err := p.CreationOptions("usr_a", "a", "A", nil)
	require.NoError(t, err)
	_, err = p.Register(session, "usr_b", webauthntest.New(t, origin, host).Register(t, creation))
	require.ErrorIs(t, err, webauthn.ErrRefused, "options of another user")
	unverified := webauthntest.New(t, origin, host)
	unverified.Flags = webauthntest.Present
	_, err = p.Register(session, "usr_a", unverified.Register(t, creation))
	require.ErrorIs(t, err, webauthn.ErrRefused, "not verified")
}

// edit changes one part of an answer.
func edit(t testing.TB, answer []byte, part string, change func([]byte) []byte) []byte {
	var m map[string]any
	require.NoError(t, json.Unmarshal(answer, &m))
	response := m["response"].(map[string]any)
	raw, err := base64.RawURLEncoding.DecodeString(response[part].(string))
	require.NoError(t, err)
	response[part] = base64.RawURLEncoding.EncodeToString(change(raw))
	out, err := json.Marshal(m)
	require.NoError(t, err)
	return out
}

func TestPasskey_HostileCBOR(t *testing.T) {
	p := party(t)
	creation, session, err := p.CreationOptions("usr_a", "a", "A", nil)
	require.NoError(t, err)
	good := webauthntest.New(t, origin, host).Register(t, creation)
	deep := make([]byte, 4000)
	for i := range deep {
		deep[i] = 0x81 // an array of one
	}
	for name, object := range map[string]func([]byte) []byte{
		"trailing bytes": func(b []byte) []byte { return append(b, 0x00) },
		"duplicate key": func(b []byte) []byte {
			b[0]++ // one more pair in the map
			return append(b, append([]byte{0x63}, "fmt\x64none"...)...)
		},
		"deep":            func([]byte) []byte { return deep },
		"a huge length":   func([]byte) []byte { return []byte{0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff} },
		"a huge map":      func([]byte) []byte { return []byte{0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff} },
		"cut short":       func(b []byte) []byte { return b[:len(b)/2] },
		"nothing":         func([]byte) []byte { return nil },
		"an endless text": func([]byte) []byte { return []byte{0x7f} },
	} {
		_, err := p.Register(session, "usr_a", edit(t, good, "attestationObject", object))
		require.ErrorIs(t, err, webauthn.ErrRefused, name)
	}
	_, err = p.Register(session, "usr_a", make([]byte, webauthn.MaxResponse+1))
	require.ErrorIs(t, err, webauthn.ErrRefused)
	_, err = p.Register(session, "usr_a", good)
	require.NoError(t, err, "the answer that was changed is a good one")
}

// FuzzRegister feeds the attestation object, the CBOR a caller writes. A panic is not turned into an error
// here: Register recovers, so the parser is also called without it.
func FuzzRegister(f *testing.F) {
	p := party(f)
	creation, session, err := p.CreationOptions("usr_a", "a", "A", nil)
	require.NoError(f, err)
	good := webauthntest.New(f, origin, host).Register(f, creation)
	var object []byte
	edit(f, good, "attestationObject", func(b []byte) []byte { object = b; return b })
	f.Add(object)
	f.Add([]byte{0xa1, 0x61, 0x61, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		answer := edit(t, good, "attestationObject", func([]byte) []byte { return b })
		_, _ = protocol.ParseCredentialCreationResponseBytes(answer)
		_, _ = p.Register(session, "usr_a", answer)
	})
}
