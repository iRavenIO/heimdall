// Package webauthntest is an authenticator in software, for tests. Its fields let a test answer wrongly.
package webauthntest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/stretchr/testify/require"
)

// The flags of authenticator data.
const (
	Present  = 0x01
	Verified = 0x04
	attested = 0x40
)

// Authenticator holds one credential.
type Authenticator struct {
	Origin, RPID string
	ID, Handle   []byte
	Key          *ecdsa.PrivateKey
	Counter      uint32
	Flags        byte
	Type         string // of the client data; empty is the right one
	Challenge    string // empty is the one asked
}

// New makes one for the party of an origin, with a fresh key.
func New(t testing.TB, origin, rpID string) *Authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &Authenticator{Origin: origin, RPID: rpID, ID: id, Key: key, Flags: Present | Verified}
}

var encode = base64.RawURLEncoding.EncodeToString

type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

func (a *Authenticator) clientData(t testing.TB, kind string, asked options) []byte {
	t.Helper()
	if a.Type != "" {
		kind = a.Type
	}
	challenge := asked.PublicKey.Challenge
	if a.Challenge != "" {
		challenge = a.Challenge
	}
	b, err := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": a.Origin})
	require.NoError(t, err)
	return b
}

func (a *Authenticator) data(flags byte) []byte {
	hash := sha256.Sum256([]byte(a.RPID))
	return binary.BigEndian.AppendUint32(append(hash[:], flags), a.Counter)
}

func (a *Authenticator) answer(t testing.TB, response map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"id": encode(a.ID), "rawId": encode(a.ID), "type": "public-key", "response": response})
	require.NoError(t, err)
	return b
}

// Register answers creation options.
func (a *Authenticator) Register(t testing.TB, raw []byte) []byte {
	t.Helper()
	var asked options
	require.NoError(t, json.Unmarshal(raw, &asked))
	handle, err := base64.RawURLEncoding.DecodeString(asked.PublicKey.User.ID)
	require.NoError(t, err)
	a.Handle = handle
	point, err := a.Key.PublicKey.Bytes()
	require.NoError(t, err)
	// A COSE key of RFC 9053: an EC2 key on P-256 for ES256.
	key, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	require.NoError(t, err)
	data := append(a.data(a.Flags|attested), make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(a.ID)))
	data = append(append(data, a.ID...), key...)
	object, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
	require.NoError(t, err)
	return a.answer(t, map[string]any{"clientDataJSON": encode(a.clientData(t, "webauthn.create", asked)),
		"attestationObject": encode(object), "transports": []string{"internal", "a word of the caller"}})
}

// Assert answers request options, and counts.
func (a *Authenticator) Assert(t testing.TB, raw []byte) []byte {
	t.Helper()
	var asked options
	require.NoError(t, json.Unmarshal(raw, &asked))
	client, data := a.clientData(t, "webauthn.get", asked), a.data(a.Flags)
	sum := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, data...), sum[:]...))
	signature, err := a.Key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	return a.answer(t, map[string]any{"clientDataJSON": encode(client), "authenticatorData": encode(data),
		"signature": encode(signature), "userHandle": encode(a.Handle)})
}
