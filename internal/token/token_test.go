package token_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/heimdall/internal/token"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

const day = 24 * time.Hour

var ctx = context.Background()

func signer(t *testing.T) (*token.Signer, *memstore.Store, *testkit.FakeClock) {
	t.Helper()
	clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	db := memstore.New()
	s := &token.Signer{Store: db, Sealer: memstore.Sealer{}, Clock: clk}
	require.NoError(t, s.Load(ctx))
	return s, db, clk
}

func kids(t *testing.T, s *token.Signer) []string {
	t.Helper()
	keys, err := s.PublicKeys()
	require.NoError(t, err)
	var out []string
	for _, k := range keys {
		out = append(out, k.Kid)
	}
	return out
}

func signedWith(t *testing.T, s *token.Signer) string {
	t.Helper()
	raw, err := s.Sign(jwt.MapClaims{})
	require.NoError(t, err)
	parsed, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	require.NoError(t, err)
	return parsed.Header["kid"].(string)
}

func TestFirstKey_IsSealedOnly(t *testing.T) {
	s, db, _ := signer(t)
	require.Len(t, db.Keys, 1)
	row := db.Keys[0]
	require.True(t, strings.HasPrefix(row.PrivateSealed, "sealed:odin-heimdall-signing:heimdall/signing_key/"+row.ID+":"))
	der, err := memstore.Sealer{}.Open(ctx, token.SealingKey, row.PrivateSealed, "heimdall/signing_key/"+row.ID)
	require.NoError(t, err)
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	require.NoError(t, err)
	d, err := parsed.(*ecdsa.PrivateKey).Bytes()
	require.NoError(t, err)
	for _, plain := range []string{base64.StdEncoding.EncodeToString(der), base64.RawURLEncoding.EncodeToString(d), `"d"`, "PRIVATE"} {
		require.NotContains(t, row.PrivateSealed+row.PublicJWK, plain)
	}
	require.NoError(t, s.Load(ctx))
	require.Len(t, db.Keys, 1, "a second load makes no key")
}

func TestLoad_TableWriteAddsNoTrustedKey(t *testing.T) {
	s, db, clk := signer(t)
	good := kids(t, s)

	other, otherDB, _ := signer(t)
	// A row copied under another id does not open, so it neither signs nor is published.
	moved := otherDB.Keys[0]
	moved.ID, moved.ActiveFrom = "sgk_moved", clk.Now()
	db.Keys = append(db.Keys, moved)
	require.NoError(t, s.Load(ctx))
	require.Equal(t, good, kids(t, s))
	require.Equal(t, good[0], signedWith(t, s))

	// A public key written into the row is not what is published.
	before, err := s.PublicKeys()
	require.NoError(t, err)
	foreign, err := other.PublicKeys()
	require.NoError(t, err)
	db.Keys[0].PublicJWK = `{"x":"` + foreign[0].X + `","y":"` + foreign[0].Y + `"}`
	fresh := &token.Signer{Store: &memstore.Store{Keys: []domain.SigningKey{db.Keys[0]}}, Sealer: memstore.Sealer{}, Clock: clk}
	require.NoError(t, fresh.Load(ctx))
	after, err := fresh.PublicKeys()
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestRotate_WhenDueOnce(t *testing.T) {
	s, db, clk := signer(t)
	for range 2 {
		done, err := s.Rotate(ctx, 90)
		require.NoError(t, err)
		require.False(t, done)
	}
	clk.Add(90*day + time.Minute)
	done, err := s.Rotate(ctx, 90)
	require.NoError(t, err)
	require.True(t, done)
	done, err = s.Rotate(ctx, 90)
	require.NoError(t, err)
	require.False(t, done)
	require.Len(t, db.Keys, 2)
	require.Equal(t, clk.Now().Add(day), db.Keys[1].ActiveFrom)
	require.Equal(t, db.Keys[1].ActiveFrom, db.Keys[0].RetiredAt)
	clk.Add(day + 30*day + time.Minute)
	_, err = s.Rotate(ctx, 90)
	require.NoError(t, err)
	require.Len(t, db.Keys, 1, "a row retired more than 30 days ago is deleted")
}

func TestRotation_OldTokensStayValid(t *testing.T) {
	s, db, clk := signer(t)
	old := db.Keys[0].ID
	clk.Add(91 * day)
	_, err := s.Rotate(ctx, 90)
	require.NoError(t, err)
	require.NoError(t, s.Load(ctx))
	next := db.Keys[1].ID
	require.ElementsMatch(t, []string{old, next}, kids(t, s), "the new key is published before it signs")
	require.Equal(t, old, signedWith(t, s))

	clk.Add(day - time.Minute)
	require.Equal(t, old, signedWith(t, s))
	raw, err := s.Sign(jwt.MapClaims{"n": 1})
	require.NoError(t, err)
	public := publicOf(t, s, old)

	clk.Add(2 * time.Minute)
	require.Equal(t, next, signedWith(t, s))
	require.Contains(t, kids(t, s), old)
	require.Equal(t, public, publicOf(t, s, old))
	_, err = jwt.Parse(raw, func(*jwt.Token) (any, error) { return public.key(t), nil }, jwt.WithoutClaimsValidation())
	require.NoError(t, err)
}

func TestJWKS_ListsRetiredFor24h(t *testing.T) {
	s, db, clk := signer(t)
	old := db.Keys[0].ID
	clk.Add(91 * day)
	_, err := s.Rotate(ctx, 90)
	require.NoError(t, err)
	require.NoError(t, s.Load(ctx))
	clk.Add(2*day - time.Second) // the old key retired 24 hours less a second ago
	require.Contains(t, kids(t, s), old)
	clk.Add(time.Second)
	require.NotContains(t, kids(t, s), old, "without a reload")
	require.NoError(t, s.Load(ctx))
	require.Equal(t, []string{db.Keys[1].ID}, kids(t, s))
}

type public struct{ token.JWK }

func publicOf(t *testing.T, s *token.Signer, kid string) public {
	t.Helper()
	keys, err := s.PublicKeys()
	require.NoError(t, err)
	for _, k := range keys {
		if k.Kid == kid {
			return public{k}
		}
	}
	t.Fatal("no key " + kid)
	return public{}
}

func (p public) key(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	x, err := base64.RawURLEncoding.DecodeString(p.X)
	require.NoError(t, err)
	y, err := base64.RawURLEncoding.DecodeString(p.Y)
	require.NoError(t, err)
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	require.NoError(t, err)
	return k
}
