// Package token holds Heimdall's signing keys and signs with them.
// A private key exists unsealed only in memory: what leaves this package for a store is sealed.
package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
)

// SealingKey is the key of the key service that seals private keys.
const SealingKey = "odin-heimdall-signing"

const (
	published   = 24 * time.Hour      // how long before it signs, and after it stops, a key is published
	kept        = 30 * 24 * time.Hour // how long a retired row is kept
	reloadEvery = 5 * time.Minute
	retryLoad   = 5 * time.Second
)

// ErrNoKey says that no signing key is loaded.
var ErrNoKey = errors.New("token: no signing key is loaded")

// Store is what the signer needs of the database.
type Store interface {
	SigningKeys(ctx context.Context, retiredAfter time.Time) ([]domain.SigningKey, error)
	InsertFirstKey(ctx context.Context, k domain.SigningKey) error
	RotateKeys(ctx context.Context, k domain.SigningKey, dueBefore time.Time) (bool, error)
	DeleteRetiredKeys(ctx context.Context, before time.Time) error
}

// Sealer is the part of sealer.Sealer used here.
type Sealer interface {
	Seal(ctx context.Context, key string, plaintext []byte, aad string) (string, error)
	Open(ctx context.Context, key, sealed, aad string) ([]byte, error)
}

// JWK is a public key as jwks.json lists it.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

type loaded struct {
	row     domain.SigningKey
	private *ecdsa.PrivateKey
}

// Signer signs tokens and lists the public keys.
type Signer struct {
	Store  Store
	Sealer Sealer
	Clock  clock.Clock

	mu   sync.RWMutex
	keys []loaded
}

func aad(id string) string { return "heimdall/signing_key/" + id }

// newKey makes a key pair and seals its private half.
func (s *Signer) newKey(ctx context.Context, activeFrom time.Time) (domain.SigningKey, error) {
	k := domain.SigningKey{ID: ids.New(domain.PrefixSigningKey), CreatedAt: s.Clock.Now(), ActiveFrom: activeFrom}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return k, fmt.Errorf("token: make a key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return k, errors.New("token: the key cannot be written")
	}
	defer clear(der)
	if k.PrivateSealed, err = s.Sealer.Seal(ctx, SealingKey, der, aad(k.ID)); err != nil {
		return k, err
	}
	k.PublicJWK, err = publicJSON(&private.PublicKey, k.ID)
	return k, err
}

// Load reads the keys, makes the first one if there is none, and keeps them in memory.
func (s *Signer) Load(ctx context.Context) error {
	read := func() ([]domain.SigningKey, error) { return s.Store.SigningKeys(ctx, s.Clock.Now().Add(-published)) }
	rows, err := read()
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		k, err := s.newKey(ctx, s.Clock.Now())
		if err != nil {
			return err
		}
		if err := s.Store.InsertFirstKey(ctx, k); err != nil {
			return err
		}
		if rows, err = read(); err != nil {
			return err
		}
	}
	s.mu.RLock()
	have := slices.Clone(s.keys)
	s.mu.RUnlock()
	keys := make([]loaded, 0, len(rows))
	var failed error
	for _, row := range rows {
		var private *ecdsa.PrivateKey
		if i := slices.IndexFunc(have, func(l loaded) bool { return l.row.ID == row.ID && l.row.PrivateSealed == row.PrivateSealed }); i >= 0 {
			private = have[i].private
		} else if private, err = s.open(ctx, row); err != nil {
			// One row that does not open must not take the others out of use.
			logx.Event(ctx, "signing_key.not_opened", logx.ID(row.ID))
			failed = err
			continue
		}
		keys = append(keys, loaded{row, private})
	}
	if len(keys) == 0 {
		if failed != nil {
			return failed
		}
		return ErrNoKey
	}
	s.mu.Lock()
	s.keys = keys
	s.mu.Unlock()
	return nil
}

func (s *Signer) open(ctx context.Context, row domain.SigningKey) (*ecdsa.PrivateKey, error) {
	der, err := s.Sealer.Open(ctx, SealingKey, row.PrivateSealed, aad(row.ID))
	if err != nil {
		return nil, err
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	private, ok := k.(*ecdsa.PrivateKey)
	if err != nil || !ok || private.Curve != elliptic.P256() {
		return nil, errors.New("token: the sealed value is not a P-256 key")
	}
	return private, nil
}

// Ready tells whether a key is loaded.
func (s *Signer) Ready() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.keys) > 0
}

// Run keeps the keys loaded until ctx ends: every five minutes, and sooner while none could be read.
func (s *Signer) Run(ctx context.Context) {
	for {
		wait := reloadEvery
		if err := s.Load(ctx); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "signing_keys.not_loaded")
			if !s.Ready() {
				wait = retryLoad
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Sign signs the claims with the key that signs now: the newest one whose active_from is not in the future.
func (s *Signer) Sign(claims jwt.MapClaims) (string, error) {
	now := s.Clock.Now()
	var signing *loaded
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.keys {
		k := &s.keys[i]
		if !k.row.ActiveFrom.After(now) && (signing == nil || k.row.ActiveFrom.After(signing.row.ActiveFrom)) {
			signing = k
		}
	}
	if signing == nil {
		return "", ErrNoKey
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	t.Header["kid"] = signing.row.ID
	out, err := t.SignedString(signing.private)
	if err != nil {
		return "", errors.New("token: signing failed")
	}
	return out, nil
}

// PublicKeys lists every loaded key that is not retired more than 24 hours ago. The public half is taken
// from the opened private key, never from the row, so that a write to the table alone adds no trusted key.
func (s *Signer) PublicKeys() ([]JWK, error) {
	after := s.Clock.Now().Add(-published)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []JWK
	for _, k := range s.keys {
		if !k.row.RetiredAt.IsZero() && !k.row.RetiredAt.After(after) {
			continue
		}
		j, err := jwk(&k.private.PublicKey, k.row.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	if len(out) == 0 {
		return nil, ErrNoKey
	}
	return out, nil
}

// Rotate adds a key if the newest one has signed for more than days. The new one signs in 24 hours, when the
// others retire. It does nothing before the first key exists.
func (s *Signer) Rotate(ctx context.Context, days int64) (bool, error) {
	now := s.Clock.Now()
	due := now.Add(-time.Duration(days) * 24 * time.Hour)
	if err := s.Store.DeleteRetiredKeys(ctx, now.Add(-kept)); err != nil {
		return false, err
	}
	rows, err := s.Store.SigningKeys(ctx, now.Add(-published))
	if err != nil {
		return false, err
	}
	// Only to avoid making and sealing a key every hour; the store decides again in one transaction.
	needed := len(rows) > 0 && !slices.ContainsFunc(rows, func(k domain.SigningKey) bool { return k.ActiveFrom.After(due) })
	if !needed {
		return false, nil
	}
	k, err := s.newKey(ctx, now.Add(published))
	if err != nil {
		return false, err
	}
	return s.Store.RotateKeys(ctx, k, due)
}

func publicJSON(public *ecdsa.PublicKey, id string) (string, error) {
	j, err := jwk(public, id)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(j)
	return string(b), err
}

func jwk(public *ecdsa.PublicKey, id string) (JWK, error) {
	point, err := public.Bytes()
	if err != nil || len(point) != 65 {
		return JWK{}, errors.New("token: the public key cannot be written")
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return JWK{Kty: "EC", Crv: "P-256", X: b64(point[1:33]), Y: b64(point[33:]), Kid: id, Use: "sig", Alg: "ES256"}, nil
}
