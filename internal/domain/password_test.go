package domain

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var cheap = Params{Memory: 64, Time: 1, Lanes: 1, SaltLen: 16, KeyLen: 32}

func check(t *testing.T, h *Hasher, password, stored string) (bool, bool) {
	t.Helper()
	ok, rehash, err := h.Check(context.Background(), password, stored)
	require.NoError(t, err)
	return ok, rehash
}

// The vectors of the reference program of Argon2 (its test.c).
func TestPassword_KnownVectors(t *testing.T) {
	h := NewHasher(PresentParams, 2)
	for password, stored := range map[string]string{
		"password":          "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
		"differentpassword": "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$C4TWUs9rDEvq7w3+J4umqA32aWKB1+DSiRuBfYxFj94",
	} {
		ok, _ := check(t, h, password, stored)
		require.True(t, ok, password)
		ok, _ = check(t, h, password+"x", stored)
		require.False(t, ok)
	}
}

func TestPassword_HashAndCheck(t *testing.T) {
	h := NewHasher(PresentParams, HashesAtOnce)
	stored, err := h.Hash(context.Background(), "correct horse")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(stored, "$argon2id$v=19$m=19456,t=2,p=1$"), stored)
	other, err := h.Hash(context.Background(), "correct horse")
	require.NoError(t, err)
	require.NotEqual(t, stored, other, "the salt is new each time")
	ok, rehash := check(t, h, "correct horse", stored)
	require.True(t, ok)
	require.False(t, rehash)
	for _, wrong := range []string{"", "correct horsf", "Correct horse", "correct horse ", strings.Repeat("a", 1<<20), "correct horse\xff"} {
		ok, rehash = check(t, h, wrong, stored)
		require.False(t, ok)
		require.False(t, rehash)
	}
}

func TestPassword_Rules(t *testing.T) {
	h := NewHasher(cheap, 1)
	for _, bad := range []string{"", "123456789", strings.Repeat("a", 257), "123456789\xff", strings.Repeat("e\u0301", 9), strings.Repeat("a", 1<<20)} {
		_, err := h.Hash(context.Background(), bad)
		require.ErrorIs(t, err, ErrPassword)
	}
	for _, good := range []string{"1234567890", strings.Repeat("a", 256), strings.Repeat("密", 256), strings.Repeat("e\u0301", 256)} {
		stored, err := h.Hash(context.Background(), good)
		require.NoError(t, err)
		ok, _ := check(t, h, good, stored)
		require.True(t, ok)
	}
}

func TestPassword_UnicodeForms(t *testing.T) {
	h := NewHasher(cheap, 1)
	stored, err := h.Hash(context.Background(), "caf\u00e9 au lait")
	require.NoError(t, err)
	ok, _ := check(t, h, "cafe\u0301 au lait", stored)
	require.True(t, ok)
	ok, _ = check(t, h, "cafe au lait", stored)
	require.False(t, ok)
}

func TestPassword_Rehash(t *testing.T) {
	old := NewHasher(cheap, 1)
	stored, err := old.Hash(context.Background(), "a long password")
	require.NoError(t, err)
	stronger := cheap
	stronger.Memory = 128
	now := NewHasher(stronger, 1)
	ok, rehash := check(t, now, "a long password", stored)
	require.True(t, ok)
	require.True(t, rehash)
	ok, rehash = check(t, now, "a wrong password", stored)
	require.False(t, ok)
	require.False(t, rehash, "a wrong password changes nothing")
	newer, err := now.Hash(context.Background(), "a long password")
	require.NoError(t, err)
	_, rehash = check(t, old, "a long password", newer)
	require.False(t, rehash, "stronger parameters are not weakened")
}

func TestPassword_NoStoredHash(t *testing.T) {
	h := NewHasher(cheap, 1)
	ok, rehash := check(t, h, "a long password", "")
	require.False(t, ok)
	require.False(t, rehash)
	d := h.dummy()
	require.Equal(t, cheap, d.Params)
	require.Equal(t, d, h.dummy(), "made once")
}

func TestPassword_DamagedHashRefused(t *testing.T) {
	h := NewHasher(cheap, 1)
	good, err := h.Hash(context.Background(), "a long password")
	require.NoError(t, err)
	parts := strings.Split(good, "$")
	with := func(i int, v string) string {
		p := append([]string{}, parts...)
		p[i] = v
		return strings.Join(p, "$")
	}
	for _, bad := range []string{
		"x", "$$$$$", good[:len(good)-40], good + "$", with(1, "argon2i"), with(2, "v=16"), with(3, "m=64,t=0,p=1"),
		with(3, "m=64,t=1,p=0"), with(3, "m=64,t=1,p=256"), with(3, "m=4294967295,t=1,p=1"), with(3, "m=64,t=1000000,p=1"),
		with(3, "m=64,t=1"), with(3, "t=1,m=64,p=1"), with(4, ""), with(4, "!!!!!!!!!!!!"), with(5, ""), with(5, "AAAA"),
		strings.Repeat("$", 1<<16),
	} {
		ok, rehash, err := h.Check(context.Background(), "a long password", bad)
		require.ErrorIs(t, err, ErrStoredHash, bad)
		require.False(t, ok)
		require.False(t, rehash)
	}
}

func TestPassword_HashesAreLimited(t *testing.T) {
	h := NewHasher(cheap, 1)
	leave, err := h.enter(context.Background())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = h.Hash(ctx, "a long password")
	require.ErrorIs(t, err, context.Canceled)
	_, _, err = h.Check(ctx, "a long password", "")
	require.ErrorIs(t, err, context.Canceled)
	leave()
	_, err = h.Hash(context.Background(), "a long password")
	require.NoError(t, err)
}

// Even a stored hash of nothing lets in neither an empty text nor one that is taken for empty.
func TestPassword_EmptyNeverPasses(t *testing.T) {
	h := NewHasher(cheap, 1)
	salt := []byte("0123456789abcdef")
	enc := base64.RawStdEncoding
	stored := "$argon2id$v=19$m=64,t=1,p=1$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(derive(nil, salt, cheap))
	for _, password := range []string{"", "\xff", strings.Repeat("a", 1<<20)} {
		ok, _ := check(t, h, password, stored)
		require.False(t, ok)
	}
}
