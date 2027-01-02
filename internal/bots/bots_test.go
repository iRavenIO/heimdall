package bots

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/store"
)

const (
	bot      = "usr_01JZZZZZZZZZZZZZZZZZZZZZZA"
	audience = "https://odin.test.invalid/heimdall/token"
)

var now = time.Unix(1798900000, 0)

func edKey(t *testing.T, id string) (ed25519.PrivateKey, store.BotKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	kept, print, err := ParseKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(public) + `","use":"sig"}`))
	require.NoError(t, err)
	return private, store.BotKey{ID: id, JWK: kept, Thumbprint: print}
}

func claims(change jwt.MapClaims) jwt.MapClaims {
	c := jwt.MapClaims{"iss": bot, "sub": bot, "aud": audience, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "one"}
	maps.Copy(c, change)
	maps.DeleteFunc(c, func(_ string, v any) bool { return v == nil })
	return c
}

func signed(t *testing.T, method jwt.SigningMethod, key any, c jwt.MapClaims, header ...string) string {
	t.Helper()
	token := jwt.NewWithClaims(method, c)
	for i := 0; i < len(header); i += 2 {
		token.Header[header[i]] = header[i+1]
	}
	text, err := token.SignedString(key)
	require.NoError(t, err)
	return text
}

// The vectors were made with the crypto module of Node.js, which shares no code with what is tested.
func TestCheck_VectorsOfAnotherLibrary(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	var file struct {
		Bot, Audience string
		Now           int64
		Vectors       []struct {
			Name, Thumbprint, Statement string
			Key                         json.RawMessage
		}
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Len(t, file.Vectors, 2)
	for i, v := range file.Vectors {
		kept, print, err := ParseKey(v.Key)
		require.NoError(t, err, v.Name)
		require.Equal(t, v.Thumbprint, print, v.Name)
		keys := []store.BotKey{{ID: v.Name, JWK: kept, Thumbprint: print}}
		got, why := Check(v.Statement, file.Bot, file.Audience, keys, time.Unix(file.Now, 0))
		require.Empty(t, why, v.Name)
		require.Equal(t, v.Name, got.Key.ID)
		require.Equal(t, file.Bot, Claimed(v.Statement))
		other, _, err := ParseKey(file.Vectors[1-i].Key)
		require.NoError(t, err)
		_, why = Check(v.Statement, file.Bot, file.Audience, []store.BotKey{{JWK: other}}, time.Unix(file.Now, 0))
		require.Equal(t, WhyAlgorithm, why, v.Name)
	}
}

func TestCheck_Refusals(t *testing.T) {
	private, key := edKey(t, "bky_a")
	stranger, _ := edKey(t, "bky_b")
	good := signed(t, jwt.SigningMethodEdDSA, private, claims(nil))
	public, err := base64.RawURLEncoding.DecodeString(strings.Split(strings.SplitAfter(key.JWK, `"x":"`)[1], `"`)[0])
	require.NoError(t, err)
	unix := func(d time.Duration) int64 { return now.Add(d).Unix() }
	sign := func(change jwt.MapClaims, header ...string) string {
		return signed(t, jwt.SigningMethodEdDSA, private, claims(change), header...)
	}
	for name, c := range map[string]struct{ statement, why string }{
		"good":                    {good, ""},
		"named by its key":        {sign(nil, "kid", "bky_a"), ""},
		"named by its thumbprint": {sign(nil, "kid", key.Thumbprint), ""},
		"a list of one audience":  {sign(jwt.MapClaims{"aud": []string{audience}}), ""},
		"a clock behind":          {sign(jwt.MapClaims{"iat": unix(-85 * time.Second), "exp": unix(-25 * time.Second)}), ""},
		"a clock ahead":           {sign(jwt.MapClaims{"iat": unix(25 * time.Second), "exp": unix(85 * time.Second)}), ""},

		"empty":              {"", WhyForm},
		"no token":           {"a.b.c", WhyForm},
		"too long":           {good + strings.Repeat("a", MaxStatement), WhyForm},
		"alg none":           {signed(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, claims(nil)), WhyAlgorithm},
		"the public as HMAC": {signed(t, jwt.SigningMethodHS256, public, claims(nil)), WhyAlgorithm},
		"the key of another": {signed(t, jwt.SigningMethodEdDSA, stranger, claims(nil)), WhySignature},
		"another kid":        {sign(nil, "kid", "bky_b"), WhyAlgorithm},
		"a changed claim":    {strings.Split(good, ".")[0] + "." + strings.Split(sign(jwt.MapClaims{"jti": "two"}), ".")[1] + "." + strings.Split(good, ".")[2], WhySignature},
		"another issuer":     {sign(jwt.MapClaims{"iss": "usr_other"}), WhyNames},
		"another subject":    {sign(jwt.MapClaims{"sub": "usr_other"}), WhyNames},
		"another audience":   {sign(jwt.MapClaims{"aud": "https://odin.test.invalid/heimdall/v1/bots/register"}), WhyAudience},
		"two audiences":      {sign(jwt.MapClaims{"aud": []string{audience, "x"}}), WhyAudience},
		"no audience":        {sign(jwt.MapClaims{"aud": nil}), WhyAudience},
		"no jti":             {sign(jwt.MapClaims{"jti": nil}), WhyForm},
		"no iat":             {sign(jwt.MapClaims{"iat": nil}), WhyForm},
		"no exp":             {sign(jwt.MapClaims{"exp": nil}), WhyForm},
		"old":                {sign(jwt.MapClaims{"iat": unix(-90 * time.Second), "exp": unix(-30 * time.Second)}), WhyTime},
		"of the future":      {sign(jwt.MapClaims{"iat": unix(31 * time.Second), "exp": unix(60 * time.Second)}), WhyTime},
		"good for too long":  {sign(jwt.MapClaims{"exp": unix(61 * time.Second)}), WhyTime},
		"ends before":        {sign(jwt.MapClaims{"exp": unix(-time.Second)}), WhyTime},
		"not yet":            {sign(jwt.MapClaims{"nbf": unix(45 * time.Second)}), WhyTime},
	} {
		_, why := Check(c.statement, bot, audience, []store.BotKey{key}, now)
		require.Equal(t, c.why, why, name)
	}
	_, why := Check(good, bot, audience, nil, now)
	require.Equal(t, WhySignature, why, "a bot without a key")
}

func TestCheck_OnceIsOfTheBot(t *testing.T) {
	private, key := edKey(t, "bky_a")
	one, why := Check(signed(t, jwt.SigningMethodEdDSA, private, claims(nil)), bot, audience, []store.BotKey{key}, now)
	require.Empty(t, why)
	require.Greater(t, one.Life, 90*time.Second, "it is remembered for as long as it is good")
	other := strings.Replace(bot, "ZZA", "ZZB", 1)
	two, why := Check(signed(t, jwt.SigningMethodEdDSA, private, claims(jwt.MapClaims{"iss": other, "sub": other})), other, audience, []store.BotKey{key}, now)
	require.Empty(t, why)
	require.NotEqual(t, one.Once, two.Once)
}

func TestParseKey(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	point, err := private.PublicKey.Bytes()
	require.NoError(t, err)
	b64 := base64.RawURLEncoding.EncodeToString
	x, y := b64(point[1:33]), b64(point[33:])
	kept, _, err := ParseKey([]byte(`{"y":"` + y + `","x":"` + x + `","crv":"P-256","kty":"EC","kid":"mine","alg":"ES256"}`))
	require.NoError(t, err)
	require.Equal(t, `{"crv":"P-256","kty":"EC","x":"`+x+`","y":"`+y+`"}`, kept)
	text := signed(t, jwt.SigningMethodES256, crypto.Signer(private), claims(nil))
	_, why := Check(text, bot, audience, []store.BotKey{{ID: "bky_a", JWK: kept}}, now)
	require.Empty(t, why)
	for name, raw := range map[string]string{
		"nothing": ``, "null": `null`, "a list": `[]`,
		"a private part": `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","d":"` + x + `"}`,
		"a secret":       `{"kty":"oct","k":"` + x + `"}`,
		"no point":       `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + x + `"}`,
		"another curve":  `{"kty":"EC","crv":"P-384","x":"` + x + `","y":"` + y + `"}`,
		"short":          `{"kty":"OKP","crv":"Ed25519","x":"` + b64(point[1:32]) + `"}`,
		"padded":         `{"kty":"OKP","crv":"Ed25519","x":"` + x + `="}`,
		"RSA":            `{"kty":"RSA","n":"AQAB","e":"AQAB"}`,
	} {
		_, _, err := ParseKey([]byte(raw))
		require.Error(t, err, name)
	}
}
