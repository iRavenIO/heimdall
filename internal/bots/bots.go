// Package bots checks the public keys of bots and the statements that they sign with the private ones.
package bots

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/iRavenIO/heimdall/internal/store"
)

const (
	// mostLife is how long a statement may be good, and skew how far the clock of a program may be off.
	mostLife = time.Minute
	skew     = 30 * time.Second
	// MaxStatement bounds the text of a statement.
	MaxStatement = 4096
	mostJTI      = 128
)

// Why a statement is refused. The owner of the bot reads it, and the caller does not.
const (
	WhyForm      = "form"      // it is no statement, or lacks something
	WhyAlgorithm = "algorithm" // it is signed in a way that no key of the bot has
	WhySignature = "signature" // no key of the bot signed it
	WhyNames     = "names"     // it is of somebody else
	WhyAudience  = "audience"  // it is for another address
	WhyTime      = "time"      // it is too old, too long or of the future
	WhyUsed      = "used"      // it came before
	WhySuspended = "suspended" // the bot may not sign in
)

var errKey = errors.New("bots: no public key that a bot can have")

type jwk struct {
	KTY string `json:"kty"`
	CRV string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// ParseKey reads a public key, Ed25519 or ECDSA P-256, from a JWK, and returns it in the one form in which it is kept, with its
// thumbprint (RFC 7638). A JWK with a private part is refused: nobody may send that.
func ParseKey(raw []byte) (kept, thumbprint string, err error) {
	var all map[string]json.RawMessage
	if json.Unmarshal(raw, &all) != nil || all["d"] != nil || all["k"] != nil {
		return "", "", errKey
	}
	var k jwk
	if json.Unmarshal(raw, &k) != nil {
		return "", "", errKey
	}
	if _, _, err := k.public(); err != nil {
		return "", "", err
	}
	// The members that count, in the order of their names.
	form := map[string]string{"crv": k.CRV, "kty": k.KTY, "x": k.X}
	if k.KTY == "EC" {
		form["y"] = k.Y
	}
	b, err := json.Marshal(form)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(b)
	return string(b), base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func (k jwk) public() (crypto.PublicKey, jwt.SigningMethod, error) {
	part := func(text string) ([]byte, bool) {
		b, err := base64.RawURLEncoding.Strict().DecodeString(text)
		return b, err == nil && len(b) == 32
	}
	x, good := part(k.X)
	if !good {
		return nil, nil, errKey
	}
	switch {
	case k.KTY == "OKP" && k.CRV == "Ed25519":
		return ed25519.PublicKey(x), jwt.SigningMethodEdDSA, nil
	case k.KTY == "EC" && k.CRV == "P-256":
		y, good := part(k.Y)
		if !good {
			return nil, nil, errKey
		}
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
		if err != nil { // it is no point of the curve
			return nil, nil, errKey
		}
		return key, jwt.SigningMethodES256, nil
	}
	return nil, nil, errKey
}

// Statement is what a bot signed: that it is this bot, at this address, now.
type Statement struct {
	// Key is the key that signed it.
	Key store.BotKey
	// Once stands for the statement where it is remembered that it came, for Life.
	Once string
	Life time.Duration
}

type said struct {
	Issuer   string           `json:"iss"`
	Subject  string           `json:"sub"`
	Audience jwt.ClaimStrings `json:"aud"`
	Issued   *jwt.NumericDate `json:"iat"`
	Ends     *jwt.NumericDate `json:"exp"`
	From     *jwt.NumericDate `json:"nbf"`
	ID       string           `json:"jti"`
}

// Checked elsewhere: here the library reads and verifies alone.
func (s said) GetExpirationTime() (*jwt.NumericDate, error) { return s.Ends, nil }
func (s said) GetIssuedAt() (*jwt.NumericDate, error)       { return s.Issued, nil }
func (s said) GetNotBefore() (*jwt.NumericDate, error)      { return s.From, nil }
func (s said) GetIssuer() (string, error)                   { return s.Issuer, nil }
func (s said) GetSubject() (string, error)                  { return s.Subject, nil }
func (s said) GetAudience() (jwt.ClaimStrings, error)       { return s.Audience, nil }

func parser() *jwt.Parser {
	return jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg(), jwt.SigningMethodES256.Alg()}), jwt.WithoutClaimsValidation())
}

// Claimed gives whom a statement names. Nothing of it is proved.
func Claimed(statement string) string {
	var s said
	if len(statement) > MaxStatement {
		return ""
	}
	if _, _, err := parser().ParseUnverified(statement, &s); err != nil {
		return ""
	}
	return s.Subject
}

// Check judges a statement of a bot by its keys. why is empty for a good one, which the caller must still take once.
func Check(statement, bot, audience string, keys []store.BotKey, now time.Time) (out Statement, why string) {
	if len(statement) > MaxStatement {
		return out, WhyForm
	}
	token, _, err := parser().ParseUnverified(statement, &said{})
	if err != nil {
		return out, WhyForm
	}
	var s said
	found, tried := false, false
	for _, key := range keys {
		if id, named := token.Header["kid"]; named && id != key.ID && id != key.Thumbprint {
			continue
		}
		var k jwk
		if json.Unmarshal([]byte(key.JWK), &k) != nil {
			continue
		}
		public, method, err := k.public()
		if err != nil || token.Method.Alg() != method.Alg() {
			continue
		}
		tried, s = true, said{}
		if _, err := parser().ParseWithClaims(statement, &s, func(*jwt.Token) (any, error) { return public, nil }); err == nil {
			out.Key, found = key, true
			break
		}
	}
	switch {
	case !found && !tried && len(keys) > 0:
		return out, WhyAlgorithm
	case !found:
		return out, WhySignature
	case s.Issued == nil || s.Ends == nil || s.ID == "" || len(s.ID) > mostJTI:
		return out, WhyForm
	case s.Issuer != bot || s.Subject != bot:
		return out, WhyNames
	case !slices.Equal(s.Audience, jwt.ClaimStrings{audience}):
		return out, WhyAudience
	}
	life := s.Ends.Sub(s.Issued.Time)
	if life <= 0 || life > mostLife || s.Issued.After(now.Add(skew)) || !now.Before(s.Ends.Add(skew)) || s.From != nil && s.From.After(now.Add(skew)) {
		return out, WhyTime
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{bot, s.ID}, "\n")))
	out.Once, out.Life = hex.EncodeToString(sum[:]), s.Ends.Add(skew).Sub(now)+time.Second
	return out, ""
}
