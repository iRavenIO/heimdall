package domain

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/odin/pkg/signing"
)

// SigningUses is the setting with what the services take signing keys for. Each entry is one SigningUse as JSON. A
// service that wants a new use adds a line: no code of Heimdall knows a service or a use.
const SigningUses = "heimdall.signing.uses"

// The limits of a signing key and of a use.
const (
	MostSigningUses = 50
	MaxSigningDays  = 366 // a signing key ends after a year at the latest
	maxSigningText  = 200
	minSecretBytes  = 16
	maxSecretBytes  = 64
	// MostSigningKeys is how many signing keys that work one owner has.
	MostSigningKeys = 20
	signingIDPrefix = "ODSK"
)

// SigningUse is one thing that a service takes signing keys for.
type SigningUse struct {
	// Service is the one service that can read the secrets of this use.
	Service string `json:"service"`
	// Use is the service's own word for it.
	Use string `json:"use"`
	// IDForm is the form of the public id, which the caller sends: ODSK and a fixed number of capital letters and digits,
	// "ODSK[0-9A-Z]{16}". S3 tools want 20 characters in all.
	IDForm string `json:"id_form"`
	// SecretBytes is how many random bytes the secret is made of.
	SecretBytes int `json:"secret_bytes"`
	// MaxDays is the longest life of a key of this use.
	MaxDays int `json:"max_days"`
	// Text tells a person on the page what such a key is for.
	Text string `json:"text"`
}

// DefaultSigningUses is the first content of the setting.
func DefaultSigningUses() []string {
	return []string{`{"service":"muninn","use":"s3","id_form":"ODSK[0-9A-Z]{16}","secret_bytes":30,"max_days":365,` +
		`"text":"Signs the requests of S3 tools to the files of Muninn."}`}
}

var signingIDForm = regexp.MustCompile(`^ODSK\[0-9A-Z\]\{([0-9]{2})\}$`)

// idLength reads the number of characters after ODSK from the form of a public id.
func idLength(form string) (int, bool) {
	m := signingIDForm.FindStringSubmatch(form)
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	return n, n >= 12 && n <= 60
}

// ParseSigningUse reads one entry of the setting.
func ParseSigningUse(line string) (SigningUse, error) {
	var u SigningUse
	d := json.NewDecoder(bytes.NewReader([]byte(line)))
	d.DisallowUnknownFields()
	if err := d.Decode(&u); err != nil || d.More() {
		return SigningUse{}, fmt.Errorf("not one object with service, use, id_form, secret_bytes, max_days and text")
	}
	_, form := idLength(u.IDForm)
	switch {
	case !signing.ValidService(u.Service):
		return SigningUse{}, fmt.Errorf("service is not the name of a product")
	case !signing.ValidUse(u.Use):
		return SigningUse{}, fmt.Errorf("use is not a small letter and up to 31 small letters, digits and underscores")
	case !form:
		return SigningUse{}, fmt.Errorf("id_form is not ODSK[0-9A-Z]{n} with n from 12 to 60")
	case u.SecretBytes < minSecretBytes || u.SecretBytes > maxSecretBytes:
		return SigningUse{}, fmt.Errorf("secret_bytes is not from %d to %d", minSecretBytes, maxSecretBytes)
	case u.MaxDays < 1 || u.MaxDays > MaxSigningDays:
		return SigningUse{}, fmt.Errorf("max_days is not from 1 to %d", MaxSigningDays)
	case u.Text == "" || utf8.RuneCountInString(u.Text) > maxSigningText || strings.ContainsFunc(u.Text, unicode.IsControl):
		return SigningUse{}, fmt.Errorf("text is empty, longer than %d characters or has a control character", maxSigningText)
	}
	return u, nil
}

// ParseSigningUses reads the setting. An entry that is wrong, or that names a service and a use a second time, is left
// out: the uses that are right keep working. wrong tells which entries were left out and why, for the log.
func ParseSigningUses(lines []string) (uses []SigningUse, wrong []string) {
	seen := map[string]bool{}
	for i, line := range lines {
		u, err := ParseSigningUse(line)
		if err == nil && seen[u.Service+"/"+u.Use] {
			err = fmt.Errorf("the service and the use are there twice")
		}
		if err != nil || len(uses) == MostSigningUses {
			if err == nil {
				err = fmt.Errorf("more than %d uses", MostSigningUses)
			}
			wrong = append(wrong, fmt.Sprintf("entry %d: %s", i+1, err))
			continue
		}
		seen[u.Service+"/"+u.Use] = true
		uses = append(uses, u)
	}
	return uses, wrong
}

// SigningUseOf finds the use of a service in the setting.
func SigningUseOf(lines []string, service, use string) (SigningUse, bool) {
	uses, _ := ParseSigningUses(lines)
	for _, u := range uses {
		if u.Service == service && u.Use == use {
			return u, true
		}
	}
	return SigningUse{}, false
}

const idLetters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// NewPublicID makes the public id of a signing key in the form of the use: what the caller sends, and no secret.
func (u SigningUse) NewPublicID() string {
	n, _ := idLength(u.IDForm)
	out := []byte(signingIDPrefix)
	buf := make([]byte, 1)
	for len(out) < len(signingIDPrefix)+n {
		_, _ = rand.Read(buf) // never fails
		// 252 is the largest multiple of 36 under 256: a byte above it would favour the first letters.
		if buf[0] < 252 {
			out = append(out, idLetters[int(buf[0])%len(idLetters)])
		}
	}
	return string(out)
}

// NewSecret makes the secret of a signing key of the use. It is shown once, sealed for the service, and never kept
// in the clear.
func (u SigningUse) NewSecret() string {
	b := make([]byte, u.SecretBytes)
	_, _ = rand.Read(b) // never fails
	return "odss_" + base64.RawURLEncoding.EncodeToString(b)
}

// SigningEnd says whether a key of the use that is made now may end then: after now, and within the days of the use.
func (u SigningUse) SigningEnd(now, end time.Time) bool {
	return end.After(now) && !end.After(now.Add(time.Duration(u.MaxDays)*24*time.Hour))
}
