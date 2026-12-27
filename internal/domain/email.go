package domain

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// The longest address and local part that mail carries (RFC 5321), in bytes.
const (
	maxAddress = 254
	maxLocal   = 64
)

// ErrAddress says that a text is not an address. It never holds the text.
var ErrAddress = errors.New("domain: not an email address")

// Address is an email address as it is kept and as it is compared.
type Address struct {
	Shown string // as the user typed it, without the space around it
	Norm  string // NFC, lower case
}

// ParseAddress reads an address. Anything that could name a second recipient or hide a character is refused.
func ParseAddress(text string) (Address, error) {
	if len(text) > 4*maxAddress || !utf8.ValidString(text) {
		return Address{}, ErrAddress
	}
	shown := strings.Trim(text, " \t\r\n")
	a := Address{Shown: shown, Norm: norm.NFC.String(strings.ToLower(norm.NFC.String(shown)))}
	for _, form := range []string{a.Shown, a.Norm} {
		local, host, found := strings.Cut(form, "@")
		if !found || local == "" || len(local) > maxLocal || len(form) > maxAddress || strings.Contains(host, "@") ||
			strings.Contains("."+host+".", "..") || strings.ContainsAny(form, "<>()[]\\,;:\"") ||
			strings.ContainsFunc(form, hidden) {
			return Address{}, ErrAddress
		}
	}
	return a, nil
}

// hidden says whether a character is a space, a control or otherwise not to be seen.
func hidden(r rune) bool { return unicode.IsSpace(r) || !unicode.IsGraphic(r) }
