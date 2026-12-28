package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

const maxAttrs = 4096

var attrName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

var errAttrs = errors.New("domain: attributes are an object of names and simple values, at most 4096 bytes")

// AttrName says whether a string can be the name of an attribute.
func AttrName(name string) bool { return attrName.MatchString(name) }

// property is what Heimdall itself holds of an attribute. Most have none: the installation names them as it likes.
type property struct {
	// byPerson: only a signed-in person writes it, never a key, and a manager only with the right for this one attribute.
	// It is for an attribute that lets its holder do something in a product.
	byPerson bool
}

var properties = map[string]property{
	"brokkr_publish": {byPerson: true}, // may offer a skill at Brokkr
}

// ByPerson says whether only a signed-in person may write the attribute.
func ByPerson(name string) bool { return properties[name].byPerson }

// ValidAttrs checks a user's attributes and gives the form they are kept in.
func ValidAttrs(raw []byte) (string, error) {
	var in map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&in); err != nil || in == nil {
		return "", errAttrs
	}
	if _, err := d.Token(); err != io.EOF {
		return "", errAttrs
	}
	for name, v := range in {
		switch v.(type) {
		case nil, string, bool, json.Number:
		default:
			return "", errAttrs
		}
		if !AttrName(name) {
			return "", errAttrs
		}
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if err := e.Encode(in); err != nil {
		return "", errAttrs
	}
	s := bytes.TrimSuffix(out.Bytes(), []byte("\n"))
	if len(s) > maxAttrs {
		return "", errAttrs
	}
	return string(s), nil
}
