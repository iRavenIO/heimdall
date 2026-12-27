package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"unicode/utf8"
)

// mostDescribed is how many attributes a deployment describes.
const mostDescribed = 20

// Described is an attribute of a user that the deployment describes, so that a page shows a switch or a field with
// words and not a bare name.
type Described struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Type  string `json:"type"` // boolean, text or number
}

// ParseDescribed reads the list that the deployment gives.
func ParseDescribed(raw []byte) ([]Described, error) {
	wrong := errors.New("domain: at most 20 attributes, each with a name, a label and the type boolean, text or number")
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var out []Described
	if err := d.Decode(&out); err != nil || len(out) > mostDescribed {
		return nil, wrong
	}
	seen := map[string]bool{}
	for _, one := range out {
		if !AttrName(one.Name) || seen[one.Name] || one.Label == "" || utf8.RuneCountInString(one.Label) > 100 ||
			!slices.Contains([]string{"boolean", "text", "number"}, one.Type) {
			return nil, wrong
		}
		seen[one.Name] = true
	}
	return out, nil
}
