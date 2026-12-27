package domain

import (
	"encoding/json"
	"strconv"
	"strings"
)

// AttributeNames is the setting that names the attributes other products see.
const AttributeNames = "heimdall.token.attribute_names"

// PublishedAttrs picks the named attributes, as a token and the published record of a user carry them. Both
// carry text, so numbers and booleans are written as text.
func PublishedAttrs(attributes string, names []string) map[string]string {
	var all map[string]any
	d := json.NewDecoder(strings.NewReader(attributes))
	d.UseNumber()
	if len(names) == 0 || d.Decode(&all) != nil {
		return nil
	}
	out := map[string]string{}
	for _, name := range names {
		switch v := all[name].(type) {
		case string:
			out[name] = v
		case json.Number:
			out[name] = v.String()
		case bool:
			out[name] = strconv.FormatBool(v)
		}
	}
	return out
}
