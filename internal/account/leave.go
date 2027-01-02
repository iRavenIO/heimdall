package account

import (
	"time"

	"github.com/iRavenIO/heimdall/internal/store"
)

// LeaveBody is a standing leave as the person and the administrators see it.
type LeaveBody struct {
	ID         string   `json:"id"`
	Client     string   `json:"client"`
	ClientName string   `json:"client_name"`
	Name       string   `json:"name"`
	Digest     *string  `json:"digest"`
	Scopes     []string `json:"scopes"`
	Created    string   `json:"created_at"`
	Until      string   `json:"until"`
	LastUsed   *string  `json:"last_used_at"`
}

// ShownLeaves gives the bodies of leaves.
func ShownLeaves(all ...store.Leave) []LeaveBody {
	out := []LeaveBody{}
	for _, l := range all {
		b := LeaveBody{ID: l.ID, Client: l.Client, ClientName: l.ClientName, Name: l.Name, Scopes: l.Scopes,
			Created: l.Created.Format(time.RFC3339), Until: l.Until.Format(time.RFC3339)}
		if l.Digest != "" {
			b.Digest = &l.Digest
		}
		if !l.LastUsed.IsZero() {
			last := l.LastUsed.Format(time.RFC3339)
			b.LastUsed = &last
		}
		out = append(out, b)
	}
	return out
}
