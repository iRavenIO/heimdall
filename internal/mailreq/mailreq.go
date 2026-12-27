// Package mailreq asks Odin's mail service for a mail. No message holds a plain
// address: a user is named by id, any other address is sealed.
package mailreq

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	// Subject is the command of the mail service.
	Subject = "odin.cmd.mail.send"
	// SealKey is the key that Heimdall may only encrypt with.
	SealKey = "odin-mail-address"
	// SealAAD binds a sealed address of a request. The mail service opens with the same text.
	SealAAD = "odin/mail/address"
)

// The mails Heimdall asks for.
const (
	SignInCode     = "draupnir/signin_code"
	VerifyEmail    = "draupnir/verify_email"
	ResetPassword  = "draupnir/reset_password"
	AccountChanged = "draupnir/account_changed"
	InviteUser     = "draupnir/invite_user"
	InviteMember   = "yggdrasil/invite_member"
)

// A template's variables, and how long its mail is worth sending: as long as what it holds.
var templates = map[string]struct {
	data []string
	life time.Duration
}{
	SignInCode:     {[]string{"code", "client_name"}, 10 * time.Minute},
	VerifyEmail:    {[]string{"link"}, time.Hour},
	ResetPassword:  {[]string{"link"}, 30 * time.Minute},
	AccountChanged: {[]string{"what"}, time.Hour},
	InviteUser:     {[]string{"link"}, time.Hour},
	InviteMember:   {[]string{"link", "role"}, time.Hour},
}

var errRequest = errors.New("mailreq: the request is not one of Heimdall's mails")

// Sealer seals an address.
type Sealer interface {
	Seal(ctx context.Context, key string, plaintext []byte, aad string) (string, error)
}

// Sender publishes requests.
type Sender struct {
	Queue  queue.Publisher
	Sealer Sealer
	Clock  clock.Clock
}

// Mail is one mail to ask for. Exactly one of User and Address is set.
type Mail struct {
	Template string
	User     string // a user's id
	Address  string // an address that is not yet a user's, as typed; it is sealed before it leaves
	Lang     string // for an address
	Data     map[string]string
}

type to struct {
	User          string `json:"user,omitempty"`
	AddressSealed string `json:"address_sealed,omitempty"`
}

type command struct {
	ID        string            `json:"id"`
	Template  string            `json:"template"`
	To        to                `json:"to"`
	Lang      string            `json:"lang,omitempty"`
	Data      map[string]string `json:"data"`
	ExpiresAt string            `json:"expires_at"`
}

// Send publishes the command.
func (s Sender) Send(ctx context.Context, actor queue.Actor, m Mail) error {
	t, known := templates[m.Template]
	if !known || (m.User == "") == (m.Address == "") || strings.Contains(m.User, "@") {
		return errRequest
	}
	data := map[string]string{}
	for _, name := range t.data {
		v, set := m.Data[name]
		if !set {
			return errRequest
		}
		if m.Address != "" && strings.Contains(strings.ToLower(v), strings.ToLower(m.Address)) {
			return errRequest
		}
		data[name] = v
	}
	if len(data) != len(m.Data) {
		return errRequest
	}
	c := command{ID: ids.New("mlr"), Template: m.Template, To: to{User: m.User}, Lang: m.Lang, Data: data,
		ExpiresAt: s.Clock.Now().Add(t.life).UTC().Format("2006-01-02T15:04:05.000Z")}
	if m.Address != "" {
		sealed, err := s.Sealer.Seal(ctx, SealKey, []byte(m.Address), SealAAD)
		if err != nil {
			return err
		}
		c.To.AddressSealed = sealed
	}
	return s.Queue.Publish(ctx, Subject, actor, c)
}
