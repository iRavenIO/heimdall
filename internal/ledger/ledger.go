// Package ledger tells Vör, the ledger of the installation, of what Heimdall did. It sends ids, names from closed lists and numbers,
// and never an address, a name of a person, a password, a token or a secret.
package ledger

import (
	"context"
	"errors"
	"time"

	"github.com/iRavenIO/aviary/go/record"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/vor/send"
	"github.com/iRavenIO/vor/tell"
)

// The acts that Heimdall tells of.
const (
	SignedIn            = "signin.ok"
	SignInFailed        = "signin.failed"
	SessionEnded        = "session.ended"
	MemberChanged       = "member.changed"
	GrantGiven          = "grant.given"
	GrantEnded          = "grant.ended"
	UserChanged         = "user.changed"
	KeyCreated          = "key.created"
	KeyRevoked          = "key.revoked"
	SignInChanged       = "signin_setting.changed"
	CredentialGiven     = "credential.given"
	CredentialEnded     = "credential.ended"
	LeaveGiven          = "leave.given"
	LeaveUsed           = "leave.used"
	LeaveEnded          = "leave.ended"
	RegistrationGiven   = "registration.given"
	RegistrationChanged = "registration.changed"
	RegistrationEnded   = "registration.ended"
	SigningKeyCreated   = "signing_key.created"
	SigningKeyEnded     = "signing_key.ended"
)

// mostNames bounds a list in a record: a record that is too long could not be written, and the act would be refused for it.
const mostNames = 64

// Teller is what the package needs of tell.Teller.
type Teller interface {
	Around(ctx context.Context, e send.Event, do func(end *send.Event) error) error
	After(ctx context.Context, events ...send.Event)
}

// Ledger builds the events. Without a Teller it tells nobody.
type Ledger struct {
	Teller Teller
	// Installation is the id of the tenant: it vouches for whoever an event names.
	Installation string
}

var errNothing = errors.New("ledger: the act changed nothing")

// around does an act between its two records. act says whether anything was done; if not, the record ends with an error. After an
// error of a store nobody knows whether the act was done, and the record stays without an end.
func (l Ledger) around(ctx context.Context, e send.Event, act func(end *send.Event) (bool, error)) (bool, error) {
	if l.Teller == nil {
		return act(&e)
	}
	done := false
	err := l.Teller.Around(ctx, e, func(end *send.Event) error {
		var err error
		switch done, err = act(end); {
		case err == nil && !done:
			return errNothing
		case err == nil, errors.As(err, new(*errs.Error)):
			return err
		}
		return tell.Unsure(err)
	})
	if errors.Is(err, errNothing) {
		return false, nil
	}
	return done, err
}

func (l Ledger) after(ctx context.Context, events ...send.Event) {
	if l.Teller != nil && len(events) > 0 {
		l.Teller.After(ctx, events...)
	}
}

// by names who acts in this request. Work in the background and the files of the deployment act as the system.
func (l Ledger) by(ctx context.Context) *record.Actor {
	switch c := credential.From(ctx); {
	case c.Kind == credential.User && c.User != "":
		return l.person(c.User)
	case c.Kind == credential.Key && c.Key != "":
		return &record.Actor{Kind: "key", ID: c.Key, VouchedBy: "odin", VoucherID: l.Installation}
	case c.Kind == credential.Run && c.User != "":
		return l.person(c.User)
	}
	return l.system()
}

func (l Ledger) person(id string) *record.Actor {
	return &record.Actor{Kind: "person", ID: id, VouchedBy: "odin", VoucherID: l.Installation}
}

func (l Ledger) system() *record.Actor {
	return &record.Actor{Kind: "system", VouchedBy: "odin", VoucherID: l.Installation}
}

// Session is a new session of a user.
type Session struct {
	ID, User, Client string
	Methods          []string
}

// SignedIn makes a session between two records.
func (l Ledger) SignedIn(ctx context.Context, s Session, open func() error) error {
	_, err := l.around(ctx, send.Event{Action: SignedIn, Actor: l.person(s.User), Targets: to("session", s.ID, "user", s.User),
		Attrs: attrs(text("client", s.Client), names("methods", s.Methods))}, func(*send.Event) (bool, error) { return true, open() })
	return err
}

// Failed tells of a sign-in that failed. user is empty when nobody has the address.
func (l Ledger) Failed(ctx context.Context, user, reason string) {
	l.after(ctx, send.Event{Action: SignInFailed, Actor: l.system(), Targets: to("user", user), Attrs: attrs(text("reason", reason))})
}

// Ended tells of sessions that ended. It never refuses one: whoever signs out is signed out.
func (l Ledger) Ended(ctx context.Context, user string, sessions []string) {
	var events []send.Event
	for _, id := range sessions {
		events = append(events, send.Event{Action: SessionEnded, SourceID: "ended." + id, Actor: l.by(ctx), Targets: to("session", id, "user", user)})
	}
	l.after(ctx, events...)
}

// Credential is what a run gets to act for a user.
type Credential struct {
	Run, Service, User, Parent string
	Leave                      string // the standing leave that it came from
	Scopes                     []string
	Ends                       time.Time
}

// Given gives a run its credential between two records.
func (l Ledger) Given(ctx context.Context, c Credential, give func() error) error {
	_, err := l.around(ctx, send.Event{Action: CredentialGiven, Actor: l.by(ctx), Targets: to("run", c.Run, "user", c.User, "leave", c.Leave),
		Attrs: attrs(text("service", c.Service), text("parent", c.Parent), names("scopes", c.Scopes), when("ends_at", c.Ends))},
		func(*send.Event) (bool, error) { return true, give() })
	return err
}

// to builds targets from pairs of a type and an id, and leaves out an empty id.
func to(pairs ...string) (out []record.Target) {
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out = append(out, record.Target{Type: pairs[i], ID: pairs[i+1]})
		}
	}
	return out
}

func several(kind string, ids []string) (out []record.Target) {
	for _, id := range ids[:min(len(ids), mostNames)] {
		out = append(out, record.Target{Type: kind, ID: id})
	}
	return out
}

// attrs leaves out the fields without a name, which is how the helpers below say that there is nothing to say.
func attrs(fields ...record.Member) record.Value {
	var kept []record.Member
	for _, f := range fields {
		if f.Name != "" {
			kept = append(kept, f)
		}
	}
	return record.ObjectValue(kept...)
}

func text(name, value string) record.Member {
	if value == "" {
		return record.Member{}
	}
	return record.Field(name, record.TextValue(value))
}

func when(name string, at time.Time) record.Member {
	if at.IsZero() {
		return record.Member{}
	}
	return record.Field(name, record.WholeValue(at.UnixMilli()))
}

// names lists them, or says only how many there are.
func names(name string, all []string) record.Member {
	if len(all) > mostNames {
		return record.Field(name+"_count", record.WholeValue(int64(len(all))))
	}
	var values []record.Value
	for _, v := range all {
		values = append(values, record.TextValue(v))
	}
	return record.Field(name, record.ArrayValue(values...))
}
