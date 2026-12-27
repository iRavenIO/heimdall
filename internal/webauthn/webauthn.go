// Package webauthn is the passkeys of W3C WebAuthn, done by github.com/go-webauthn/webauthn.
package webauthn

import (
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// MaxResponse is the most an answer of an authenticator may take.
const MaxResponse = 12 << 10

// ErrRefused is every reason to refuse an answer. The reasons are not told apart, so that none is repeated.
var ErrRefused = errors.New("webauthn: the answer is refused")

// Credential is what is kept of a passkey.
type Credential struct {
	ID             []byte
	PublicKey      []byte // the COSE key; it says the algorithm
	SignCount      uint32
	BackupEligible bool
	Transports     []string
}

// Usable says whether passkeys can work at a base address: WebAuthn takes a host name as the relying party, and
// no network address.
func Usable(base string) bool {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return false
	}
	_, err = netip.ParseAddr(u.Hostname())
	return err != nil
}

// Party is the installation as a relying party.
type Party struct{ w *webauthn.WebAuthn }

// New makes the party of a base address: its host is the relying party id, and its origin the one accepted.
func New(base string) (Party, error) {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return Party{}, errors.New("webauthn: the base address has no host")
	}
	w, err := webauthn.New(&webauthn.Config{RPID: u.Hostname(), RPDisplayName: "Odin",
		RPOrigins: []string{u.Scheme + "://" + strings.ToLower(u.Host)}})
	return Party{w}, err
}

type user struct {
	id, name, display string
	credentials       []webauthn.Credential
}

func (u user) WebAuthnID() []byte                         { return []byte(u.id) }
func (u user) WebAuthnName() string                       { return u.name }
func (u user) WebAuthnDisplayName() string                { return u.display }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func record(c Credential) webauthn.Credential {
	return webauthn.Credential{ID: c.ID, PublicKey: c.PublicKey,
		Flags:         webauthn.CredentialFlags{BackupEligible: c.BackupEligible},
		Authenticator: webauthn.Authenticator{SignCount: c.SignCount}}
}

func pack(options any, session *webauthn.SessionData) (json.RawMessage, string, error) {
	o, err := json.Marshal(options)
	if err != nil {
		return nil, "", err
	}
	s, err := json.Marshal(session)
	return o, string(s), err
}

// RequestOptions asks for any passkey of this party, with the user verified. The second value is what Assert
// needs of this call; it holds the challenge.
func (p Party) RequestOptions() (json.RawMessage, string, error) {
	options, session, err := p.w.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	return pack(options, session)
}

// CreationOptions asks for a new passkey of a user, found by the authenticator alone.
func (p Party) CreationOptions(id, name, display string, present [][]byte) (json.RawMessage, string, error) {
	exclude := []protocol.CredentialDescriptor{}
	for _, c := range present {
		exclude = append(exclude, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: c})
	}
	options, session, err := p.w.BeginRegistration(user{id: id, name: name, display: display},
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		}), webauthn.WithExclusions(exclude))
	if err != nil {
		return nil, "", err
	}
	return pack(options, session)
}

func read(session string, response []byte) (webauthn.SessionData, error) {
	var s webauthn.SessionData
	if len(response) == 0 || len(response) > MaxResponse {
		return s, ErrRefused
	}
	return s, json.Unmarshal([]byte(session), &s)
}

// guard turns a panic on a hostile answer into a refusal.
func guard(err *error) {
	if recover() != nil {
		*err = ErrRefused
	}
}

// Register checks the answer to CreationOptions for the same user.
func (p Party) Register(session, id string, response []byte) (out Credential, err error) {
	defer guard(&err)
	s, err := read(session, response)
	if err != nil {
		return out, ErrRefused
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return out, ErrRefused
	}
	c, err := p.w.CreateCredential(user{id: id}, s, parsed)
	if err != nil {
		return out, ErrRefused
	}
	out = Credential{ID: c.ID, PublicKey: c.PublicKey, SignCount: c.Authenticator.SignCount,
		BackupEligible: c.Flags.BackupEligible, Transports: []string{}}
	for _, t := range c.Transport {
		// Only the names of the standard are kept, so that nothing the caller wrote is.
		switch t {
		case protocol.USB, protocol.NFC, protocol.BLE, protocol.Internal, protocol.Hybrid, protocol.SmartCard:
			out.Transports = append(out.Transports, string(t))
		}
	}
	return out, nil
}

// Assert checks the answer to RequestOptions. find reads the passkey of the credential the answer names, with
// the user it belongs to. It gives the new signature counter. A counter that did not move on is refused: the
// authenticator may have been copied.
func (p Party) Assert(session string, response []byte,
	find func(credential []byte) (Credential, string, error)) (count uint32, err error) {
	defer guard(&err)
	s, err := read(session, response)
	if err != nil {
		return 0, ErrRefused
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return 0, ErrRefused
	}
	var failed error
	c, err := p.w.ValidateDiscoverableLogin(func(raw, handle []byte) (webauthn.User, error) {
		kept, owner, e := find(raw)
		if e != nil {
			failed = e
			return nil, e
		}
		if string(handle) != owner {
			return nil, ErrRefused
		}
		return user{id: owner, credentials: []webauthn.Credential{record(kept)}}, nil
	}, s, parsed)
	switch {
	case failed != nil:
		return 0, failed
	case err != nil || c.Authenticator.CloneWarning:
		return 0, ErrRefused
	}
	return c.Authenticator.SignCount, nil
}
