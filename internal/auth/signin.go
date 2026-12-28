package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/heimdall/internal/webauthn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	maxBody = 16 << 10

	policy          = "heimdall.registration.policy"
	passwordOn      = "heimdall.signin.password.enabled"
	emailCodeOn     = "heimdall.signin.email_code.enabled"
	verificationOn  = "heimdall.signin.require_verified_email"
	mailHost        = "odin.resource.mail.host"
	directScopeText = "openid email profile"
)

type effective struct {
	txn.Settings
	passkeys bool
}

// Effective is the settings as they act at a base address: what needs mail is off while mail is not set up, and
// passkeys are off where the address has no host name.
func Effective(s txn.Settings, base string) txn.Settings { return effective{s, webauthn.Usable(base)} }

// Text is the value that holds. Registration for everybody needs verified addresses, or anybody could find out
// who has an account and take an address that is not theirs: without them only invitations let in.
func (e effective) Text(name string) string {
	v := e.Settings.Text(name)
	if name == policy && v == "open" && !e.Bool(verificationOn) {
		return "invite"
	}
	return v
}

// Bool is the value that holds.
func (e effective) Bool(name string) bool {
	v := e.Settings.Bool(name)
	if v && (name == verificationOn || name == emailCodeOn) {
		return mailSetUp(e.Settings)
	}
	return v && (name != passkeyOn || e.passkeys)
}

// Ways are the ways of signing in, beside providers, that are switched on.
func Ways(s txn.Settings) store.Ways {
	return store.Ways{Password: s.Bool(passwordOn), Passkey: s.Bool(passkeyOn), EmailCode: s.Bool(emailCodeOn)}
}

// network is who the caller's network address is to a throttle. Only the trusted proxy's word is taken.
func (h *Handlers) network(r *http.Request) string {
	return throttle.Network(httpx.ClientAddress(r, h.Proxies))
}

func mailSetUp(s txn.Settings) bool { return s.Text(mailHost) != "" }

// decode reads a JSON body. Another content type is refused, so that a form of another page cannot be one.
func decode(r *http.Request, v any) error {
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return errs.New("invalid_request")
	}
	return httpx.Decode(r, v, maxBody)
}

func limited(retry time.Duration) error {
	return errs.New("rate_limited", map[string]any{"retry_after": max(1, int(retry.Seconds()))})
}

// body is what every transaction route answers.
func (h *Handlers) body(ctx context.Context, t txn.Transaction) (txn.Body, error) {
	client, found, err := h.Txns.Facts.SignInClient(ctx, t.Client)
	if err != nil {
		return txn.Body{}, err
	}
	if !found {
		return txn.Body{}, errs.New("transaction_expired")
	}
	// Also for a program that signs in directly: it opens the pages in the browser of the system for a provider.
	providers, err := h.Users.Providers(ctx)
	if err != nil {
		return txn.Body{}, err
	}
	return txn.Answer(t, client, providers, h.Settings), nil
}

func (h *Handlers) answer(w http.ResponseWriter, r *http.Request, t txn.Transaction) error {
	b, err := h.body(r.Context(), t)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, b)
}

// start is POST /heimdall/v1/signin/start.
func (h *Handlers) start(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ClientID string `json:"client_id"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.ClientID == "" {
		return httpx.Invalid("client_id")
	}
	ok, retry, err := h.Limits.SignInStart(r.Context(), httpx.ClientAddress(r, h.Proxies))
	if err != nil {
		return err
	}
	if !ok {
		return limited(retry)
	}
	t, err := h.Txns.Start(r.Context(), in.ClientID, txn.ModeDirect, nil, "")
	if err != nil {
		return err
	}
	b, err := h.body(r.Context(), t)
	if err != nil {
		return err
	}
	b.Secret = t.Secret
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, b)
}

// proof is what the body of a route says about its transaction. Every such body embeds it.
type proof struct {
	Transaction string `json:"transaction"`
	Secret      string `json:"transaction_secret"`
}

// own reads a transaction for a caller who acts on it. Every route that takes a transaction goes through it
// before it does anything else with one. To a caller who does not hold it, it is no transaction at all.
func (h *Handlers) own(r *http.Request, p proof) (txn.Transaction, error) {
	t, err := h.Txns.Get(r.Context(), p.Transaction)
	if err == nil && !t.HeldBy(cookie(r, txnCookie), p.Secret) {
		return txn.Transaction{}, errs.New("transaction_expired")
	}
	return t, err
}

func (h *Handlers) show(w http.ResponseWriter, r *http.Request, p proof) error {
	t, err := h.own(r, p)
	if err != nil {
		return err
	}
	return h.answer(w, r, t)
}

// transaction is GET /heimdall/v1/signin/transaction/{id}, for a page. It has no place for a secret, so it reads
// none of mode direct.
func (h *Handlers) transaction(w http.ResponseWriter, r *http.Request) error {
	return h.show(w, r, proof{Transaction: r.PathValue("id")})
}

// state is POST /heimdall/v1/signin/transaction, for a program.
func (h *Handlers) state(w http.ResponseWriter, r *http.Request) error {
	var in proof
	if err := decode(r, &in); err != nil {
		return err
	}
	t, err := h.own(r, in)
	if err != nil {
		return err
	}
	// The link of the mail may have been opened elsewhere, where nobody holds this secret. It proved the address, and
	// the holder of the secret, who asks here, goes on.
	if t.Mode == txn.ModeDirect && t.State == txn.VerifyEmail && t.User != "" {
		u, found, err := h.Txns.Facts.User(r.Context(), t.User)
		if err != nil {
			return err
		}
		if found && u.Verified {
			moved, err := h.Txns.Verified(r.Context(), t.ID, t.User)
			switch {
			case err == nil:
				t = moved
			case !errs.Is(err, "version_conflict"):
				return err
			}
		}
	}
	return h.answer(w, r, t)
}

// settled gives a pending registration a moment to be written, so that the call that follows register at once
// meets the account. After that it is answered by the state it finds.
func (h *Handlers) settled(ctx context.Context, id string) error {
	for range 40 {
		t, err := h.Txns.Get(ctx, id)
		if err != nil || !t.Pending {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return errs.New("version_conflict", map[string]any{"state": "pending"})
}

// consent is POST /heimdall/v1/signin/consent.
func (h *Handlers) consent(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Allow *bool `json:"allow"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := h.own(r, in.proof); err != nil {
		return err
	}
	if in.Allow == nil {
		return httpx.Invalid("allow")
	}
	if err := h.settled(ctx, in.Transaction); err != nil {
		return err
	}
	if *in.Allow {
		t, err := h.Txns.Allow(ctx, in.Transaction)
		if err != nil {
			return err
		}
		return h.answer(w, r, t)
	}
	t, err := h.Txns.Deny(ctx, in.Transaction)
	if err != nil {
		return err
	}
	if t.OIDC == nil {
		return errs.New("transaction_expired")
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, redirection{back(t.OIDC.RedirectURI, "access_denied", t.OIDC.State)})
}

type redirection struct {
	RedirectTo string `json:"redirect_to"`
}

// finish is POST /heimdall/v1/signin/finish.
func (h *Handlers) finish(w http.ResponseWriter, r *http.Request) error {
	var in proof
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	held, err := h.own(r, in)
	if err != nil {
		return err
	}
	// A program that does not know this state gets words that it can show.
	if held.State == txn.NewPassword {
		return errs.New("new_password_required")
	}
	if err := h.settled(ctx, in.Transaction); err != nil {
		return err
	}
	t, err := h.Txns.Expect(ctx, in.Transaction, txn.Ready)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	if t.Mode == txn.ModeOIDC {
		to, err := h.complete(w, r, t)
		if err != nil {
			return err
		}
		return httpx.JSON(w, http.StatusOK, redirection{to})
	}
	scopes, marked, err := h.directScopes(ctx, t.Client)
	if err != nil {
		return err
	}
	if t, err = h.Txns.Finish(ctx, t.ID); err != nil {
		return err
	}
	tokens, err := h.Sessions.Create(ctx, sess.New{User: t.User, Client: t.Client, AMR: t.AMR,
		AuthTime: time.UnixMilli(t.AuthTime), Proven: t.Proven, UA: family(r.UserAgent()), Scopes: scopes, ByMark: marked})
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, tokenBody(tokens))
}

// directScopes are what a sign-in with an application's own screens gives. No page of consent is shown there, so it is
// the least, but for a client that the owner marked as the installation's own: that one gets its whole list.
func (h *Handlers) directScopes(ctx context.Context, client string) ([]string, bool, error) {
	if !domain.OwnApplication(client) {
		c, found, err := h.Clients.Client(ctx, client)
		if err != nil {
			return nil, false, err
		}
		if found && c.OwnApp {
			return c.Allowed(), true, nil
		}
	}
	return strings.Fields(directScopeText), false, nil
}

// family is the browser and system of a User-Agent in words of our own, so that nothing the caller wrote is
// kept.
func family(agent string) string {
	first := func(pairs ...string) string {
		for i := 0; i < len(pairs); i += 2 {
			if strings.Contains(agent, pairs[i]) {
				return pairs[i+1]
			}
		}
		return "Other"
	}
	return first("Edg/", "Edge", "Firefox/", "Firefox", "Chrome/", "Chrome", "Safari/", "Safari") + " on " +
		first("Windows", "Windows", "Android", "Android", "iPhone", "iOS", "iPad", "iOS", "Mac OS X", "macOS", "Linux", "Linux")
}

// The email code.

const (
	codeLife  = 10 * time.Minute
	codeTries = 5
)

// emailCode is the cache entry code:<transaction>.
type emailCode struct {
	Hash        string `json:"hash"` // of the code and the transaction
	Address     string `json:"address"`
	AddressNorm string `json:"address_norm"`
	Locale      string `json:"locale,omitempty"` // of a person who is made by the code
}

func codeKey(id string) string { return cache.Key("heimdall", "code", id) }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func wrong() error { return errs.New("invalid_credentials") }

// first reads what a first factor needs: a transaction the caller holds, a way that is on, and no factor passed.
func (h *Handlers) first(r *http.Request, p proof, way string) (txn.Transaction, error) {
	t, err := h.own(r, p)
	if err != nil {
		return t, err
	}
	if !h.Settings.Bool(way) {
		return t, errs.New("forbidden")
	}
	return h.Txns.Expect(r.Context(), p.Transaction, txn.FirstFactor)
}

// sendCode is POST /heimdall/v1/signin/email-code/send. An entry is written for every address, and what depends
// on the address is done after the answer.
func (h *Handlers) sendCode(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Email string `json:"email"`
		// Locale is for a person who has chosen no language.
		Locale string `json:"locale"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Locale != "" && !domain.ValidLanguage(in.Locale) {
		return httpx.Invalid("locale")
	}
	t, err := h.first(r, in.proof, emailCodeOn)
	if err != nil {
		return err
	}
	address, err := domain.ParseAddress(in.Email)
	if err != nil {
		return httpx.Invalid("email")
	}
	ctx := r.Context()
	ok, retry, err := h.Limits.EmailCode(ctx, address.Norm)
	if err != nil {
		return err
	}
	if !ok {
		return limited(retry)
	}
	client, _, err := h.Txns.Facts.SignInClient(ctx, t.Client)
	if err != nil {
		return err
	}
	job, ok := h.Jobs.reserve(ctx)
	if !ok {
		return limited(slotWait)
	}
	defer job.release()
	n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return err
	}
	code := fmt.Sprintf("%08d", n.Int64())
	entry, err := json.Marshal(emailCode{Hash: txn.Hash(code + t.ID), Address: address.Shown, AddressNorm: address.Norm,
		Locale: in.Locale})
	if err != nil {
		return err
	}
	if err := h.Cache.Set(ctx, codeKey(t.ID), string(entry), codeLife); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	err = httpx.NoContent(w)
	_ = http.NewResponseController(w).Flush()
	job.run(ctx, "email_code", func(ctx context.Context) error {
		mail := mailreq.Mail{Template: mailreq.SignInCode, Lang: in.Locale, Data: map[string]string{"code": code, "client_name": client.Name}}
		u, found, err := h.Users.UserByAddress(ctx, address.Norm)
		if err != nil || !mailSetUp(h.Settings) {
			return err
		}
		if found {
			mail.User = u.ID
			if u.Status != domain.StatusActive {
				return nil
			}
		} else {
			_, _, may, err := h.mayJoin(ctx, address.Norm)
			if err != nil || !may {
				return err
			}
			mail.Address = address.Shown
		}
		return h.Mail.Send(ctx, queue.Actor{}, mail)
	})
	return err
}

// mayJoin says whether an address without an account may get one, by the rules of registration.
func (h *Handlers) mayJoin(ctx context.Context, norm string) (domain.Invite, bool, bool, error) {
	invite, invited, err := h.Factors.InvitedAddress(ctx, norm, h.Clock.Now())
	p := h.Settings.Text(policy)
	return invite, invited, p == "open" || (p == "invite" && invited), err
}

// verifyCode is POST /heimdall/v1/signin/email-code/verify. A try is counted at the code before it is compared,
// so that tries made at the same moment cannot go past the count, and at the address as a wrong password is.
func (h *Handlers) verifyCode(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	t, err := h.first(r, in.proof, emailCodeOn)
	if err != nil {
		return err
	}
	ctx := r.Context()
	at := h.Clock.Now()
	raw, found, err := h.Cache.Get(ctx, codeKey(t.ID))
	if err != nil {
		return err
	}
	if !found {
		return wrong()
	}
	var entry emailCode
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		return err
	}
	try, retry, err := h.Limits.Password(ctx, throttle.Address(entry.AddressNorm), h.network(r))
	if err != nil {
		return err
	}
	if try == nil {
		return limited(retry)
	}
	n, err := h.Cache.Incr(ctx, cache.Key("heimdall", "code_try", t.ID, entry.Hash), codeLife)
	if err != nil {
		return err
	}
	user, claimed := "", false
	if n <= codeTries && subtle.ConstantTimeCompare([]byte(txn.Hash(in.Code+t.ID)), []byte(entry.Hash)) == 1 {
		// Of two right tries at the same moment one takes the code.
		taken, found, err := h.Cache.GetDel(ctx, codeKey(t.ID))
		if err != nil {
			return err
		}
		if found && taken == raw {
			if user, claimed, err = h.byCode(ctx, entry); err != nil {
				return err
			}
		}
	} else if n >= codeTries {
		if err := h.Cache.Del(ctx, codeKey(t.ID)); err != nil {
			return err
		}
	}
	if user == "" {
		if err := try.Failed(ctx); err != nil {
			return err
		}
		return wrong()
	}
	if err := try.Succeeded(ctx); err != nil {
		return err
	}
	// A claim of the address ends what was before it, and this sign-in is after it.
	if claimed {
		stamped, err := h.Sessions.Stamp(ctx, user)
		if err != nil {
			return err
		}
		at = time.UnixMilli(stamped)
	}
	if t, err = h.Txns.Passed(ctx, t.ID, user, at, "otp"); err != nil {
		return err
	}
	return h.answer(w, r, t)
}

// byCode finds or makes the user of an address that the code has proved. It gives nobody when the user may not
// sign in and when the address may not join, and says whether the address was claimed from an earlier holder.
func (h *Handlers) byCode(ctx context.Context, entry emailCode) (string, bool, error) {
	u, found, err := h.Users.UserByAddress(ctx, entry.AddressNorm)
	if err != nil {
		return "", false, err
	}
	var invite domain.Invite
	invited, made, claimed := false, false, false
	if !found {
		var may bool
		if invite, invited, may, err = h.mayJoin(ctx, entry.AddressNorm); err != nil || !may {
			return "", false, err
		}
		u = domain.User{ID: ids.New(domain.PrefixUser), Email: entry.Address, EmailNorm: entry.AddressNorm,
			DisplayName: defaultName(entry.Address), Locale: entry.Locale, Status: domain.StatusActive}
		n := store.NewUser{User: u}
		if invited {
			n.Invite = invite.ID
		}
		// Begun, it is finished: an account that is there is announced, also when the caller goes away.
		done, cancel := sess.Finish(ctx)
		defer cancel()
		ctx = done
		if made, err = h.Users.CreateUser(ctx, n, h.Clock.Now()); err != nil || !made {
			return "", false, err
		}
		h.announce(ctx, u, invite, invited)
	}
	if u.Status != domain.StatusActive {
		return "", false, nil
	}
	if !u.Verified {
		if made {
			err = h.Users.VerifyAddress(ctx, u.ID, u.EmailNorm, h.Clock.Now())
		} else {
			claimed, err = true, h.claim(ctx, u, "")
		}
		if err != nil {
			return "", false, err
		}
		u.Verified = true
		if !made {
			if err := h.Records.Put(ctx, u); err != nil {
				logx.Event(ctx, "mail_record.not_written", logx.ID(u.ID))
			}
		}
	}
	return u.ID, claimed, nil
}

// Passkeys.

// keptKey is what the column public_key holds.
type keptKey struct {
	Key            []byte `json:"key"`
	BackupEligible bool   `json:"backup_eligible"`
}

func challengeKey(id string) string { return cache.Key("heimdall", "wa", id) }

// challenge keeps what the next answer is checked against, and sends the options.
func (h *Handlers) challenge(w http.ResponseWriter, r *http.Request, id string, options json.RawMessage, session string,
	life time.Duration) error {
	if err := h.Cache.Set(r.Context(), challengeKey(id), session, life); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, options)
}

// passkeyRequest is POST /heimdall/v1/signin/passkey/options.
func (h *Handlers) passkeyRequest(w http.ResponseWriter, r *http.Request) error {
	var in proof
	if err := decode(r, &in); err != nil {
		return err
	}
	t, err := h.first(r, in, passkeyOn)
	if err != nil {
		return err
	}
	party, err := webauthn.New(h.BaseURL)
	if err != nil {
		return err
	}
	options, session, err := party.RequestOptions()
	if err != nil {
		return err
	}
	return h.challenge(w, r, t.ID, options, session, challengeLife)
}

// passkeyVerify is POST /heimdall/v1/signin/passkey/verify.
func (h *Handlers) passkeyVerify(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Credential json.RawMessage `json:"credential"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	t, err := h.first(r, in.proof, passkeyOn)
	if err != nil {
		return err
	}
	ctx := r.Context()
	party, err := webauthn.New(h.BaseURL)
	if err != nil {
		return err
	}
	// The challenge is used once, whatever becomes of the answer.
	session, found, err := h.Cache.GetDel(ctx, challengeKey(t.ID))
	if err != nil {
		return err
	}
	if !found {
		return wrong()
	}
	at := h.Clock.Now()
	var used domain.Passkey
	count, err := party.Assert(session, in.Credential, func(id []byte) (webauthn.Credential, string, error) {
		p, found, err := h.Factors.PasskeyByCredential(ctx, base64.RawURLEncoding.EncodeToString(id))
		if err != nil {
			return webauthn.Credential{}, "", err
		}
		var k keptKey
		if !found || json.Unmarshal([]byte(p.PublicKey), &k) != nil {
			return webauthn.Credential{}, "", webauthn.ErrRefused
		}
		used = p
		return webauthn.Credential{ID: id, PublicKey: k.Key, SignCount: p.SignCount, BackupEligible: k.BackupEligible}, p.User, nil
	})
	if errors.Is(err, webauthn.ErrRefused) {
		return wrong()
	}
	if err != nil {
		return err
	}
	u, found, err := h.Users.User(ctx, used.User)
	if err != nil {
		return err
	}
	if !found || u.Status != domain.StatusActive {
		return wrong()
	}
	ok, err := h.Factors.UsePasskey(ctx, used.ID, count, at)
	if err != nil {
		return err
	}
	if !ok {
		return wrong()
	}
	if t, err = h.Txns.Passed(ctx, t.ID, used.User, at, "passkey"); err != nil {
		return err
	}
	return h.answer(w, r, t)
}

// secondFactor is POST /heimdall/v1/signin/totp: a time-based code or a recovery code. Tries are counted for
// the user, whatever the transaction.
func (h *Handlers) secondFactor(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if _, err := h.own(r, in.proof); err != nil {
		return err
	}
	ctx := r.Context()
	t, err := h.Txns.Expect(ctx, in.Transaction, txn.SecondFactor)
	if err != nil {
		return err
	}
	try, retry, err := h.Limits.Password(ctx, t.User, "")
	if err != nil {
		return err
	}
	if try == nil {
		return limited(retry)
	}
	u, ok, err := h.Users.User(ctx, t.User)
	if err != nil {
		return err
	}
	if ok = ok && u.Status == domain.StatusActive; ok {
		if _, ok, err = h.proves(ctx, t.User, in.Code); err != nil {
			return err
		}
	}
	if !ok {
		if err := try.Failed(ctx); err != nil {
			return err
		}
		return wrong()
	}
	if err := try.Succeeded(ctx); err != nil {
		return err
	}
	if t, err = h.Txns.SecondPassed(ctx, t.ID); err != nil {
		return err
	}
	return h.answer(w, r, t)
}
