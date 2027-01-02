// Package sess makes, renews and revokes sessions. No token is
// kept: a refresh token is known to the cache only by its hash.
package sess

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	maxToken    = 4096
	retryWindow = 10 * time.Second // a used token presented this soon is a retry, not a copy
	usedLife    = 24 * time.Hour
	// waitLife is longer than a sign-in can wait between its first factor and its session (txn.Life).
	waitLife = 11 * time.Minute
	// unexchangedLife is how long a session is kept whose code has not been exchanged: a little more than the
	// code lives.
	unexchangedLife = 2 * time.Minute
	day             = 24 * time.Hour
	// finishLife is how long the ending of sessions may take once it has begun.
	finishLife = 15 * time.Second
)

// Finish gives the context for work that ends a sign-in and what goes with it. A caller who goes away, a page
// that is left for one, does not stop it. It has a time limit of its own.
func Finish(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), finishLife)
}

// Users is what a session needs of the database.
type Users interface {
	Account(ctx context.Context, user string) (domain.Account, bool, error)
	SignedIn(ctx context.Context, user string, now, olderThan time.Time) error
	publish.Accounts
}

// Signer signs an access token.
type Signer interface {
	Sign(claims jwt.MapClaims) (string, error)
}

// Settings is what settings.Set gives.
type Settings interface {
	Int(name string) int64
	List(name string) []string
}

// Manager keeps the sessions of one installation.
type Manager struct {
	Cache    cache.Client
	Users    Users
	Signer   Signer
	Queue    queue.Publisher
	Clock    clock.Clock
	Settings Settings
	BaseURL  string
	Tenant   string
	// Ledger is told of each session before it begins and after it ended.
	Ledger ledger.Ledger
	// Admit says whether the user may have tokens of the client, asked at every grant; nil admits all.
	Admit func(ctx context.Context, user, client string) (bool, error)
	// Client says what another application may have now, asked at every grant; nil leaves a session its scopes.
	Client func(ctx context.Context, client string) (Client, error)
}

// Client is what a client may have.
type Client struct {
	Scopes []string
	// OwnApp says that the client is marked as the installation's own.
	OwnApp bool
}

// ErrScope refuses a renewal that asks for a scope its session does not hold.
var ErrScope = errors.New("sess: a scope that was not granted")

// within drops from the session's scopes what its client no longer has. It is kept so: what was dropped does not
// come back with a later renewal. It says whether the client is marked as the installation's own now.
func (m *Manager) within(ctx context.Context, s *session) (bool, error) {
	if m.Client == nil || domain.OwnApplication(s.Client) {
		return false, nil
	}
	may, err := m.Client(ctx, s.Client)
	if err != nil {
		return false, err
	}
	s.Scopes = slices.DeleteFunc(slices.Clone(s.Scopes), func(scope string) bool { return !slices.Contains(may.Scopes, scope) })
	return may.OwnApp, nil
}

// New is what a session is made from.
type New struct {
	User, Client string
	AMR          []string
	AuthTime     time.Time
	Proven       int64  // as in provenAt, 0 when AuthTime says it
	UA           string // a family such as "Chrome on macOS"
	Scopes       []string
	// ByMark says that Scopes come from the mark of the client and not from the user's consent. Such a session does
	// not outlive the mark.
	ByMark bool
}

// Tokens is what a new or renewed session answers with.
type Tokens struct {
	Session, Access, Refresh string
	ExpiresIn                int64 // of the access token, in seconds
	Scopes                   []string
}

// session is the cache entry ses:<id>. Times are milliseconds.
type session struct {
	User      string   `json:"user"`
	Client    string   `json:"client"`
	CreatedAt int64    `json:"created_at"`
	LastSeen  int64    `json:"last_seen_at"`
	ExpiresAt int64    `json:"expires_at"`
	AMR       []string `json:"amr"`
	AuthTime  int64    `json:"auth_time"`
	Proven    int64    `json:"proven,omitempty"` // as in New
	UA        string   `json:"ua"`
	Scopes    []string `json:"scopes"`
	Gen       int      `json:"gen"`
	// Kept is the moment up to which this session outlives the ending of the user's others, in milliseconds.
	Kept int64 `json:"kept,omitempty"`
	// ByMark is as in New.
	ByMark bool `json:"by_mark,omitempty"`
	// audience is the one product that an access token is made for. It is of one token and never kept.
	audience string
}

type refresh struct {
	Session string `json:"session"`
	Gen     int    `json:"gen"`
}

// used is the entry rt_used:<hash>. It holds when it was written, because the cache does not say the age.
type used struct {
	Session string `json:"session"`
	At      int64  `json:"at"`
}

func key(parts ...string) string { return cache.Key("heimdall", parts...) }

func hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", errors.New("sess: no random bytes")
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (m *Manager) maxLife() time.Duration {
	return time.Duration(m.Settings.Int("heimdall.session.max_days")) * day
}

// idleLife is the smaller of idle_days and max_days.
func (m *Manager) idleLife() time.Duration {
	return min(time.Duration(m.Settings.Int("heimdall.session.idle_days"))*day, m.maxLife())
}

// AccessLife is how long an access token lives.
func (m *Manager) AccessLife() time.Duration { return m.accessLife() }

func (m *Manager) accessLife() time.Duration {
	return time.Duration(m.Settings.Int("heimdall.token.access_minutes")) * time.Minute
}

func (m *Manager) set(ctx context.Context, k string, v any, life time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return m.Cache.Set(ctx, k, string(b), life)
}

// get reads an entry. One that cannot be read as what it should be counts as absent.
func (m *Manager) get(ctx context.Context, k string, v any) (bool, error) {
	s, found, err := m.Cache.Get(ctx, k)
	if err != nil || !found {
		return false, err
	}
	return json.Unmarshal([]byte(s), v) == nil, nil
}

// ended reads when the user's sessions were last ended, in milliseconds. There is nothing when they never were.
// A mark that cannot be read counts as one of the latest possible time, so that it ends everything.
func (m *Manager) ended(ctx context.Context, user string) (int64, bool, error) {
	v, found, err := m.Cache.Get(ctx, key("ended", user))
	if err != nil || !found {
		return 0, false, err
	}
	at, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		at = math.MaxInt64
	}
	return at, true, nil
}

// EndedSince says whether the user's sessions were ended at or after that time, in milliseconds.
func (m *Manager) EndedSince(ctx context.Context, user string, then int64) (bool, error) {
	at, found, err := m.ended(ctx, user)
	return found && then <= at, err
}

// Stamp is the making time of something that a later ending of the user's sessions voids. What is made in the
// same millisecond as the last ending, but after it, is stamped one later, so that it is not taken for older.
func (m *Manager) Stamp(ctx context.Context, user string) (int64, error) {
	now := m.Clock.Now().UnixMilli()
	at, found, err := m.ended(ctx, user)
	if found && at >= now && at < math.MaxInt64 {
		now = at + 1
	}
	return now, err
}

// begin checks that a session may be made and says what it will hold.
func (m *Manager) begin(ctx context.Context, in New) (string, session, domain.Account, error) {
	account, found, err := m.Users.Account(ctx, in.User)
	if err != nil {
		return "", session{}, account, err
	}
	// A bot is no person and has no session, whatever way in somebody found for it.
	if !found || account.Bot || account.Status != domain.StatusActive {
		return "", session{}, account, errs.New("invalid_credentials")
	}
	// A sign-in that began before the user's sessions were ended, by a new password for one, makes no session.
	ended, err := m.EndedSince(ctx, in.User, in.AuthTime.UnixMilli())
	if err != nil {
		return "", session{}, account, err
	}
	if ended {
		return "", session{}, account, errs.New("invalid_credentials")
	}
	if err := m.passMark(ctx, in.User); err != nil {
		return "", session{}, account, err
	}
	now := m.Clock.Now()
	s := session{User: in.User, Client: in.Client, CreatedAt: now.UnixMilli(), LastSeen: now.UnixMilli(),
		ExpiresAt: now.Add(m.maxLife()).UnixMilli(), AMR: in.AMR, AuthTime: in.AuthTime.UnixMilli(), Proven: in.Proven, UA: in.UA, Scopes: in.Scopes, Gen: 1,
		ByMark: in.ByMark}
	return ids.New(domain.PrefixSession), s, account, nil
}

// passMark waits, for a second at most, until the mark that ended the user's sessions is of a past second. The mark
// and a token's iat are in whole seconds and the same second counts as ended, so a session made right after a new
// password would be dead from its start.
func (m *Manager) passMark(ctx context.Context, user string) error {
	v, found, err := m.Cache.Get(ctx, key("revoked", "usr", user))
	if err != nil || !found {
		return err
	}
	at, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return nil // it ends every session, and is to go on doing so
	}
	left := time.Unix(at, 0).Add(time.Second).Sub(m.Clock.Now())
	if left <= 0 || left > time.Second {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(left):
		return nil
	}
}

// keep writes a new session for life and announces it.
func (m *Manager) keep(ctx context.Context, id string, s session, life time.Duration) error {
	return m.Ledger.SignedIn(ctx, ledger.Session{ID: id, User: s.User, Client: s.Client, Methods: s.AMR},
		func() error { return m.write(ctx, id, s, life) })
}

func (m *Manager) write(ctx context.Context, id string, s session, life time.Duration) error {
	if err := m.set(ctx, key("ses", id), s, life); err != nil {
		return err
	}
	if err := m.Cache.SAdd(ctx, key("user_ses", s.User), id); err != nil {
		return err
	}
	if err := m.Cache.Expire(ctx, key("user_ses", s.User), m.maxLife()); err != nil {
		return err
	}
	if err := m.keepOfClient(ctx, id, s); err != nil {
		return err
	}
	m.publish(ctx, "odin.heimdall.user.signed_in", queue.Actor{Kind: "user", ID: s.User},
		map[string]any{"user": s.User, "session": id, "client": s.Client, "amr": s.AMR})
	now := time.UnixMilli(s.CreatedAt)
	if err := m.Users.SignedIn(ctx, s.User, now, now.Add(-time.Hour)); err != nil {
		logx.Event(ctx, "signin.time_not_written", logx.ID(s.User))
	}
	return nil
}

// Create makes a session for a user who has just signed in.
func (m *Manager) Create(ctx context.Context, in New) (Tokens, error) {
	id, s, account, err := m.begin(ctx, in)
	if err != nil {
		return Tokens{}, err
	}
	marked, err := m.marked(ctx, s)
	if err != nil {
		return Tokens{}, err
	}
	access, err := m.sign(ctx, id, s, account, marked)
	if err != nil {
		return Tokens{}, err
	}
	token, err := newToken()
	if err != nil {
		return Tokens{}, err
	}
	if err := m.keep(ctx, id, s, m.maxLife()); err != nil {
		return Tokens{}, err
	}
	if err := m.set(ctx, key("rt", hash(token)), refresh{id, 1}, m.idleLife()); err != nil {
		return Tokens{}, err
	}
	// The user's sessions may have been ended since begin looked. That marks first and lists the sessions after,
	// so either the mark is seen here or this session was in the list.
	ended, err := m.EndedSince(ctx, s.User, max(s.AuthTime, s.Kept))
	if err == nil && ended {
		err = errs.New("invalid_credentials")
	}
	// The mark may have been taken off since it was read. changeClient writes that first and lists the sessions after,
	// so either it is seen here or this session was among them.
	if err == nil && marked {
		var still bool
		if still, err = m.marked(ctx, s); err == nil && !still {
			err = errs.New("invalid_grant")
		}
	}
	if err != nil {
		ctx, cancel := Finish(ctx)
		defer cancel()
		return Tokens{}, errors.Join(err, m.Revoke(ctx, id), m.Cache.Del(ctx, key("rt", hash(token))))
	}
	return Tokens{Session: id, Access: access, Refresh: token, ExpiresIn: int64(m.accessLife() / time.Second), Scopes: in.Scopes}, nil
}

// marked says whether the session's client is marked as the installation's own. A session that has its scopes by a
// mark which is gone is refused.
func (m *Manager) marked(ctx context.Context, s session) (bool, error) {
	own, err := m.within(ctx, &s)
	if err == nil && s.ByMark && !own {
		err = errs.New("invalid_grant")
	}
	return own, err
}

// Open makes a session that has no token yet: that of a code which is still to be exchanged. It lapses soon
// unless Issue is called for it.
func (m *Manager) Open(ctx context.Context, in New) (string, error) {
	id, s, _, err := m.begin(ctx, in)
	if err != nil {
		return "", err
	}
	return id, m.keep(ctx, id, s, unexchangedLife)
}

// Info is what a session says of its sign-in.
type Info struct {
	User, Client string
	AMR, Scopes  []string
	AuthTime     time.Time
	// Proven is when the person last proved who they are, zero when that is not known. It is told by whoever
	// checked them: Heimdall, or the provider. AuthTime is when Heimdall took the sign-in.
	Proven time.Time
}

// ProofLife is how long a proof stands for the acts that ask for a new one.
const ProofLife = 10 * time.Minute

// provenAt gives Info.Proven in milliseconds, 0 for not known. What a provider said is in proven. When it said
// nothing, or an older release wrote the sign-in, the time is not known, unless a time-based code followed.
func provenAt(amr []string, authTime, proven int64) int64 {
	if proven == 0 && (!slices.Contains(amr, "sso") || slices.Contains(amr, "mfa")) {
		return authTime
	}
	return proven
}

func (s session) info() Info {
	i := Info{User: s.User, Client: s.Client, AMR: s.AMR, Scopes: s.Scopes, AuthTime: time.UnixMilli(s.AuthTime)}
	if at := provenAt(s.AMR, s.AuthTime, s.Proven); at != 0 {
		i.Proven = time.UnixMilli(at)
	}
	return i
}

// MailboxOnly says that the sign-in proved the mailbox and nothing else: a mailed code, and no time-based one after it.
func (i Info) MailboxOnly() bool {
	return slices.Contains(i.AMR, "otp") && !slices.Contains(i.AMR, "mfa")
}

// renewed is the last proof given in a running session: when, in milliseconds, and what was proved, as in the claim amr.
type renewed struct {
	At   int64  `json:"at"`
	With string `json:"with"`
}

// Prove writes that the person of a session has just proved who they are again, and with what: pwd or mfa. It is an
// entry of its own, so that a renewal at the same moment does not lose it, and lives as long as any session may.
func (m *Manager) Prove(ctx context.Context, id string, with string) error {
	return m.set(ctx, key("proof", id), renewed{m.Clock.Now().UnixMilli(), with}, m.maxLife())
}

// after gives amr as it is once with was proved. The time beside it is that of the last proof, so after a password
// nothing stronger from before is named.
func after(amr []string, with string) []string {
	return append(slices.DeleteFunc(slices.Clone(amr), func(one string) bool {
		return one == with || with == "pwd" && (one == "mfa" || one == "passkey")
	}), with)
}

// infoOf is Info of a session with what Prove wrote.
func (m *Manager) infoOf(ctx context.Context, id string, s session) (Info, error) {
	i, r := s.info(), renewed{}
	found, err := m.get(ctx, key("proof", id), &r)
	if at := time.UnixMilli(r.At); err == nil && found && !at.Before(i.Proven) {
		i.Proven, i.AMR = at, after(i.AMR, r.With)
	}
	return i, err
}

// Session reads a live session.
func (m *Manager) Session(ctx context.Context, id string) (Info, bool, error) {
	var s session
	found, err := m.get(ctx, key("ses", id), &s)
	if err != nil || !found {
		return Info{}, false, err
	}
	i, err := m.infoOf(ctx, id, s)
	return i, err == nil, err
}

func (m *Manager) admitted(ctx context.Context, user, client string) (bool, error) {
	if m.Admit == nil {
		return true, nil
	}
	return m.Admit(ctx, user, client)
}

// Issue gives a session made by Open its first tokens. The caller sees to it that this happens once: it holds
// the session's code, which is read once.
func (m *Manager) Issue(ctx context.Context, id, client string) (Tokens, Info, error) {
	refused := errs.New("invalid_grant")
	var s session
	found, err := m.get(ctx, key("ses", id), &s)
	if err != nil {
		return Tokens{}, Info{}, err
	}
	left := time.UnixMilli(s.ExpiresAt).Sub(m.Clock.Now())
	if !found || s.Client != client || left <= 0 {
		return Tokens{}, Info{}, refused
	}
	account, found, err := m.Users.Account(ctx, s.User)
	if err != nil {
		return Tokens{}, Info{}, err
	}
	revoked, err := m.userRevoked(ctx, s)
	if err != nil {
		return Tokens{}, Info{}, err
	}
	if !revoked {
		revoked, err = m.EndedSince(ctx, s.User, max(s.AuthTime, s.Kept))
		if err != nil {
			return Tokens{}, Info{}, err
		}
	}
	admitted, err := m.admitted(ctx, s.User, client)
	if err != nil {
		return Tokens{}, Info{}, err
	}
	if !found || account.Status != domain.StatusActive || revoked || !admitted {
		if err := m.Revoke(ctx, id); err != nil {
			return Tokens{}, Info{}, err
		}
		return Tokens{}, Info{}, refused
	}
	marked, err := m.within(ctx, &s)
	if err != nil {
		return Tokens{}, Info{}, err
	}
	access, err := m.sign(ctx, id, s, account, marked)
	if err != nil {
		return Tokens{}, Info{}, err
	}
	token, err := newToken()
	if err != nil {
		return Tokens{}, Info{}, err
	}
	if err := m.set(ctx, key("ses", id), s, left); err != nil {
		return Tokens{}, Info{}, err
	}
	if err := m.set(ctx, key("rt", hash(token)), refresh{id, s.Gen}, min(m.idleLife(), left)); err != nil {
		return Tokens{}, Info{}, err
	}
	if err := m.stillLive(ctx, id, s, hash(token)); err != nil {
		return Tokens{}, Info{}, err
	}
	return Tokens{Session: id, Access: access, Refresh: token, ExpiresIn: int64(m.accessLife() / time.Second), Scopes: s.Scopes},
		s.info(), nil
}

// stillLive is asked after a session and its refresh token are written. A revocation between the read and that
// write would be undone by it. Revoking marks before it deletes, so either the mark is seen here or the deletion
// came after the write.
func (m *Manager) stillLive(ctx context.Context, id string, s session, token string) error {
	_, gone, err := m.Cache.Get(ctx, key("revoked", "ses", id))
	if err == nil && !gone {
		gone, err = m.userRevoked(ctx, s)
	}
	if err != nil || gone {
		if err == nil {
			err = errs.New("invalid_grant")
		}
		return errors.Join(m.Cache.Del(ctx, key("ses", id)), m.Cache.Del(ctx, key("rt", token)), err)
	}
	return nil
}

// RevokeToken ends the session of a refresh token, when it is a session of the client that asks. Any other
// token ends nothing.
func (m *Manager) RevokeToken(ctx context.Context, token, client string) error {
	var r refresh
	found, err := m.get(ctx, key("rt", hash(token)), &r)
	if err != nil {
		return err
	}
	if !found {
		var u used
		if found, err = m.get(ctx, key("rt_used", hash(token)), &u); err != nil || !found {
			return err
		}
		r.Session = u.Session
	}
	s, found, err := m.Session(ctx, r.Session)
	if err != nil || !found || s.Client != client {
		return err
	}
	return m.Revoke(ctx, r.Session)
}

// Browser is the cache entry bs:<hash>: a browser's sign-in, which lets a later sign-in skip the first factor.
type Browser struct {
	User      string   `json:"user"`
	AMR       []string `json:"amr"`
	AuthTime  int64    `json:"auth_time"`        // milliseconds
	Proven    int64    `json:"proven,omitempty"` // as in New
	ExpiresAt int64    `json:"expires_at"`       // milliseconds
}

// ProvenAt is when the person of this sign-in last proved who they are, and the zero time when that is not known.
func (b Browser) ProvenAt() time.Time {
	if at := provenAt(b.AMR, b.AuthTime, b.Proven); at != 0 {
		return time.UnixMilli(at)
	}
	return time.Time{}
}

// Browser reads the sign-in that a cookie names. There is none when the user is not active, or their sessions
// were ended since they signed in.
func (m *Manager) Browser(ctx context.Context, cookie string) (Browser, bool, error) {
	var b Browser
	if cookie == "" {
		return b, false, nil
	}
	found, err := m.get(ctx, key("bs", hash(cookie)), &b)
	if err != nil || !found || b.ExpiresAt <= m.Clock.Now().UnixMilli() {
		return Browser{}, false, err
	}
	account, found, err := m.Users.Account(ctx, b.User)
	if err != nil || !found || account.Status != domain.StatusActive {
		return Browser{}, false, err
	}
	ended, err := m.EndedSince(ctx, b.User, b.AuthTime)
	if err != nil || ended {
		return Browser{}, false, err
	}
	return b, true, nil
}

// SetBrowser keeps a browser's sign-in under a new value, ending the one the old cookie names. It ends max_days
// after the first factor, however often it is written again. A life of nothing means that none was made.
func (m *Manager) SetBrowser(ctx context.Context, old, user string, amr []string, authTime time.Time, proven int64) (string, time.Duration, error) {
	if err := m.EndBrowser(ctx, old); err != nil {
		return "", 0, err
	}
	expires := authTime.Add(m.maxLife())
	life := expires.Sub(m.Clock.Now())
	if life < time.Second {
		return "", 0, nil
	}
	cookie, err := newToken()
	if err != nil {
		return "", 0, err
	}
	return cookie, life, m.set(ctx, key("bs", hash(cookie)),
		Browser{User: user, AMR: amr, AuthTime: authTime.UnixMilli(), Proven: proven, ExpiresAt: expires.UnixMilli()}, life)
}

// EndBrowser forgets the sign-in that a cookie names.
func (m *Manager) EndBrowser(ctx context.Context, cookie string) error {
	if cookie == "" {
		return nil
	}
	return m.Cache.Del(ctx, key("bs", hash(cookie)))
}

// Renew takes a refresh token and answers with new tokens. Every reason to refuse is the one error
// invalid_grant. Everything that can fail for want of a store is done before the token is taken, so that
// such a failure does not cost the client its session.
func (m *Manager) Renew(ctx context.Context, token, client string, asked ...string) (Tokens, error) {
	return m.RenewFor(ctx, token, client, "", asked...)
}

// AudienceLife is the life of an access token that was made for one product alone.
const AudienceLife = 5 * time.Minute

// RenewFor is Renew with an access token for one audience alone, when one is named: that product takes the token and
// no other does. The refresh token is replaced as in every renewal. The caller has made sure that the client may ask for
// the audience.
func (m *Manager) RenewFor(ctx context.Context, token, client, audience string, asked ...string) (Tokens, error) {
	refused := errs.New("invalid_grant")
	old := hash(token)
	var r refresh
	found, err := m.get(ctx, key("rt", old), &r)
	if err != nil {
		return Tokens{}, err
	}
	if !found {
		return Tokens{}, m.reused(ctx, old)
	}
	var s session
	if found, err = m.get(ctx, key("ses", r.Session), &s); err != nil {
		return Tokens{}, err
	}
	now := m.Clock.Now()
	left := time.UnixMilli(s.ExpiresAt).Sub(now)
	if !found || s.Gen != r.Gen || s.Client != client || left <= 0 {
		return Tokens{}, refused
	}
	account, found, err := m.Users.Account(ctx, s.User)
	if err != nil {
		return Tokens{}, err
	}
	revoked, err := m.userRevoked(ctx, s)
	if err != nil {
		return Tokens{}, err
	}
	// Before the token is taken: a read that fails leaves it to be used again.
	admitted, err := m.admitted(ctx, s.User, client)
	if err != nil {
		return Tokens{}, err
	}
	marked, err := m.within(ctx, &s)
	if err != nil {
		return Tokens{}, err
	}
	if !found || account.Status != domain.StatusActive || revoked || !admitted || s.ByMark && !marked {
		if err := m.Revoke(ctx, r.Session); err != nil {
			return Tokens{}, err
		}
		return Tokens{}, refused
	}
	if slices.ContainsFunc(asked, func(scope string) bool { return !slices.Contains(s.Scopes, scope) }) {
		return Tokens{}, ErrScope
	}
	s.Gen++
	s.LastSeen = now.UnixMilli()
	// Less may be asked for this one token; the session keeps what was granted.
	of := s
	if len(asked) > 0 {
		of.Scopes = asked
	}
	of.audience = audience
	life := m.accessLife()
	if audience != "" {
		life = AudienceLife
	}
	access, err := m.sign(ctx, r.Session, of, account, marked)
	if err != nil {
		return Tokens{}, err
	}
	next, err := newToken()
	if err != nil {
		return Tokens{}, err
	}
	// Who has left already keeps the token. Once it is taken, the rest is done whether the caller waits or not:
	// a renewal that stops halfway would leave a session without a token.
	if err := ctx.Err(); err != nil {
		return Tokens{}, err
	}
	ctx, cancel := Finish(ctx)
	defer cancel()
	// The one atomic step: of two renewals at the same moment, one takes the token.
	_, mine, err := m.Cache.GetDel(ctx, key("rt", old))
	if err != nil {
		return Tokens{}, err
	}
	if !mine {
		return Tokens{}, m.reused(ctx, old)
	}
	if err := m.set(ctx, key("rt_used", old), used{r.Session, now.UnixMilli()}, usedLife); err != nil {
		return Tokens{}, err
	}
	if err := m.set(ctx, key("ses", r.Session), s, left); err != nil {
		return Tokens{}, err
	}
	if err := m.set(ctx, key("rt", hash(next)), refresh{r.Session, s.Gen}, min(m.idleLife(), left)); err != nil {
		return Tokens{}, err
	}
	if err := m.stillLive(ctx, r.Session, s, hash(next)); err != nil {
		return Tokens{}, err
	}
	return Tokens{Session: r.Session, Access: access, Refresh: next, ExpiresIn: int64(life / time.Second), Scopes: of.Scopes}, nil
}

// reused answers a token that is not, or no longer, a refresh token. One that was used before means it was
// copied, so its session ends, except just after its use.
func (m *Manager) reused(ctx context.Context, old string) error {
	ctx, cancel := Finish(ctx)
	defer cancel()
	var u used
	found, err := m.get(ctx, key("rt_used", old), &u)
	if err != nil {
		return err
	}
	if found && m.Clock.Now().Sub(time.UnixMilli(u.At)) >= retryWindow {
		if err := m.Revoke(ctx, u.Session); err != nil {
			return err
		}
	}
	return errs.New("invalid_grant")
}

// mark writes a revocation. The value is in seconds, as iat is.
func (m *Manager) mark(ctx context.Context, kind, id string) error {
	return m.Cache.Set(ctx, key("revoked", kind, id), strconv.FormatInt(m.Clock.Now().Unix(), 10), m.accessLife()+time.Minute)
}

// userRevoked tells whether every session of the user was ended after s began. A session begun later is not
// touched, or a user who signs in again after "sign out everywhere" would be signed out at the first renewal.
// Within one second the order is not known, so the session counts as ended, as credential does with a token.
//
// The mark that services read lapses after minutes. When the user's sessions were last ended is known for as long
// as a session can live, so a session that was missed then is still found.
func (m *Manager) userRevoked(ctx context.Context, s session) (bool, error) {
	if ended, err := m.EndedSince(ctx, s.User, max(s.AuthTime, s.Kept)); err != nil || ended {
		return ended, err
	}
	v, found, err := m.Cache.Get(ctx, key("revoked", "usr", s.User))
	if err != nil || !found {
		return false, err
	}
	at, err := strconv.ParseInt(v, 10, 64)
	// A mark that cannot be read ends the session.
	return err != nil || s.CreatedAt/1000 <= at, nil
}

// end marks a session as revoked, then removes it.
func (m *Manager) end(ctx context.Context, user, id string) error {
	if err := m.mark(ctx, "ses", id); err != nil {
		return err
	}
	if err := m.Cache.Del(ctx, key("ses", id)); err != nil {
		return err
	}
	if user == "" {
		return nil
	}
	return m.Cache.SRem(ctx, key("user_ses", user), id)
}

// Revoke ends one session. Doing it twice has the effect of once.
func (m *Manager) Revoke(ctx context.Context, id string) error {
	ctx, cancel := Finish(ctx)
	defer cancel()
	var s session
	found, err := m.get(ctx, key("ses", id), &s)
	if err != nil {
		return err
	}
	if err := m.end(ctx, s.User, id); err != nil {
		return err
	}
	if found {
		m.revoked(ctx, s.User, []string{id})
	}
	return nil
}

// keepOfClient remembers which sessions are a client's. The session of a client that was switched off meanwhile
// does not stay: the mark is set before the set is read, so one of the two sees the other.
func (m *Manager) keepOfClient(ctx context.Context, id string, s session) error {
	if err := m.Cache.SAdd(ctx, key("client_ses", s.Client), id); err != nil {
		return err
	}
	if err := m.Cache.Expire(ctx, key("client_ses", s.Client), m.maxLife()); err != nil {
		return err
	}
	_, off, err := m.Cache.Get(ctx, key("client_off", s.Client))
	if err != nil || !off {
		return err
	}
	if err := m.Revoke(ctx, id); err != nil {
		return err
	}
	return errs.New("invalid_grant")
}

// RevokeClient ends every session of a client that is switched off or deleted, and lets no new one begin until
// AllowClient.
func (m *Manager) RevokeClient(ctx context.Context, client string) error {
	ctx, cancel := Finish(ctx)
	defer cancel()
	if err := m.Cache.Set(ctx, key("client_off", client), "1", max(m.maxLife(), waitLife)); err != nil {
		return err
	}
	return m.EndClientSessions(ctx, client)
}

// EndClientSessions ends every session that a client has now. New ones may begin.
func (m *Manager) EndClientSessions(ctx context.Context, client string) error {
	ctx, cancel := Finish(ctx)
	defer cancel()
	sessions, err := m.Cache.SMembers(ctx, key("client_ses", client))
	if err != nil {
		return err
	}
	slices.SortFunc(sessions, strings.Compare)
	for _, id := range sessions {
		if err := m.Revoke(ctx, id); err != nil {
			return err
		}
		if err := m.Cache.SRem(ctx, key("client_ses", client), id); err != nil {
			return err
		}
	}
	return nil
}

// AllowClient takes back the mark of RevokeClient.
func (m *Manager) AllowClient(ctx context.Context, client string) error {
	return m.Cache.Del(ctx, key("client_off", client))
}

// RevokeUser ends every session of a user and refuses every token the user already holds.
func (m *Manager) RevokeUser(ctx context.Context, user string) error {
	ctx, cancel := Finish(ctx)
	defer cancel()
	if err := m.Cache.Set(ctx, key("ended", user), strconv.FormatInt(m.Clock.Now().UnixMilli(), 10), max(m.maxLife(), waitLife)); err != nil {
		return err
	}
	if err := m.mark(ctx, "usr", user); err != nil {
		return err
	}
	sessions, err := m.Cache.SMembers(ctx, key("user_ses", user))
	if err != nil {
		return err
	}
	slices.SortFunc(sessions, strings.Compare)
	for _, id := range sessions {
		if err := m.end(ctx, user, id); err != nil {
			return err
		}
	}
	if len(sessions) > 0 {
		m.revoked(ctx, user, sessions)
	}
	return nil
}

// RefuseTokens refuses the tokens that a user holds and leaves their sessions: the next one says what they may do now.
func (m *Manager) RefuseTokens(ctx context.Context, user string) error {
	return m.mark(ctx, "usr", user)
}

func (m *Manager) revoked(ctx context.Context, user string, sessions []string) {
	m.publish(ctx, "odin.heimdall.session.revoked", queue.Actor{}, map[string]any{"user": user, "sessions": sessions})
	m.Ledger.Ended(ctx, user, sessions)
}

// publish does not fail its caller: what it announces has already happened.
func (m *Manager) publish(ctx context.Context, subject string, actor queue.Actor, data any) {
	if err := m.Queue.Publish(ctx, subject, actor, data); err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}

// sign makes the access token. A token over 4096 bytes goes without attrs. marked says
// that the client is the installation's own.
func (m *Manager) sign(ctx context.Context, id string, s session, account domain.Account, marked bool) (string, error) {
	now := m.Clock.Now()
	claims := jwt.MapClaims{
		"iss": strings.TrimRight(m.BaseURL, "/") + "/heimdall", "sub": s.User, "tid": m.Tenant,
		"aud": []string{"odin", s.Client}, "sid": id, "cid": s.Client,
		"iat": now.Unix(), "exp": now.Add(m.accessLife()).Unix(), "amr": s.AMR,
	}
	if s.audience != "" {
		// For one product alone: no other audience beside it, and a short life.
		claims["aud"], claims["exp"] = []string{s.audience}, now.Add(AudienceLife).Unix()
	}
	// Only the platform's own pages act as the user. Another application's token names what the user allowed it,
	// and has no role; groups and attributes go with a scope of a product, whose ceilings hang on them.
	own, products := domain.OwnApplication(s.Client), false
	if own {
		claims["first_party"] = true
		// Seconds, as in the OpenID token. A renewal is no proof and does not move it. Null says that it is not known.
		claims["auth_time"] = nil
		i, err := m.infoOf(ctx, id, s)
		if err != nil {
			return "", err
		}
		claims["amr"] = i.AMR
		if !i.Proven.IsZero() {
			claims["auth_time"] = i.Proven.Unix()
		}
		if account.IdentitiesChanged != nil {
			claims["identities_changed_at"] = *account.IdentitiesChanged
		}
		// A role with an end, and what one member holds beside it, give nothing after their end: the token names only what
		// holds now, and does not outlive the first of them to end.
		role, rights, first := domain.Held(account.Role, account.RoleEnds, account.Grants, now)
		if role != "" {
			claims["role"] = role
		}
		if len(rights) > 0 {
			claims["rights"] = rights
		}
		if !first.IsZero() && first.Unix() < claims["exp"].(int64) {
			claims["exp"] = first.Unix()
		}
		if role == domain.RoleManager {
			claims["rights"] = domain.Rights(m.Settings.List(domain.ManagerRights))
		}
	} else {
		all, of := domain.ClientScopes(), domain.ProductScopes()
		granted := slices.DeleteFunc(all, func(scope string) bool { return !slices.Contains(s.Scopes, scope) })
		claims["scope"] = strings.Join(granted, " ")
		if marked {
			claims["own_app"] = true
		}
		products = slices.ContainsFunc(of, func(scope string) bool { return slices.Contains(granted, scope) })
	}
	if own || products {
		if len(account.Groups) > 0 {
			claims["groups"] = account.Groups
		} else if products {
			claims["groups"] = []string{} // in no group, which is not the same as not told
		}
		if attrs := domain.PublishedAttrs(account.Attributes, m.Settings.List(domain.AttributeNames)); len(attrs) > 0 {
			claims["attrs"] = attrs
		}
	}
	token, err := m.Signer.Sign(claims)
	if err != nil {
		return "", err
	}
	if len(token) > maxToken && claims["attrs"] != nil {
		delete(claims, "attrs")
		m.attrsDropped(ctx, s.User)
		if token, err = m.Signer.Sign(claims); err != nil {
			return "", err
		}
	}
	if len(token) > maxToken {
		// No service would take it (credential refuses it), so it is not handed out.
		logx.Event(ctx, "token.too_long", logx.ID(s.User))
		return "", errs.New("internal_error")
	}
	return token, nil
}

// Published keeps the records of users that other products read, with the attributes a token carries.
func (m *Manager) Published() publish.User {
	return publish.User{Cache: m.Cache, Accounts: m.Users,
		Names: func() []string { return m.Settings.List(domain.AttributeNames) }}
}

func (m *Manager) attrsDropped(ctx context.Context, user string) {
	if first, err := m.Cache.SetNX(ctx, key("attrs_dropped"), "1", time.Hour); err != nil || !first {
		return
	}
	m.publish(ctx, "odin.heimdall.token.attrs_dropped", queue.Actor{}, map[string]any{"user": user})
}

// Listed is a session as its user sees it.
type Listed struct {
	ID, Client, UA    string
	Created, LastSeen int64 // milliseconds
}

// List returns the live sessions of a user, the newest first.
func (m *Manager) List(ctx context.Context, user string) ([]Listed, error) {
	all, err := m.Cache.SMembers(ctx, key("user_ses", user))
	if err != nil {
		return nil, err
	}
	var out []Listed
	for _, id := range all {
		var s session
		found, err := m.get(ctx, key("ses", id), &s)
		if err != nil {
			return nil, err
		}
		if !found {
			if err := m.Cache.SRem(ctx, key("user_ses", user), id); err != nil {
				return nil, err
			}
			continue
		}
		ended, err := m.userRevoked(ctx, s)
		if err != nil {
			return nil, err
		}
		if s.User == user && !ended {
			out = append(out, Listed{ID: id, Client: s.Client, UA: s.UA, Created: s.CreatedAt, LastSeen: s.LastSeen})
		}
	}
	slices.SortFunc(out, func(a, b Listed) int {
		return cmp.Or(cmp.Compare(b.Created, a.Created), strings.Compare(a.ID, b.ID))
	})
	return out, nil
}

// RevokeOthers ends every session of a user but keep, and with them what was begun by a sign-in before now:
// the browser's sign-ins, reset links and sign-ins under way. An empty keep ends all.
func (m *Manager) RevokeOthers(ctx context.Context, user, keep string) error {
	ctx, cancel := Finish(ctx)
	defer cancel()
	now := m.Clock.Now().UnixMilli()
	if err := m.Cache.Set(ctx, key("ended", user), strconv.FormatInt(now, 10), max(m.maxLife(), waitLife)); err != nil {
		return err
	}
	var kept session
	found, err := m.get(ctx, key("ses", keep), &kept)
	if err != nil {
		return err
	}
	if found && kept.User == user {
		kept.Kept = now + 1
		if err := m.set(ctx, key("ses", keep), kept, max(time.Duration(kept.ExpiresAt-now)*time.Millisecond, time.Second)); err != nil {
			return err
		}
	}
	all, err := m.Cache.SMembers(ctx, key("user_ses", user))
	if err != nil {
		return err
	}
	slices.Sort(all)
	var done []string
	for _, id := range all {
		if id == keep {
			continue
		}
		if err := m.end(ctx, user, id); err != nil {
			return err
		}
		done = append(done, id)
	}
	if len(done) > 0 {
		m.revoked(ctx, user, done)
	}
	return nil
}
