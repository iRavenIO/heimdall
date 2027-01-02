package members

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/keys"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/queue"
)

// Users and groups as the panel sees them. The routes take a key with the
// scope; a person's role is checked again by the statement that writes, and only the owner changes the owner.

const (
	usersRead  = "heimdall.users.read"
	usersWrite = "heimdall.users.write"
	// attributeWrite is held for one attribute only, and only by a manager.
	attributeWrite = "heimdall.users.attribute.write"
	usersDelete    = "heimdall.users.delete"
	groupsWrite    = "heimdall.groups.write"

	maxUserBody   = 16 << 10
	mostGroups    = 20
	mostFilters   = 10
	maxPersonName = 100
)

func (h *Handlers) userRoutes(rt *authz.Router) {
	read, write := authz.Rule{Permission: usersRead}, authz.Rule{Permission: usersWrite}
	groups := authz.Rule{Permission: groupsWrite}
	rt.Handle("GET /heimdall/v1/users", h.listUsers, read)
	rt.Handle("GET /heimdall/v1/users/{id}", h.showUser, read)
	// No httpx.Idempotent: the answer, with an address in it, would be kept in the cache.
	rt.Handle("POST /heimdall/v1/users", h.Sessions.Giving(h.addUser), authz.Rule{Permission: usersCreate}, httpx.Idempotent(), httpx.Body(maxUserBody))
	rt.Handle("PATCH /heimdall/v1/users/{id}", h.changeUser, authz.Rule{Permission: usersWrite, Narrow: attributeWrite})
	rt.Handle("DELETE /heimdall/v1/users/{id}", h.removeUser, authz.Rule{Permission: usersDelete})
	rt.Handle("GET /heimdall/v1/users/{id}/sessions", h.userSessions, read)
	rt.Handle("DELETE /heimdall/v1/users/{id}/sessions", h.endUserSessions, write)
	rt.Handle("GET /heimdall/v1/users/{id}/keys", h.userKeys, read)
	rt.Handle("POST /heimdall/v1/users/{id}/totp/removal", h.Sessions.Giving(h.askTOTPOff), write)
	rt.Handle("DELETE /heimdall/v1/users/{id}/totp/removal", h.stopTOTPOff, write)
	rt.Handle("DELETE /heimdall/v1/users/{id}/keys/{key}", h.revokeUserKey, write)
	rt.Handle("GET /heimdall/v1/users/{id}/leaves", h.userLeaves, read)
	rt.Handle("DELETE /heimdall/v1/users/{id}/leaves/{leave}", h.endUserLeave, write)
	rt.Handle("GET /heimdall/v1/user-attributes", h.described, read)
	rt.Handle("GET /heimdall/v1/groups", h.listGroups, read)
	rt.Handle("POST /heimdall/v1/groups", h.addGroup, groups, httpx.Idempotent())
	rt.Handle("PATCH /heimdall/v1/groups/{id}", h.renameGroup, groups)
	rt.Handle("DELETE /heimdall/v1/groups/{id}", h.removeGroup, groups)
	rt.Handle("GET /heimdall/v1/members/{id}/keys", h.madeKeys, authz.Rule{Permission: "heimdall.members.read"})
}

// described is GET /heimdall/v1/user-attributes.
func (h *Handlers) described(w http.ResponseWriter, _ *http.Request) error {
	out := h.Described
	if out == nil {
		out = []domain.Described{}
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"attributes": out})
}

// caller is who writes, as the statements and the events take it. A key that acts for a user writes as a key.
func caller(r *http.Request) (store.Actor, queue.Actor, credential.Caller) {
	c := credential.From(r.Context())
	if c.Kind == credential.User {
		return store.Actor{Person: c.User}, queue.Actor{Kind: c.Kind, ID: c.User}, c
	}
	return store.Actor{Key: c.Key}, queue.Actor{Kind: c.Kind, ID: c.Key}, c
}

func holds(c credential.Caller, permission string) bool {
	if c.Kind == credential.User {
		return authz.Holds(c, permission)
	}
	return slices.Contains(c.Scopes, permission)
}

func (h *Handlers) steps() account.Steps {
	return account.Steps{Store: h.Store, Sessions: h.Sessions, Links: h.Links, Cache: h.Cache, Records: h.Records,
		Queue: h.Queue, Clock: h.Clock}
}

func (h *Handlers) event(ctx context.Context, subject string, actor queue.Actor, data map[string]any) {
	if err := h.Queue.Publish(ctx, subject, actor, data); err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}

func userOf(m store.Member) userBody { return body(m).User }

// one reads a user, deleted or not.
func (h *Handlers) one(ctx context.Context, id string) (store.Member, error) {
	all, err := h.Store.ListUsers(ctx, id, store.Filter{}, store.After{}, 1)
	if err == nil && (id == "" || len(all) == 0) {
		err = errs.New("not_found")
	}
	if err != nil {
		return store.Member{}, err
	}
	return all[0], nil
}

// target reads the user that a write is about, and refuses one the caller may not write.
func (h *Handlers) target(r *http.Request) (store.Member, store.Actor, queue.Actor, error) {
	return h.targetOf(r, false)
}

// targetOf with narrow is for a manager who writes one attribute, of a member too, but never of the owner.
func (h *Handlers) targetOf(r *http.Request, narrow bool) (store.Member, store.Actor, queue.Actor, error) {
	a, by, _ := caller(r)
	a.Narrow = narrow
	ctx, id := r.Context(), r.PathValue("id")
	u, found, err := h.Store.User(ctx, id)
	if err != nil {
		return store.Member{}, a, by, err
	}
	// A bot is changed by the routes for bots, which keep its owner and its rights.
	if !found || u.Bot || u.Status == "deleted" {
		return store.Member{}, a, by, errs.New("not_found")
	}
	may, err := h.Store.May(ctx, a, id)
	if err == nil && !may {
		err = errs.New("forbidden")
	}
	if err != nil {
		return store.Member{}, a, by, err
	}
	m, err := h.one(ctx, id)
	return m, a, by, err
}

func readFilter(q url.Values) (store.Filter, error) {
	f := store.Filter{Prefix: q.Get("q"), Status: q.Get("status"), Group: q.Get("group"), Role: q.Get("role"), Kind: q.Get("kind"),
		Attrs: map[string]string{}}
	switch {
	case !utf8.ValidString(f.Prefix) || len(f.Prefix) > 254:
		return f, httpx.Invalid("q")
	case f.Status != "" && f.Status != "active" && f.Status != "suspended" && f.Status != "deleted":
		return f, httpx.Invalid("status")
	case f.Kind != "" && f.Kind != domain.KindPerson && f.Kind != domain.KindBot:
		return f, httpx.Invalid("kind")
	case f.Role != "" && domain.Rank(f.Role) == 0:
		return f, httpx.Invalid("role")
	}
	for name, values := range q {
		if attr, is := strings.CutPrefix(name, "attr."); is {
			if !domain.AttrName(attr) || len(f.Attrs) == mostFilters {
				return f, httpx.Invalid("attr")
			}
			f.Attrs[attr] = values[0]
		}
	}
	return f, nil
}

func (h *Handlers) listUsers(w http.ResponseWriter, r *http.Request) error {
	f, err := readFilter(r.URL.Query())
	if err != nil {
		return err
	}
	after, limit, err := page(r)
	if err != nil {
		return err
	}
	all, err := h.Store.ListUsers(r.Context(), "", f, after, limit+1)
	if err != nil {
		return err
	}
	var next *string
	if len(all) > limit {
		all = all[:limit]
		last := all[limit-1]
		c := httpx.EncodeCursor(store.After{At: last.CreatedAt.UnixMilli(), ID: last.User.ID})
		next = &c
	}
	out := []userBody{}
	for _, m := range all {
		out = append(out, userOf(m))
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"users": out, "next_cursor": next})
}

func (h *Handlers) answerUser(w http.ResponseWriter, ctx context.Context, status int, id string) error {
	m, err := h.one(ctx, id)
	if err != nil {
		return err
	}
	ways, err := h.Store.SignInWays(ctx, m.User.ID)
	if err != nil {
		return err
	}
	out := userOf(m)
	out.SignIn = &ways
	if out.GroupsFrom, err = h.Store.GroupSources(ctx, m.User.ID); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, status, out)
}

func (h *Handlers) showUser(w http.ResponseWriter, r *http.Request) error {
	return h.answerUser(w, r.Context(), http.StatusOK, r.PathValue("id"))
}

func personName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	return s, s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxPersonName &&
		!strings.ContainsFunc(s, unicode.IsControl)
}

// groupList checks a list of groups that a write names: at most 20, each one there.
func (h *Handlers) groupList(ctx context.Context, in []string) ([]string, error) {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > mostGroups {
		return nil, httpx.Invalid("groups")
	}
	for _, id := range out {
		g, err := h.Store.Groups(ctx, id)
		if err != nil {
			return nil, err
		}
		if id == "" || len(g) == 0 {
			return nil, httpx.Invalid("groups")
		}
	}
	return append([]string{}, out...), nil
}

// addUser makes an account. Attributes and groups can give access in the products, so they ask for users.write
// besides.
func (h *Handlers) addUser(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	a, by, c := caller(r)
	var in struct {
		Email      string          `json:"email"`
		Name       string          `json:"display_name"`
		Password   *string         `json:"password"`
		Verified   bool            `json:"email_verified"`
		Attributes json.RawMessage `json:"attributes"`
		Groups     []string        `json:"groups"`
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return err
	}
	if (len(in.Attributes) > 0 || len(in.Groups) > 0) && !holds(c, usersWrite) {
		return errs.New("forbidden")
	}
	address, err := domain.ParseAddress(in.Email)
	if err != nil {
		return httpx.Invalid("email")
	}
	name, ok := personName(in.Name)
	if !ok {
		return httpx.Invalid("display_name")
	}
	attributes := "{}"
	if len(in.Attributes) > 0 {
		if attributes, err = domain.ValidAttrs(in.Attributes); err != nil {
			return httpx.Invalid("attributes")
		}
		if err := byPerson(c, "{}", attributes); err != nil {
			return err
		}
	}
	if id, ok := once.Found(ctx); ok {
		u, found, err := h.Store.User(ctx, id)
		if err == nil && (!found || u.Status == domain.StatusDeleted) {
			err = errs.New("not_found")
		}
		if err != nil {
			return err
		}
		return h.userAdded(ctx, w, by, u, in.Password == nil)
	}
	groups, err := h.groupList(ctx, in.Groups)
	if err != nil {
		return err
	}
	hash := ""
	if in.Password != nil {
		if domain.ValidPassword(*in.Password) != nil {
			return httpx.Invalid("password")
		}
		if hash, err = h.Hasher.Hash(ctx, *in.Password); err != nil {
			return err
		}
	}
	u := domain.User{ID: ids.New(domain.PrefixUser), Email: address.Shown, EmailNorm: address.Norm, DisplayName: name,
		Verified: in.Verified, Status: domain.StatusActive}
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	made, err := h.Store.AddUser(ctx, u, hash, attributes, groups, a, h.Clock.Now())
	if err != nil {
		return err
	}
	if !made {
		if _, taken, err := h.Store.UserByAddress(ctx, u.EmailNorm); err != nil || !taken {
			if err == nil {
				err = errs.New("forbidden")
			}
			return err
		}
		return errs.New("email_taken")
	}
	return h.userAdded(ctx, w, by, u, hash == "")
}

// userAdded does what follows a new account, and can be done again: one without a password then gets a second link.
func (h *Handlers) userAdded(ctx context.Context, w http.ResponseWriter, by queue.Actor, u domain.User, link bool) error {
	if err := h.Records.Put(ctx, u); err != nil {
		logx.Event(ctx, "mail_record.not_written", logx.ID(u.ID))
	}
	h.Sessions.Published().Refresh(ctx, u.ID)
	h.event(ctx, "odin.heimdall.user.created", by, map[string]any{"user": u.ID, "kind": domain.KindPerson})
	// One without a password sets one by a link, as after a forgotten one.
	if link && h.Settings.Text(mailHost) != "" {
		if err := h.invitePerson(ctx, by, u.ID); err != nil {
			logx.Event(ctx, "mail.not_requested", logx.ID(u.ID))
		}
	}
	return h.answerUser(w, ctx, http.StatusCreated, u.ID)
}

func (h *Handlers) invitePerson(ctx context.Context, by queue.Actor, user string) error {
	life := time.Duration(h.Settings.Int(inviteDays)) * 24 * time.Hour
	token, err := h.Links.NewInvited(ctx, user, h.Clock.Now().UnixMilli(), life)
	if err != nil {
		return err
	}
	link := strings.TrimRight(h.BaseURL, "/") + "/reset?" + url.Values{"token": {token}}.Encode()
	return h.Mail.Send(ctx, by, mailreq.Mail{Template: mailreq.InviteUser, User: user, Data: map[string]string{"link": link}})
}

func forbidden(err error) bool {
	var e *errs.Error
	return errors.As(err, &e) && e.Code == "forbidden"
}

// changedAttrs names the attributes in which the two objects differ. One that is missing differs too. known and ok say whether
// each text is an object.
func changedAttrs(before, after string) (names []string, known, ok bool) {
	read := func(text string) (out map[string]any, ok bool) {
		d := json.NewDecoder(strings.NewReader(text))
		d.UseNumber()
		return out, d.Decode(&out) == nil
	}
	old, known := read(before)
	now, ok := read(after)
	for name, b := range now {
		if a, in := old[name]; !in || !reflect.DeepEqual(a, b) {
			names = append(names, name)
		}
	}
	for name := range old {
		if _, stays := now[name]; !stays {
			names = append(names, name)
		}
	}
	return names, known, ok
}

// onlyTheirs tells whether the two objects differ at most in attributes that the manager may write. What is no object is
// not judged here: ValidAttrs refuses it.
func onlyTheirs(who credential.Caller, before, after string) bool {
	names, known, ok := changedAttrs(before, after)
	if !ok {
		return true
	}
	return known && !slices.ContainsFunc(names, func(name string) bool { return !authz.HoldsFor(who, attributeWrite, name) })
}

// byPerson refuses a change of an attribute that only a signed-in person may write, unless one makes it who may: the
// owner, an administrator, or a manager with the right for this attribute.
func byPerson(who credential.Caller, before, after string) error {
	names, _, _ := changedAttrs(before, after)
	for _, name := range names {
		if !domain.ByPerson(name) {
			continue
		}
		may := authz.Holds(who, usersWrite)
		if who.Role == authz.Manager {
			may = authz.HoldsFor(who, attributeWrite, name)
		}
		if !may || who.Key != "" {
			return errs.New("forbidden", map[string]any{"reason": "attribute_by_person", "attribute": name})
		}
	}
	return nil
}

// changeUser is PATCH /heimdall/v1/users/{id}.
func (h *Handlers) changeUser(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Version    int64           `json:"version"`
		Name       *string         `json:"display_name"`
		Status     *string         `json:"status"`
		Attributes json.RawMessage `json:"attributes"`
		Groups     *[]string       `json:"groups"`
		Revoke     []string        `json:"revoke_keys"`
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return err
	}
	// Groups and attributes give rights in the products, and a suspended user may come in again. The rest takes away.
	if in.Groups != nil || len(in.Attributes) > 0 || in.Status != nil && *in.Status == domain.StatusActive {
		if err := h.Sessions.Proved(r); err != nil {
			return err
		}
	}
	ctx := r.Context()
	who := credential.From(ctx)
	// A manager who may write some attributes, and nothing else of this user.
	narrow := who.Role == authz.Manager && !authz.Holds(who, usersWrite)
	attributesOnly := in.Name == nil && in.Status == nil && in.Groups == nil && in.Revoke == nil && len(in.Attributes) > 0
	if narrow && !attributesOnly {
		return errs.New("forbidden")
	}
	m, a, by, err := h.targetOf(r, narrow)
	if err != nil && who.Role == authz.Manager && !narrow && attributesOnly && forbidden(err) {
		// The user is a member. Then only the right for the one attribute counts.
		narrow = true
		m, a, by, err = h.targetOf(r, true)
	}
	if err != nil {
		return err
	}
	if narrow && !onlyTheirs(who, m.Attributes, string(in.Attributes)) {
		return errs.New("forbidden")
	}
	id := m.User.ID
	c := store.Change{User: id, DisplayName: m.User.DisplayName, Status: m.User.Status, Attributes: m.Attributes,
		Version: in.Version}
	var fields []string
	if in.Name != nil {
		var ok bool
		if c.DisplayName, ok = personName(*in.Name); !ok {
			return httpx.Invalid("display_name")
		}
		fields = append(fields, "display_name")
	}
	if in.Status != nil {
		if *in.Status != "active" && *in.Status != "suspended" {
			return httpx.Invalid("status")
		}
		// Nobody suspends themself, and the owner is not suspended, by their own hand either.
		if _, _, who := caller(r); who.User == id || m.Role == domain.RoleOwner {
			return errs.New("forbidden")
		}
		c.Status = *in.Status
		fields = append(fields, "status")
	}
	if len(in.Attributes) > 0 {
		if c.Attributes, err = domain.ValidAttrs(in.Attributes); err != nil {
			return httpx.Invalid("attributes")
		}
		// Once more, of the form in which they are kept.
		if narrow && !onlyTheirs(who, m.Attributes, c.Attributes) {
			return errs.New("forbidden")
		}
		if err := byPerson(who, m.Attributes, c.Attributes); err != nil {
			return err
		}
		fields = append(fields, "attributes")
	}
	if in.Groups != nil {
		if c.Groups, err = h.groupList(ctx, *in.Groups); err != nil {
			return err
		}
		fields = append(fields, "groups")
	}
	// Keys are revoked with a suspension, as with a role that is lost, and with no other change.
	if len(in.Revoke) > 0 && (in.Status == nil || c.Status != "suspended" || m.User.Status == "suspended") {
		return httpx.Invalid("revoke_keys")
	}
	revoke, err := h.checkKeys(r, id, in.Revoke)
	if err != nil {
		return err
	}
	if in.Version != m.Version {
		return errs.New("version_conflict")
	}
	// Begun, it is finished: a suspension must not stop between the row and the sessions.
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	suspend := in.Status != nil && c.Status == "suspended"
	// Before the write, so that a failure after it cannot leave the sessions.
	if suspend {
		if err := h.Sessions.RevokeUser(ctx, id); err != nil {
			return err
		}
		if err := h.Sessions.Published().Remove(ctx, id); err != nil {
			return err
		}
	}
	written, err := h.Store.ChangeUser(ctx, c, a, h.Clock.Now(), revoke...)
	if err != nil {
		return err
	}
	if !written {
		h.Sessions.Published().Refresh(ctx, id)
		return errs.New("version_conflict")
	}
	if !suspend {
		h.Sessions.Published().Refresh(ctx, id)
	}
	switch {
	case suspend:
		if err = h.suspended(ctx, id); err == nil {
			err = h.withdrawChosen(ctx, by, revoke)
		}
	case c.Status == "active":
		err = h.steps().Republish(ctx, id)
		if err == nil && in.Status != nil {
			u := m.User
			err = h.Records.Put(ctx, domain.User{ID: u.ID, Email: u.Email, Locale: u.Locale})
		}
	}
	if err != nil {
		return err
	}
	if len(fields) > 0 {
		h.event(ctx, "odin.heimdall.user.updated", by, map[string]any{"user": id, "fields": fields})
	}
	return h.answerUser(w, ctx, http.StatusOK, id)
}

// suspended ends everything a suspended user holds. It is safe to repeat.
func (h *Handlers) suspended(ctx context.Context, id string) error {
	// Again after the write, for a sign-in made in between.
	if err := h.Sessions.RevokeUser(ctx, id); err != nil {
		return err
	}
	if err := h.Links.EndVerifications(ctx, id); err != nil {
		return err
	}
	// Again, for a pass that wrote the record from the row as it was.
	if err := h.Sessions.Published().Remove(ctx, id); err != nil {
		return err
	}
	if err := h.steps().WithdrawKeys(ctx, id); err != nil {
		return err
	}
	if err := h.steps().WithdrawRuns(ctx, id, ""); err != nil {
		return err
	}
	return h.Records.Remove(ctx, id)
}

// removeUser is DELETE /heimdall/v1/users/{id}: the steps of a user's own deletion.
func (h *Handlers) removeUser(w http.ResponseWriter, r *http.Request) error {
	ctx, id := r.Context(), r.PathValue("id")
	a, by, c := caller(r)
	revoke, err := h.chosenKeys(r, id)
	if err != nil {
		return err
	}
	u, found, err := h.Store.User(ctx, id)
	if err != nil {
		return err
	}
	if !found || u.Bot {
		return errs.New("not_found")
	}
	may, err := h.Store.May(ctx, a, id)
	if err != nil {
		return err
	}
	if !may || c.User == id {
		return errs.New("forbidden")
	}
	var told func(context.Context)
	if u.Status != "deleted" && h.Settings.Text(mailHost) != "" && u.Status == domain.StatusActive {
		told = func(ctx context.Context) {
			if err := h.Mail.Send(ctx, by, mailreq.Mail{Template: mailreq.AccountChanged, Address: u.Email,
				Data: map[string]string{"what": "account_deleted"}}); err != nil {
				logx.Event(ctx, "mail.not_requested", logx.ID(id))
			}
		}
	}
	err = h.steps().Delete(ctx, id, by, func(ctx context.Context) (bool, error) {
		gone, err := h.Store.DeleteUser(ctx, id, a, revoke, h.Clock.Now())
		if err != nil || !gone {
			return gone, err
		}
		return true, h.withdrawChosen(ctx, by, revoke)
	}, told)
	if err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *Handlers) userSessions(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.one(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	all, err := h.Sessions.List(ctx, m.User.ID)
	if err != nil {
		return err
	}
	out := []map[string]any{}
	for _, s := range all {
		c, _, err := h.Store.SignInClient(ctx, s.Client)
		if err != nil {
			return err
		}
		out = append(out, map[string]any{"id": s.ID, "client": map[string]string{"id": s.Client, "name": c.Name}, "ua": s.UA,
			"created_at":   time.UnixMilli(s.Created).UTC().Format(stamp),
			"last_seen_at": time.UnixMilli(s.LastSeen).UTC().Format(stamp), "current": false})
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (h *Handlers) endUserSessions(w http.ResponseWriter, r *http.Request) error {
	m, _, _, err := h.target(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	if err := h.Sessions.RevokeUser(ctx, m.User.ID); err != nil {
		return err
	}
	if err := h.Links.EndVerifications(ctx, m.User.ID); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func shownKeys(all []store.Key) []any {
	out := []any{}
	for _, k := range all {
		out = append(out, keys.Shown(k, ""))
	}
	return out
}

func (h *Handlers) userKeys(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.one(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	all, err := h.Store.OwnKeys(ctx, m.User.ID)
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"keys": shownKeys(all), "next_cursor": nil})
}

func (h *Handlers) revokeUserKey(w http.ResponseWriter, r *http.Request) error {
	m, _, by, err := h.target(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	id := r.PathValue("key")
	hash, found, err := h.Store.RevokeOwnKey(ctx, m.User.ID, id, h.Clock.Now())
	if err != nil {
		return err
	}
	if !found {
		return errs.New("not_found")
	}
	if err := h.steps().Withdraw(ctx, domain.UserKey{ID: id, Hash: hash}); err != nil {
		return err
	}
	h.event(ctx, "odin.heimdall.key.revoked", by, map[string]any{"key": id, "by": by.ID})
	return httpx.NoContent(w)
}

// madeKeys is GET /heimdall/v1/members/{id}/keys: the installation keys a person made, which work on when the
// person loses a role. Those that act for users are marked, for the console to choose beforehand.
func (h *Handlers) madeKeys(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if c := credential.From(ctx); c.Kind != credential.User || !authz.RoleHolds(c.Role, "heimdall.keys.read") {
		return errs.New("forbidden")
	}
	all, err := h.Store.MadeKeys(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	out := []map[string]any{}
	for _, k := range all {
		out = append(out, map[string]any{"key": keys.Shown(k, ""), "acts_for_users": slices.Contains(k.Scopes, credential.ActForUser)})
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"keys": out})
}

// chosenKeys reads {"revoke_keys"} of a request that takes a role or removes a person, when it has a body. Each
// must be an installation key that works and that this person made; the caller must hold keys.write.
func (h *Handlers) chosenKeys(r *http.Request, maker string) ([]string, error) {
	var in struct {
		Revoke []string `json:"revoke_keys"`
	}
	if r.ContentLength == 0 {
		return nil, nil
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return nil, err
	}
	return h.checkKeys(r, maker, in.Revoke)
}

func (h *Handlers) checkKeys(r *http.Request, maker string, chosen []string) ([]string, error) {
	if len(chosen) == 0 {
		return nil, nil
	}
	if c := credential.From(r.Context()); c.Kind != credential.User || !authz.RoleHolds(c.Role, "heimdall.keys.write") {
		return nil, errs.New("forbidden")
	}
	made, err := h.Store.MadeKeys(r.Context(), maker)
	if err != nil {
		return nil, err
	}
	for _, id := range chosen {
		if !slices.ContainsFunc(made, func(k store.Key) bool { return k.ID == id }) {
			return nil, httpx.Invalid("revoke_keys")
		}
	}
	return chosen, nil
}

// withdrawChosen takes the keys revoked with a change out of the cache. The upkeep does it again for a minute's
// worth of stops.
func (h *Handlers) withdrawChosen(ctx context.Context, by queue.Actor, chosen []string) error {
	for _, id := range chosen {
		k, hash, found, err := h.Store.Key(ctx, id)
		if err != nil {
			return err
		}
		// Another made the same change first, without this revocation.
		if !found || k.RevokedAt.IsZero() {
			return errs.New("version_conflict")
		}
		if err := h.steps().Withdraw(ctx, domain.UserKey{ID: id, Hash: hash}); err != nil {
			return err
		}
		data := map[string]any{"key": id, "by": by.ID}
		if k.Client != "" {
			data["client"] = k.Client
		}
		h.event(ctx, "odin.heimdall.key.revoked", by, data)
	}
	return nil
}
