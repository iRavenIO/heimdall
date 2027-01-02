package auth

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/install"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	memberChanged = "odin.heimdall.member.changed"
	// Tries at the setup code from one network address.
	ownerTries  = 5
	ownerWindow = time.Minute
)

// Installation reads the entry odin:install.
type Installation interface {
	CheckSetupCode(ctx context.Context, code string) bool
	Phase(ctx context.Context) (string, error)
}

// firstOwner is POST /heimdall/v1/install/first-owner.
func (h *Handlers) firstOwner(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	// Counted before anything else, so that no request learns anything for free.
	ok, retry, err := h.Limits.Hit(ctx, "first_owner", throttle.Network(httpx.ClientAddress(r, h.Proxies)), ownerTries, ownerWindow)
	if err != nil {
		return err
	}
	if !ok {
		return limited(retry)
	}
	var in struct {
		SetupCode   string `json:"setup_code"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	address, err := domain.ParseAddress(in.Email)
	if err != nil {
		return httpx.Invalid("email")
	}
	if domain.ValidPassword(in.Password) != nil {
		return httpx.Invalid("password")
	}
	name := strings.TrimSpace(in.DisplayName)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxName || strings.ContainsFunc(name, unicode.IsControl) {
		return httpx.Invalid("display_name")
	}
	if id, ok := once.Found(ctx); ok {
		return h.ownerMade(ctx, w, id)
	}
	if _, found, err := h.Users.Owner(ctx); err != nil || found {
		if found {
			return errs.New("owner_exists")
		}
		return err
	}
	if !h.Install.CheckSetupCode(ctx, in.SetupCode) {
		return errs.New("setup_code_invalid")
	}
	hash, err := h.Hasher.Hash(ctx, in.Password)
	if err != nil {
		return err
	}
	u := domain.User{ID: ids.New(domain.PrefixUser), Email: address.Shown, EmailNorm: address.Norm, DisplayName: name,
		Status: domain.StatusActive, Verified: true}
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	made, err := h.Users.CreateOwner(ctx, u, hash, h.Clock.Now())
	if err != nil {
		return err
	}
	if !made {
		if _, found, err := h.Users.Owner(ctx); err != nil || found {
			if found {
				return errs.New("owner_exists")
			}
			return err
		}
		return errs.New("email_taken")
	}
	// The owner is written; what follows is repeated if it fails: the mail record by the upkeep of the records,
	// the message by TellOwner.
	if err := h.Records.Put(ctx, u); err != nil {
		logx.Event(ctx, "mail_record.not_written", logx.ErrorKind("cache"))
	}
	return h.ownerMade(ctx, w, u.ID)
}

func (h *Handlers) ownerMade(ctx context.Context, w http.ResponseWriter, id string) error {
	h.Sessions.Published().Refresh(ctx, id)
	account.RoleChanged(ctx, h.Queue, actor(id), id, "", domain.RoleOwner)
	h.memberChanged(ctx, id, domain.RoleOwner, id)
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusCreated, map[string]string{"user": id})
}

// memberChanged does not fail its caller: what it announces has already happened.
func (h *Handlers) memberChanged(ctx context.Context, user, role, by string) {
	err := h.Queue.Publish(ctx, memberChanged, queue.Actor{Kind: "user", ID: by},
		map[string]string{"user": user, "role": role, "by": by})
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}

// TellOwner publishes the message about the owner again for as long as the installation is still fresh: Odin
// leaves that state only on this message, which may have been lost with the queue away or the program stopped.
func (h *Handlers) TellOwner(ctx context.Context) error {
	phase, err := h.Install.Phase(ctx)
	if err != nil || phase != install.Fresh {
		return err
	}
	owner, found, err := h.Users.Owner(ctx)
	if err != nil || !found {
		return err
	}
	return h.Queue.Publish(ctx, memberChanged, queue.Actor{Kind: "user", ID: owner},
		map[string]string{"user": owner, "role": domain.RoleOwner, "by": owner})
}
