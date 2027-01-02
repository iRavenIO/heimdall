// Package app starts every service of Heimdall.
package app

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing/fstest"
	"time"

	heimdall "github.com/iRavenIO/heimdall"
	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/jobs"
	"github.com/iRavenIO/heimdall/internal/keys"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/members"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/runs"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/signers"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/token"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/install"
	"github.com/iRavenIO/odin/pkg/instance"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/migrate"
	"github.com/iRavenIO/odin/pkg/netguard"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/sealer"
	"github.com/iRavenIO/odin/pkg/settings"
	"github.com/iRavenIO/odin/pkg/version"
	"github.com/iRavenIO/vor/send"
	"github.com/iRavenIO/vor/tell"
)

const product = "heimdall"

const (
	checkEvery = 5 * time.Second
	ownWait    = 2 * time.Second
	toolsEvery = 5 * time.Minute
	toolsRetry = 10 * time.Second
	drainFor   = 5 * time.Second
	finishIn   = 25 * time.Second
	healEvery  = 60 * time.Second
	tellEvery  = 10 * time.Second
	// A service that missed the message of a changed setting reads it again within a minute.
	rereadAfter = 65 * time.Second
	jobsAtOnce  = 32
)

// ErrRefused says that the installed release does not let this one start.
var ErrRefused = errors.New("the installed release refuses this one")

// The tenant goes into the text of a migration, so it may hold nothing that SQL reads.
var tenantForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func init() {
	registerRoles()
}

// registerRoles gives each role its permissions.
func registerRoles() {
	reader := []string{"heimdall.users.read", "heimdall.members.read", "heimdall.config.read", "heimdall.keys.read",
		"heimdall.providers.read"}
	developer := append(slices.Clone(reader), "heimdall.keys.write")
	admin := append(slices.Clone(developer), "heimdall.users.create", "heimdall.users.write", "heimdall.users.delete",
		"heimdall.groups.write", "heimdall.members.write", "heimdall.config.write")
	authz.RegisterRole("reader", reader...)
	authz.RegisterRole("developer", developer...)
	authz.RegisterRole("admin", admin...)
	authz.RegisterRole("owner", append(slices.Clone(admin), "heimdall.owner.transfer")...)
}

// boot holds the settings the program is started with.
type boot struct {
	name                                       instance.Name
	baseURL, tenant, dbURL, cacheURL, queueURL string
	keyURL, keyRole, keyTokenFile              string
	toolsFile, providersFile, attributesFile   string
	clientsFile, scopesFile                    string
	httpAddr, internalAddr                     string
	// Where Vör is, the folder in which the records for it wait, and the file with the key that sends them.
	vorURL, vorDir, vorTokenFile string
	proxies                      int
	debug                        bool
}

func readBoot() (boot, error) {
	var missing []string
	need := func(name string) string {
		v := os.Getenv(name)
		if v == "" {
			missing = append(missing, name)
		}
		return v
	}
	or := func(name, fallback string) string {
		if v := os.Getenv(name); v != "" {
			return v
		}
		return fallback
	}
	name := need("ODIN_NAME")
	b := boot{
		baseURL:        need("ODIN_BASE_URL"),
		tenant:         need("ODIN_TENANT_ID"),
		dbURL:          need("ODIN_HEIMDALL_DB_URL"),
		cacheURL:       need("ODIN_CACHE_URL"),
		queueURL:       need("ODIN_QUEUE_URL"),
		keyURL:         need("ODIN_KEYSERVICE_URL"),
		keyTokenFile:   os.Getenv("ODIN_KEYSERVICE_TOKEN_FILE"),
		toolsFile:      os.Getenv("ODIN_TOOL_CLIENTS_FILE"),
		providersFile:  os.Getenv("ODIN_SIGNIN_PROVIDERS_FILE"),
		attributesFile: os.Getenv("ODIN_USER_ATTRIBUTES_FILE"),
		clientsFile:    os.Getenv("ODIN_APP_CLIENTS_FILE"),
		scopesFile:     os.Getenv("ODIN_KEY_SCOPES_FILE"),
		vorURL:         os.Getenv("ODIN_VOR_URL"),
		vorDir:         or("ODIN_VOR_DIR", "/var/lib/odin/vor"),
		vorTokenFile:   or("ODIN_VOR_TOKEN_FILE", "/var/run/odin/vor.token"),
		httpAddr:       or("ODIN_HTTP_ADDR", ":8080"),
		internalAddr:   or("ODIN_INTERNAL_ADDR", ":8081"),
		debug:          os.Getenv("ODIN_LOG_LEVEL") == "debug",
	}
	if b.keyTokenFile == "" {
		b.keyRole = need("ODIN_KEYSERVICE_ROLE")
	}
	if len(missing) > 0 {
		return b, fmt.Errorf("missing boot settings: %s", strings.Join(missing, ", "))
	}
	var err error
	if b.name, err = instance.Parse(name); err != nil {
		return b, err
	}
	if !tenantForm.MatchString(b.tenant) {
		return b, errors.New("ODIN_TENANT_ID is not an id")
	}
	n, err := strconv.Atoi(or("ODIN_TRUSTED_PROXIES", "1"))
	if err != nil || n < 0 {
		return b, errors.New("ODIN_TRUSTED_PROXIES is not a count")
	}
	b.proxies = n
	return b, nil
}

type program struct {
	boot
	service string
	db      *rq.DB
	kept    *once.Keeper // the Idempotency-Keys
	whole   atomic.Bool  // rqlite has had a leader and the migrations
	tools   *auth.Tools  // of the bundled tools, in `auth`
	cache   cache.Client
	queue   *queue.Conn
	sealer  *sealer.Sealer
	sso     *sso.Flow
	install *install.Reader
	teller  *tell.Teller
	ledger  ledger.Ledger
	files   fs.FS
	signer  *token.Signer
	// settings is the set the program starts and reads.
	settings *settings.Set
	// jobs is the work of the routes that goes on after their answers.
	jobs *auth.Jobs
	// described are the attributes of a user that the deployment describes.
	described []domain.Described
}

func open(b boot, service string) (p *program, err error) {
	p = &program{boot: b, service: service, settings: heimdall.Settings(), jobs: auth.NewJobs(jobsAtOnce)}
	p.sso = sso.New(clock.System{}, func() bool { return p.settings.Bool(settings.AllowPrivate) })
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if b.attributesFile != "" {
		raw, err := os.ReadFile(b.attributesFile)
		if err != nil {
			return p, errors.New("the file of ODIN_USER_ATTRIBUTES_FILE cannot be read")
		}
		if p.described, err = domain.ParseDescribed(raw); err != nil {
			return p, err
		}
	}
	if b.scopesFile != "" {
		raw, err := os.ReadFile(b.scopesFile)
		if err != nil {
			return p, errors.New("the file of ODIN_KEY_SCOPES_FILE cannot be read")
		}
		list, err := domain.ParseScopes(raw)
		if err != nil {
			return p, fmt.Errorf("the file of ODIN_KEY_SCOPES_FILE is refused: %w", err)
		}
		domain.DeclareScopes(list)
	}
	if p.db, err = rq.Open(b.dbURL); err != nil {
		return p, err
	}
	if p.kept, err = once.Open(p.db, store.KeyPrefix, clock.System{}); err != nil {
		return p, err
	}
	if p.cache, err = cache.Open(b.cacheURL, b.name); err != nil {
		return p, err
	}
	// The user in the address chooses the installation's account.
	if p.queue, err = queue.Open(b.queueURL, b.tenant); err != nil {
		return p, err
	}
	if b.keyTokenFile != "" {
		p.sealer, err = sealer.OpenWithTokenFile(b.keyURL, b.keyTokenFile, b.name)
	} else {
		p.sealer, err = sealer.Open(b.keyURL, b.keyRole, b.name)
	}
	if err != nil {
		return p, err
	}
	p.settings.OpenWith(p.sealer)
	p.install = install.NewReader(p.cache, clock.System{})
	p.teller, err = tell.New(tell.Options{Service: product, Dir: b.vorDir, Address: cmp.Or(b.vorURL, b.baseURL), Audience: b.baseURL,
		Credential: send.TokenFile(b.vorTokenFile), Install: p.install, Most: func() int64 { return p.settings.Int("heimdall.ledger.waiting") }})
	if err != nil {
		return p, err
	}
	p.ledger = ledger.Ledger{Teller: p.teller, Installation: b.tenant}
	p.signer = &token.Signer{Store: p.store(), Sealer: p.sealer, Clock: clock.System{}}
	p.files, err = migrationsFor(b.tenant)
	return p, err
}

func (p *program) store() ledger.Store {
	return ledger.Store{Store: store.Store{DB: store.Bounded(p.db), Tenant: p.tenant, Kept: p.kept}, Ledger: p.ledger}
}

// keepTools reads the file of the tool clients again, sooner after a load that failed.
func (p *program) keepTools(ctx context.Context) {
	for {
		wait := toolsEvery
		if err := p.tools.Load(ctx); err != nil {
			wait = toolsRetry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// handlers of the service `auth`.
func (p *program) auth() *auth.Handlers {
	db, now := p.store(), clock.System{}
	set := auth.Effective(p.settings, p.baseURL)
	return &auth.Handlers{Keys: p.signer, Clients: db, Sessions: &sess.Manager{
		Cache: p.cache, Users: db, Signer: p.signer, Queue: p.queue, Clock: now,
		Settings: p.settings, BaseURL: p.baseURL, Tenant: p.tenant, Ledger: p.ledger,
	},
		Factors: db, Cache: p.cache, Sealer: p.sealer, Outside: db, SSO: p.sso, Accounts: db, Bots: db, Leaves: db, Registrations: db, Issuers: jobs.New(now),
		Users: db, Txns: &txn.Manager{Cache: p.cache, Facts: db, Settings: set, Clock: now},
		Links: txn.Links{Cache: p.cache}, Limits: throttle.Limiter{Cache: p.cache},
		Mail:     mailreq.Sender{Queue: p.queue, Sealer: p.sealer, Clock: now},
		Records:  publish.Mail{Cache: p.cache, Sealer: p.sealer},
		Hasher:   domain.NewHasher(domain.PresentParams, domain.HashesAtOnce),
		Settings: set, Queue: p.queue, Ledger: p.ledger, Jobs: p.jobs, Clock: now, BaseURL: p.baseURL, Proxies: p.proxies,
		Install: p.install, Tools: p.tools,
		AppleApps: func() []string { return p.settings.List(auth.AppleAppsSetting) },
	}
}

// handlers of the service `members`.
func (p *program) members() *members.Handlers {
	now := clock.System{}
	return &members.Handlers{Described: p.described, CheckIssuer: netguard.Check, Store: p.store(), Sessions: &sess.Manager{
		Cache: p.cache, Users: p.store(), Signer: p.signer, Queue: p.queue, Clock: now,
		Settings: p.settings, BaseURL: p.baseURL, Tenant: p.tenant, Ledger: p.ledger,
	},
		Mail:    mailreq.Sender{Queue: p.queue, Sealer: p.sealer, Clock: now},
		Cache:   p.cache,
		Links:   txn.Links{Cache: p.cache},
		Records: publish.Mail{Cache: p.cache, Sealer: p.sealer},
		Hasher:  domain.NewHasher(domain.PresentParams, domain.HashesAtOnce),
		Queue:   p.queue, Settings: p.settings, Clock: now, BaseURL: p.baseURL,
		Sealer: p.sealer, SSO: p.sso,
		Ways: func() store.Ways { return auth.Ways(auth.Effective(p.settings, p.baseURL)) },
	}
}

// handlers of the service `keys`.
func (p *program) runs(verifier *credential.Verifier) *runs.Handlers {
	return &runs.Handlers{Store: p.store(), Records: publish.Run{Cache: p.cache}, Signer: p.signer, Verifier: verifier, Settings: p.settings,
		Clock: clock.System{}, BaseURL: p.baseURL, Tenant: p.tenant, Ledger: p.ledger, Queue: p.queue}
}

func (p *program) keys() *keys.Handlers {
	return &keys.Handlers{Store: p.store(), Records: publish.Key{Cache: p.cache}, Cache: p.cache, Queue: p.queue,
		Settings: p.settings, Clock: clock.System{}, Sessions: &sess.Manager{Cache: p.cache, Clock: clock.System{}, Settings: p.settings}}
}

// handlers of the signing keys, which the service `keys` serves too.
func (p *program) signers() *signers.Handlers {
	return &signers.Handlers{Store: p.store(), Records: publish.Signing{Cache: p.cache}, Cache: p.cache, Queue: p.queue,
		Settings: p.settings, Sealer: p.sealer, Clock: clock.System{},
		Sessions: &sess.Manager{Cache: p.cache, Clock: clock.System{}, Settings: p.settings}}
}

// tellOwner repeats the message about the first owner until Odin has acted on it.
func (p *program) tellOwner(ctx context.Context) {
	h := p.auth()
	tick := time.NewTicker(tellEvery)
	defer tick.Stop()
	for {
		if err := h.TellOwner(ctx); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "owner.not_told", logx.ErrorKind("store"))
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// upkeep does, one copy at a time, what keeps the published records: every minute the list of groups and the mail
// records and key records that are missing, and once an hour the removal of stale key
// records and the copy of the days keys were used.
func (p *program) upkeep(ctx context.Context, id string) {
	records := publish.Mail{Cache: p.cache, Sealer: p.sealer}
	keys, signers, members := p.keys(), p.signers(), p.members()
	users := publish.User{Cache: p.cache, Accounts: p.store(),
		Names: func() []string { return p.settings.List(domain.AttributeNames) }}
	userRecords := func() {
		if err := users.Pass(ctx, p.store()); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "user_records.not_written", logx.ErrorKind("store"))
		}
	}
	renamed := make(chan struct{}, 1)
	p.settings.OnChange(domain.AttributeNames, func() { signal(renamed) })
	go p.rightsChanged(ctx)
	mail := func() error {
		// A suspended user has no mail record: what was written while the suspension began goes here.
		suspended, err := p.store().Suspended(ctx)
		if err != nil {
			return err
		}
		for _, id := range suspended {
			if err := records.Remove(ctx, id); err != nil {
				return err
			}
		}
		if err := (publish.Origins{Cache: p.cache}).Refresh(ctx, p.store().ClientOrigins); err != nil {
			return err
		}
		users, err := p.store().MailUsers(ctx)
		if err != nil {
			return err
		}
		return records.Heal(ctx, users)
	}
	hourly := func() error {
		mine, err := p.cache.SetNX(ctx, cache.Key("heimdall", "lock", "keys_hourly"), id, time.Hour)
		if err != nil || !mine {
			return err
		}
		now := keys.Clock.Now()
		return errors.Join(keys.Sweep(ctx, now), keys.CopyUsed(ctx, now), signers.Sweep(ctx, now), signers.CopyUsed(ctx, now))
	}
	pass := func() {
		mine, err := p.cache.SetNX(ctx, cache.Key("heimdall", "lock", "publish"), id, healEvery-time.Second)
		if err != nil || !mine {
			if err != nil && ctx.Err() == nil {
				logx.Event(ctx, "upkeep.not_run", logx.ErrorKind("cache"))
			}
			return
		}
		if err := (publish.Groups{Cache: p.cache}).Refresh(ctx, p.store().GroupIDs); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "group_record.not_written", logx.ErrorKind("store"))
		}
		if err := (publish.Names{Cache: p.cache}).Refresh(ctx, p.store().Names); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "name_record.not_written", logx.ErrorKind("store"))
		}
		if err := mail(); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "mail_records.not_written", logx.ErrorKind("store"))
		}
		if err := keys.Publish(ctx, keys.Clock.Now()); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "key_records.not_written", logx.ErrorKind("store"))
		}
		if err := p.runs(nil).Upkeep(ctx); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "runs.not_kept", logx.ErrorKind("store"))
		}
		if err := signers.Publish(ctx, signers.Clock.Now()); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "signing_records.not_written", logx.ErrorKind("store"))
		}
		if err := members.EndRoles(ctx, members.Clock.Now()); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "roles.not_ended", logx.ErrorKind("store"))
		}
		if err := members.TakeTOTPOff(ctx, members.Clock.Now()); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "totp.not_taken_off", logx.ErrorKind("store"))
		}
		if err := hourly(); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "keys.not_swept", logx.ErrorKind("store"))
		}
		userRecords()
	}
	tick := time.NewTicker(healEvery)
	defer tick.Stop()
	every(ctx, tick.C, renamed, pass, userRecords)
}

// rightsChanged refuses the tokens of the managers when the owner has changed what a manager may do. Another copy may
// sign one more token with the former rights until it has read the setting, so it is done again after that time.
func (p *program) rightsChanged(ctx context.Context) {
	changed := make(chan struct{}, 1)
	p.settings.OnChange(domain.ManagerRights, func() { signal(changed) })
	refuse := func() {
		managers, err := p.store().Managers(ctx)
		for _, id := range managers {
			err = errors.Join(err, p.members().Sessions.RefuseTokens(ctx, id))
		}
		if err != nil && ctx.Err() == nil {
			logx.Event(ctx, "manager_tokens.not_refused", logx.ErrorKind("store"))
		}
	}
	var again <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			refuse()
			again = time.After(rereadAfter)
		case <-again:
			refuse()
			again = nil
		}
	}
}

// signal wakes whoever waits on c, without waiting itself.
func signal(c chan<- struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// every runs pass at once and at each tick, and renamed when the names of the published attributes change. A
// change is heard by every copy, so it takes no lock.
func every(ctx context.Context, tick <-chan time.Time, changed <-chan struct{}, pass, renamed func()) {
	pass()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			pass()
		case <-changed:
			renamed()
		}
	}
}

func (p *program) close() {
	if p.teller != nil {
		_ = p.teller.Close()
	}
	if p.queue != nil {
		p.queue.Close()
	}
	if p.cache != nil {
		_ = p.cache.Close()
	}
}

// migrationsFor returns the embedded migrations with the installation's tenant in them.
func migrationsFor(tenant string) (fs.FS, error) {
	out := fstest.MapFS{}
	err := fs.WalkDir(heimdall.Migrations, "migrations", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := heimdall.Migrations.ReadFile(path)
		if err != nil {
			return err
		}
		out[path] = &fstest.MapFile{Data: bytes.ReplaceAll(b, []byte("{tenant}"), []byte(tenant))}
		return nil
	})
	return out, err
}

// Run does what the first argument of the program names: a service until ctx ends, or `migrate`.
func Run(ctx context.Context, service string) error {
	b, err := readBoot()
	if err != nil {
		return err
	}
	logx.Setup(os.Stdout, logx.Word(service), b.debug)
	p, err := open(b, service)
	if err != nil {
		return err
	}
	defer p.close()

	state, err := p.install.State(ctx)
	if err != nil {
		return err
	}
	if err := version.CheckStart(state.Version, state.UpgradingTo); err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if service == "migrate" {
		return p.migrate(ctx)
	}
	return p.serve(ctx)
}

func (p *program) migrate(ctx context.Context) error {
	applied, err := migrate.RQLite(ctx, p.db, product, p.files)
	if err != nil {
		return err
	}
	logx.Event(ctx, "migrate.rqlite", logx.Count(len(applied)))
	return p.queue.EnsureStreams(ctx, product)
}

// healthy tells whether the migrations are applied and every store answers.
func (p *program) healthy(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, checkEvery)
	defer cancel()
	return p.small(ctx) && p.cache.Ping(ctx) == nil && p.queue.Ping(ctx) == nil
}

// small is whether rqlite has a leader and the migrations. `auth`, once it has had both, needs only that its node
// still reads: a renewal needs no more, and were every copy unready at once none would be sent to any.
func (p *program) small(ctx context.Context) bool {
	behind, err := migrate.Behind(ctx, p.db, product, p.files)
	if err == nil && !behind && p.db.Ping(ctx) == nil {
		p.whole.Store(true)
		return true
	}
	if p.service != "auth" || !p.whole.Load() || (err == nil && behind) {
		return false
	}
	// The limit of the check may be spent on the leader that is not there.
	own, cancel := context.WithTimeout(context.WithoutCancel(ctx), ownWait)
	defer cancel()
	_, err = p.db.Query(own, rq.None, rq.Stmt{SQL: "SELECT 1"})
	return err == nil
}

// ready is healthy, and for `auth` with a signing key to sign with.
func (p *program) ready(ctx context.Context) bool {
	return p.healthy(ctx) && p.settings.Ready() && (p.service != "auth" || p.signer.Ready())
}

// router builds the Handlers of the service and registers its routes.
func (p *program) router() (*authz.Router, error) {
	verifier := credential.NewVerifier(credential.Config{BaseURL: p.baseURL, Tenant: p.tenant}, p.cache, clock.System{})
	rt := authz.NewRouter(authz.Deps{
		Limits:       httpx.Limits{Product: product, Cache: p.cache, Clock: clock.System{}, Proxies: p.proxies, Keys: p.kept},
		BaseURL:      p.baseURL,
		InstallState: p.install.Phase,
		Verifier:     verifier,
	})
	switch p.service {
	case "auth":
		auth, runs := p.auth(), p.runs(verifier)
		auth.BotTokens = runs
		auth.Register(rt)
		runs.Register(rt)
	case "members":
		p.members().Register(rt)
	case "keys":
		p.keys().Register(rt)
		p.signers().Register(rt)
	default:
		return nil, errors.New("there is no such service")
	}
	return rt, nil
}

// serve answers on both ports until ctx ends, then drains.
func (p *program) serve(ctx context.Context) error {
	// Background work outlives ctx: it is stopped only after the running requests have ended.
	background, stopBackground := context.WithCancel(context.WithoutCancel(ctx))
	var work sync.WaitGroup
	defer func() {
		stopBackground()
		work.Wait()
	}()
	// Runs after the servers have closed and before the queue and the cache do.
	defer p.jobs.Wait()
	if err := p.settings.Start(background, p.cache, p.queue); err != nil {
		return err
	}
	work.Go(func() { p.teller.Run(background) })
	id := ids.New("cpy")
	var ready, stopping atomic.Bool
	work.Go(func() {
		// An upgrade counts this copy only while it is ready.
		version.Report(background, p.cache, product, p.service, id, func() bool { return ready.Load() && !stopping.Load() })
	})
	switch p.service {
	case "auth":
		if err := p.signer.Load(ctx); err != nil {
			logx.Event(ctx, "signing_keys.not_loaded")
		}
		// Read before the first request, so that no tool is asked about while its minimum role is unknown, and
		// made before the work in the background starts, which uses it.
		p.tools = &auth.Tools{File: p.toolsFile, Store: p.store(), Sessions: p.auth().Sessions, Clock: clock.System{}}
		_ = p.tools.Load(ctx) // it says in the log why not, and keepTools tries again
		work.Go(func() { p.signer.Run(background) })
		work.Go(func() { p.tellOwner(background) })
		work.Go(func() { p.keepTools(background) })
	case "members":
		work.Go(func() { p.members().KeepNamedProviders(background, p.providersFile) })
		work.Go(func() { p.members().KeepNamedClients(background, p.clientsFile) })
	case "keys":
		work.Go(func() { p.upkeep(background, id) })
		work.Go(func() { p.kept.Run(background) })
		work.Go(func() {
			p.signer.RunRotation(background, p.cache, id, func() int64 { return p.settings.Int("heimdall.token.signing_key_days") })
		})
	}
	rt, err := p.router()
	if err != nil {
		return err
	}
	counted := &httpx.Metrics{}
	ready.Store(p.ready(ctx))

	internal := http.NewServeMux()
	internal.Handle("/", counted.Count(rt.Internal()))
	internal.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	internal.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() || stopping.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	internal.Handle("GET /metrics", counted)

	public := counted.Count(rt.Public())
	if p.service == "auth" {
		public = auth.Wrap(public)
	}
	public = store.Within(store.RequestLimit, public)

	var servers []*http.Server
	failed := make(chan error, 2)
	defer func() {
		for _, s := range servers {
			_ = s.Close()
		}
	}()
	for _, s := range []*http.Server{
		{Addr: p.httpAddr, Handler: public, ReadHeaderTimeout: 5 * time.Second},
		{Addr: p.internalAddr, Handler: internal, ReadHeaderTimeout: 5 * time.Second},
	} {
		l, err := net.Listen("tcp", s.Addr)
		if err != nil {
			return err
		}
		servers = append(servers, s)
		work.Go(func() {
			if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		})
	}

	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for running := true; running; {
		select {
		case <-tick.C:
			ready.Store(p.ready(ctx))
		case err := <-failed:
			return err
		case <-ctx.Done():
			running = false
		}
	}

	stopping.Store(true)
	<-time.After(drainFor) // the entry stops sending requests here once /readyz fails
	end, cancel := context.WithTimeout(background, finishIn)
	defer cancel()
	var (
		wg    sync.WaitGroup
		ended = make([]error, len(servers))
	)
	for i, s := range servers {
		wg.Go(func() { ended[i] = s.Shutdown(end) })
	}
	wg.Wait()
	return errors.Join(ended...)
}
