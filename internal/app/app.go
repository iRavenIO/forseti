// Package app starts every service of Forseti.
package app

import (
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
	"time"

	root "github.com/iRavenIO/forseti"
	"github.com/iRavenIO/forseti/internal/alerts"
	"github.com/iRavenIO/forseti/internal/documents"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/effective"
	"github.com/iRavenIO/forseti/internal/groups"
	"github.com/iRavenIO/forseti/internal/head"
	"github.com/iRavenIO/forseti/internal/ledger"
	"github.com/iRavenIO/forseti/internal/sets"
	"github.com/iRavenIO/forseti/internal/store"
	"github.com/iRavenIO/forseti/internal/view"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/install"
	"github.com/iRavenIO/odin/pkg/instance"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/migrate"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/sealer"
	"github.com/iRavenIO/odin/pkg/settings"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
	"github.com/iRavenIO/odin/pkg/version"
	"github.com/iRavenIO/vor/send"
	"github.com/iRavenIO/vor/tell"
)

const (
	product = "forseti"
	// Migrate is the command that brings the tables up to date.
	Migrate = "migrate"

	keeping   = "documents"
	answering = "effective"

	// storeBehind is the alert for a database that holds less than what was published.
	storeBehind = "forseti.store.behind"
	// Its causes: the epoch or seq is lower, or there is no epoch.
	lowerState = "lower"
	noEpoch    = "no epoch"

	checkEvery = 5 * time.Second
	drainFor   = 5 * time.Second
	finishIn   = 25 * time.Second
)

// Services are the run modes of the program.
var Services = []string{keeping, answering}

// ErrRefused says that the installed release does not let this one start.
var ErrRefused = errors.New("the installed release refuses this one")

// The tenant names what the installation owns in the shared stores.
var tenantForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// boot holds the boot settings: what the program reads from its environment.
type boot struct {
	name                                       instance.Name
	baseURL, tenant, dbURL, cacheURL, queueURL string
	keyURL, keyRole, keyTokenFile              string
	httpAddr, internalAddr                     string
	proxies                                    int
	debug                                      bool
	// Where Vör is, the folder in which the records for it wait, and the file with the key that sends them.
	vorURL, vorDir, vorTokenFile string
}

func readBoot(get func(string) string) (boot, error) {
	b := boot{
		keyTokenFile: get("ODIN_KEYSERVICE_TOKEN_FILE"),
		httpAddr:     ":8080",
		internalAddr: ":8081",
		proxies:      1,
		debug:        get("ODIN_LOG_LEVEL") == "debug",
		vorURL:       get("ODIN_VOR_URL"),
		vorDir:       cmp.Or(get("ODIN_VOR_DIR"), "/var/lib/forseti/vor"),
		vorTokenFile: cmp.Or(get("ODIN_VOR_TOKEN_FILE"), "/var/run/forseti/vor.token"),
	}
	var name string
	needed := map[string]*string{
		"ODIN_NAME":     &name,
		"ODIN_BASE_URL": &b.baseURL, "ODIN_TENANT_ID": &b.tenant, "ODIN_FORSETI_DB_URL": &b.dbURL,
		"ODIN_CACHE_URL": &b.cacheURL, "ODIN_QUEUE_URL": &b.queueURL, "ODIN_KEYSERVICE_URL": &b.keyURL,
	}
	if b.keyTokenFile == "" {
		needed["ODIN_KEYSERVICE_ROLE"] = &b.keyRole
	}
	var missing []string
	for name, to := range needed {
		if *to = get(name); *to == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return b, fmt.Errorf("missing boot settings: %s", strings.Join(missing, ", "))
	}
	var err error
	if b.name, err = instance.Parse(name); err != nil {
		return b, err
	}
	if !tenantForm.MatchString(b.tenant) {
		return b, errors.New("ODIN_TENANT_ID is not an id")
	}
	if v := get("ODIN_HTTP_ADDR"); v != "" {
		b.httpAddr = v
	}
	if v := get("ODIN_INTERNAL_ADDR"); v != "" {
		b.internalAddr = v
	}
	if v := get("ODIN_TRUSTED_PROXIES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return b, errors.New("ODIN_TRUSTED_PROXIES is not a count")
		}
		b.proxies = n
	}
	return b, nil
}

type program struct {
	boot
	service  string
	db       *rq.DB
	cache    cache.Client
	queue    *queue.Conn
	sealer   *sealer.Sealer
	install  *install.Reader
	files    fs.FS
	settings *settings.Set
	clock    clock.Clock
	keys     effective.Keys
	reads    effective.Reads
	signer   func() effective.Signer
	waits    effective.Waits
	reader   atomic.Pointer[keeper.Reader]
	behind   alerts.Standing
	book     alerts.Book
	// documents is made by keeper.
	documents *documents.Service
	teller    *tell.Teller
	// told is the teller, or that of a test.
	told ledger.Teller
	once sync.Once
	// headsOpen says that the heads were written, and the signing key made, since this copy started.
	headsOpen, headsFailed bool
}

// open makes the connections. The caller closes the program also when open fails.
func (p *program) open() (err error) {
	if p.db, err = rq.Open(p.dbURL); err != nil {
		return err
	}
	if p.cache, err = cache.Open(p.cacheURL, p.name); err != nil {
		return err
	}
	if p.queue, err = queue.Open(p.queueURL, p.tenant); err != nil {
		return err
	}
	if p.keyTokenFile != "" {
		p.sealer, err = sealer.OpenWithTokenFile(p.keyURL, p.keyTokenFile, p.name)
	} else {
		p.sealer, err = sealer.Open(p.keyURL, p.keyRole, p.name)
	}
	if err != nil {
		return err
	}
	p.settings = root.Settings().OpenWith(p.sealer)
	p.install = install.NewReader(p.cache, clock.System{})
	p.files = root.Migrations
	if p.teller, err = tell.New(tell.Options{Service: product, Dir: p.vorDir, Address: cmp.Or(p.vorURL, p.baseURL), Audience: p.baseURL,
		Credential: send.TokenFile(p.vorTokenFile), Install: p.install, Most: func() int64 { return p.settings.Int("forseti.ledger.waiting") }}); err != nil {
		return err
	}
	p.told = p.teller
	p.connect()
	return nil
}

// connect gives the parts of the program its stores.
func (p *program) connect() {
	p.behind = alerts.Standing{Alerts: alerts.Alerts{Queue: p.queue}, Key: storeBehind}
	p.book.Table, p.book.Alerts, p.book.Clock = p.store(), alerts.Alerts{Queue: p.queue}, p.clock
	p.keys.Store, p.keys.Queue, p.keys.Clock = p.store(), p.queue, p.clock
	p.keys.Ledger = p.ledger()
	p.reads, p.signer = p.store(), p.keys.Signer
	p.waits.Cache, p.waits.Clock = p.cache, p.clock
	p.waits.Most = func() int64 { return p.settings.Int("forseti.effective.waiters") }
}

func (p *program) ledger() ledger.Ledger {
	return ledger.Ledger{Teller: p.told, Installation: p.tenant}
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

// Run does what the first argument of the program names: a service until ctx ends, or `migrate`.
func Run(ctx context.Context, command string) error {
	b, err := readBoot(os.Getenv)
	if err != nil {
		return err
	}
	logx.Setup(os.Stdout, logx.Word(command), b.debug)
	p := &program{boot: b, service: command, clock: clock.System{}}
	defer p.close()
	if err := p.open(); err != nil {
		return err
	}
	state, err := p.install.State(ctx)
	if err != nil {
		return err
	}
	if err := version.CheckStart(state.Version, state.UpgradingTo); err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if command == Migrate {
		return p.migrate(ctx)
	}
	return p.serve(ctx)
}

// migrate makes the tables and the streams of the queue. What is there stays.
func (p *program) migrate(ctx context.Context) error {
	applied, err := migrate.RQLite(ctx, p.db, product, p.files)
	if err != nil {
		return err
	}
	logx.Event(ctx, "migrate.rqlite", logx.Count(len(applied)))
	return p.queue.EnsureStreams(ctx, product)
}

// tablesReady tells whether the migrations are applied and rqlite answers.
func (p *program) tablesReady(ctx context.Context) bool {
	behind, err := migrate.Behind(ctx, p.db, product, p.files)
	return err == nil && !behind && p.db.Ping(ctx) == nil
}

func (p *program) ready(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, checkEvery)
	defer cancel()
	return p.settings.Ready() && p.tablesReady(ctx) && p.cache.Ping(ctx) == nil && p.queue.Ping(ctx) == nil && p.openHeads(ctx)
}

// openHeads opens the keeper once, and tries again at the next call when it fails. The tables must be there. Only
// answering gets a way to the signing key.
func (p *program) openHeads(ctx context.Context) bool {
	if p.headsOpen {
		return true
	}
	base := head.Config(p.store(), p.cache, func(ctx context.Context, behind bool) { p.behind.Set(ctx, lowerState, behind) })
	var err error
	if p.service == answering {
		var has bool
		if has, err = p.store().HasEpoch(ctx); err == nil {
			err = p.keys.Open(ctx, base, p.sealer, p.baseURL, p.tenant)
		}
		if err == nil {
			p.reader.Store(p.keys.Reader())
			if !has {
				p.ledger().First(ctx)
			}
		}
	} else {
		var r *keeper.Reader
		if r, err = keeper.OpenReader(ctx, base); err == nil {
			p.reader.Store(r)
		}
	}
	if err != nil && !p.headsFailed {
		why := logx.Word("store")
		switch {
		case errs.Is(err, "key_service_unavailable"):
			why = "key_service"
		case errors.Is(err, sealer.ErrRefused):
			why = "refused"
		}
		logx.Event(ctx, "heads.not_opened", logx.ErrorKind(why))
	}
	p.headsOpen, p.headsFailed = err == nil, err != nil
	return p.headsOpen
}

// records are the published records of this copy.
type records struct {
	*keeper.Reader
	p *program
}

// Behind tells whether the database holds less than what was published. The keeper compares the two, and writes the record
// if it may. A database that has no epoch at all, while there is a record, was lost or is from before the first key. That
// ends only when there is an epoch and the keeper has compared it: until then an error leaves it as it is.
func (r records) Behind(ctx context.Context) (bool, error) {
	for again := false; ; again = true {
		err := r.WriteHead(ctx, domain.Run)
		if err == nil || errors.Is(err, keeper.ErrBehind) {
			r.p.behind.Set(ctx, noEpoch, false)
			return r.Reader.Behind(), nil
		}
		if !errors.Is(err, keeper.ErrNoEpoch) {
			return false, err
		}
		_, published, err := r.p.cache.Get(ctx, head.Key(domain.Run))
		if err != nil {
			return false, err
		}
		// The first epoch can have begun in between, with its record: the keeper is asked once more.
		if published && !again {
			continue
		}
		if published {
			r.p.behind.Set(ctx, noEpoch, true)
		}
		return r.p.behind.Holds(noEpoch), nil
	}
}

// heads gives the published records.
func (p *program) heads() (documents.Heads, error) {
	r := p.reader.Load()
	if r == nil {
		return nil, errs.New("policy_not_ready")
	}
	return records{r, p}, nil
}

// state gives the statement that reads the epoch and the seq of a kind, when the database is not behind what was published.
func (p *program) state(ctx context.Context, kind string) (rq.Stmt, error) {
	r := p.reader.Load()
	if r == nil {
		return rq.Stmt{}, errs.New("policy_not_ready")
	}
	behind, err := records{r, p}.Behind(ctx)
	if err == nil && behind {
		err = errs.New("policy_behind")
	}
	if err != nil {
		return rq.Stmt{}, err
	}
	return r.ReadState(kind)
}

// pass writes the published records again, and tells of what the queue did not take. Before they are open there is nothing
// to do: to open them writes them. The service that signs also ends an old key.
func (p *program) pass(ctx context.Context) error {
	r := p.reader.Load()
	if r == nil {
		return nil
	}
	again := r.Pass
	if p.service == answering {
		again = p.keys.Pass
	}
	err := again(ctx)
	behind, unknown := records{r, p}.Behind(ctx)
	if p.service == keeping && !behind && unknown == nil {
		// What a database that came back from a backup says about the alerts is old.
		if err := p.book.Pass(ctx, p.keeper().InConflict); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "alert.pass_failed")
		}
		if err := p.store().EndSets(ctx, p.clock.Now().Add(-sets.Keep).UnixMilli()); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "sets.not_ended", logx.ErrorKind("store"))
		}
	}
	return errors.Join(err, unknown)
}

// keeper is the one part of this copy that saves and checks documents.
func (p *program) keeper() *documents.Service {
	p.once.Do(func() {
		p.documents = &documents.Service{
			Store:    p.store(),
			Groups:   groups.Published{Cache: p.cache}.Existing,
			MaxBytes: func() int64 { return p.settings.Int("forseti.documents.max_kib") << 10 },
			Heads:    p.heads,
			Queue:    p.queue,
			Ledger:   p.ledger(),
			Conflict: p.book.InConflict, Overridden: p.book.Overridden,
		}
	})
	return p.documents
}

// router registers the routes of the service.
func (p *program) router() *authz.Router {
	verifier := credential.NewVerifier(credential.Config{BaseURL: p.baseURL, Tenant: p.tenant}, p.cache, p.clock)
	rt := authz.NewRouter(authz.Deps{
		Limits:       httpx.Limits{Product: product, Cache: p.cache, Clock: p.clock, Proxies: p.proxies},
		BaseURL:      p.baseURL,
		InstallState: p.install.Phase,
		Verifier:     verifier,
	})
	if p.service == keeping {
		p.keeper().Routes(rt)
		views := &view.Views{Store: p.reads, People: verifier, Groups: groups.Published{Cache: p.cache}.Existing, State: p.state, Conflict: p.book.Found}
		views.Routes(rt)
	}
	if p.service == answering {
		p.keys.Routes(rt)
		answers := &effective.Answers{Signer: p.signer, Store: p.reads, Cache: p.cache, Clock: p.clock,
			Hours: func() int64 { return p.settings.Int("forseti.effective.hours") }, Conflict: p.book.Found,
			Waits: &p.waits, WaitSeconds: func() int64 { return p.settings.Int("forseti.effective.wait_seconds") },
			Seen: (&sets.Seen{Table: p.store(), Clock: p.clock}).Note}
		answers.Routes(rt)
	}
	return rt
}

func (p *program) store() *store.Store {
	return &store.Store{DB: p.db, Tenant: p.tenant, Clock: p.clock}
}

// followGroups marks the documents of removed groups until ctx ends.
func (p *program) followGroups(ctx context.Context, work *sync.WaitGroup) {
	f := &groups.Follower{Table: p.store(), Existing: groups.Published{Cache: p.cache}.Existing, Clock: clock.System{}}
	work.Go(func() { f.Run(ctx) })
	work.Go(func() {
		for ctx.Err() == nil {
			_ = p.queue.Consume(ctx, "EVENTS", "forseti-documents-groups", []string{groups.Deleted}, f.Handle)
			// The queue did not answer, or its streams are not made yet.
			select {
			case <-ctx.Done():
			case <-time.After(checkEvery):
			}
		}
	})
}

// followUsers raises an alert for each key that changes the groups of a user, until ctx ends.
func (p *program) followUsers(ctx context.Context) {
	for ctx.Err() == nil {
		_ = p.queue.Consume(ctx, "EVENTS", "forseti-documents-users", []string{alerts.UserUpdated}, p.book.Handle)
		select {
		case <-ctx.Done():
		case <-time.After(checkEvery):
		}
	}
}

// followChanges tells the waiting requests of this copy what the events say, until ctx ends. Every copy hears each event.
func (p *program) followChanges(ctx context.Context, work *sync.WaitGroup) {
	for subject, h := range map[string]func(queue.Message){
		documents.Changed: p.waits.Hint, effective.EpochChanged: p.waits.Hint, alerts.UserUpdated: p.waits.UserChanged,
	} {
		work.Go(func() {
			for ctx.Err() == nil && p.queue.Follow(ctx, subject, h) != nil {
				select {
				case <-ctx.Done():
				case <-time.After(checkEvery):
				}
			}
		})
	}
}

// health adds the two health routes to the internal port.
func health(next http.Handler, ready func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", next)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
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
	if err := p.settings.Start(background, p.cache, p.queue); err != nil {
		return err
	}
	id := ids.New("cpy")
	var ready, stopping atomic.Bool
	work.Go(func() {
		// An upgrade counts this copy only while it is ready.
		version.Report(background, p.cache, product, p.service, id, func() bool { return ready.Load() && !stopping.Load() })
	})

	work.Go(func() { p.teller.Run(background) })
	if p.service == keeping {
		p.followGroups(background, &work)
		work.Go(func() { p.followUsers(background) })
	}
	if p.service == answering {
		p.followChanges(background, &work)
		work.Go(func() { p.waits.Run(background) })
	}
	again := &documents.Pass{Write: p.pass, Clock: p.clock}
	work.Go(func() { again.Run(background) })

	check := func() {
		now := p.ready(ctx)
		if !ready.Swap(now) && now {
			logx.Event(ctx, "service.ready")
		}
	}
	rt := p.router()
	metrics := &httpx.Metrics{}
	internal := http.NewServeMux()
	internal.Handle("/", metrics.Count(rt.Internal()))
	internal.Handle("GET /metrics", metrics)
	failed := make(chan error, 2)
	var servers []*http.Server
	defer func() {
		for _, s := range servers {
			_ = s.Close()
		}
	}()
	listen := func(address string, h http.Handler) error {
		l, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		servers = append(servers, s)
		work.Go(func() {
			if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		})
		return nil
	}
	if err := listen(p.httpAddr, metrics.Count(rt.Public())); err != nil {
		return err
	}
	if err := listen(p.internalAddr, health(internal, func() bool { return ready.Load() && !stopping.Load() })); err != nil {
		return err
	}

	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for check(); ctx.Err() == nil; {
		select {
		case <-tick.C:
			check()
		case err := <-failed:
			return err
		case <-ctx.Done():
		}
	}

	stopping.Store(true)
	// Who waits asks again after a random time, and mostly another copy.
	p.waits.Close()
	<-time.After(drainFor) // the entry stops sending requests here once /readyz fails
	end, cancel := context.WithTimeout(background, finishIn)
	defer cancel()
	ended := make([]error, len(servers))
	var closing sync.WaitGroup
	for i, s := range servers {
		closing.Go(func() { ended[i] = s.Shutdown(end) })
	}
	closing.Wait()
	return errors.Join(ended...)
}
