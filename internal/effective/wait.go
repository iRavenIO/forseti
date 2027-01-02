package effective

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/head"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/signed"
)

const (
	// perUser is how many requests of one user wait at a time in one copy.
	perUser = 4
	// perSecond is how many waits end in a second after a change, and mostSpread the time in which all of them end.
	perSecond  = 1000
	mostSpread = 5 * time.Second

	lookEvery    = time.Second
	releaseEvery = 50 * time.Millisecond
)

// ending says why a wait ended.
type ending int

const (
	// over is a wait whose time is up, or that a shutdown ended.
	over ending = iota
	changed
	stale
	cut
)

// Waits holds the requests that would be answered with 304 until something changes. One look at the published record serves
// all of them.
type Waits struct {
	Cache cache.Client
	Clock clock.Clock
	// Most is how many requests wait at a time.
	Most func() int64

	mu     sync.Mutex
	all    map[*waiter]bool
	users  map[string]int
	head   signed.Head
	closed bool
	again  chan struct{}
}

type waiter struct {
	user       string
	epoch, seq int64
	ends       time.Time
	// due is set when something changed: the wait ends then.
	due time.Time
	end chan ending
}

func (w *waiter) behind(h signed.Head) bool {
	return h.Epoch > w.epoch || h.Epoch == w.epoch && h.Seq > w.seq
}

// Hold waits until the epoch or the seq is above the given one, for at most the given time. held is false when too many wait
// already, or when the service stops: the request is then answered at once.
func (w *Waits) Hold(ctx context.Context, user string, epoch, seq int64, most time.Duration) (end ending, held bool) {
	now := w.Clock.Now()
	one := &waiter{user: user, epoch: epoch, seq: seq, ends: now.Add(most), end: make(chan ending, 1)}
	w.mu.Lock()
	if w.closed || int64(len(w.all)) >= w.Most() || w.users[user] >= perUser {
		w.mu.Unlock()
		return over, false
	}
	if one.behind(w.head) {
		one.due = now
	}
	if w.all == nil {
		w.all, w.users = map[*waiter]bool{}, map[string]int{}
	}
	w.all[one] = true
	w.users[user]++
	w.mu.Unlock()
	select {
	case end = <-one.end:
		return end, true
	case <-ctx.Done():
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.all[one] {
			w.finish(one, cut)
		}
		return cut, true
	}
}

// finish ends a wait. The caller holds the lock.
func (w *Waits) finish(one *waiter, end ending) {
	delete(w.all, one)
	if w.users[one.user]--; w.users[one.user] == 0 {
		delete(w.users, one.user)
	}
	one.end <- end
}

// Count is how many requests wait now.
func (w *Waits) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.all)
}

// Look reads the published record once. Each request that waits for less than the record says gets a moment at which it ends, so
// that they do not all end in one. A record that cannot be read changes nothing.
func (w *Waits) Look(ctx context.Context) {
	if w.Count() == 0 {
		return
	}
	record, found, err := w.Cache.Get(ctx, head.Key(domain.Run))
	if err != nil || !found {
		return
	}
	h, err := signed.ReadHead([]byte(record))
	if err != nil {
		return
	}
	w.told(h)
}

func (w *Waits) told(h signed.Head) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.head = h
	var woken []*waiter
	for one := range w.all {
		if one.due.IsZero() && one.behind(h) {
			woken = append(woken, one)
		}
	}
	n := time.Duration(len(woken))
	spread, now := min(n*time.Second/perSecond, mostSpread), w.Clock.Now()
	for i, one := range woken {
		one.due = now.Add(time.Duration(i) * spread / n)
	}
}

// Release ends each wait whose moment has come.
func (w *Waits) Release() {
	now := w.Clock.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	for one := range w.all {
		switch woken := !one.due.IsZero(); {
		case woken && (!one.due.After(now) || !one.ends.After(now)):
			w.finish(one, changed)
		case !one.ends.After(now):
			w.finish(one, over)
		}
	}
}

// UserChanged hears that a user was changed. When it was the groups, the credentials of that user are old.
func (w *Waits) UserChanged(m queue.Message) {
	var data struct {
		User   string   `json:"user"`
		Fields []string `json:"fields"`
	}
	if json.Unmarshal(m.Data, &data) != nil || !slices.Contains(data.Fields, "groups") {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for one := range w.all {
		if one.user == data.User {
			w.finish(one, stale)
		}
	}
}

// Close ends every wait, and lets no other begin.
func (w *Waits) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	for one := range w.all {
		w.finish(one, over)
	}
}

func (w *Waits) hint() chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.again == nil {
		w.again = make(chan struct{}, 1)
	}
	return w.again
}

// Hint makes Run look at once. It is for an event that tells of a change, and nothing depends on it.
func (w *Waits) Hint(queue.Message) {
	select {
	case w.hint() <- struct{}{}:
	default:
	}
}

// Run looks once a second, and ends the waits whose moment has come, until ctx ends.
func (w *Waits) Run(ctx context.Context) {
	look, release := time.NewTicker(lookEvery), time.NewTicker(releaseEvery)
	defer look.Stop()
	defer release.Stop()
	for hint := w.hint(); ; {
		select {
		case <-ctx.Done():
			return
		case <-look.C:
			w.Look(ctx)
		case <-hint:
			w.Look(ctx)
		case <-release.C:
			w.Release()
		}
	}
}

// waitOf reads how long a client wants to wait, from the headers Prefer. It is 0 when no header says it.
func waitOf(h http.Header, most func() int64) time.Duration {
	for preference := range strings.SplitSeq(strings.Join(h.Values("Prefer"), ","), ",") {
		preference, _, _ = strings.Cut(preference, ";")
		name, value, _ := strings.Cut(preference, "=")
		if !strings.EqualFold(strings.TrimSpace(name), "wait") {
			continue
		}
		// The first one counts, as RFC 7240 says.
		n, err := strconv.ParseUint(strings.Trim(strings.TrimSpace(value), `"`), 10, 31)
		if err != nil {
			return 0
		}
		return time.Duration(min(int64(n), most())) * time.Second
	}
	return 0
}
