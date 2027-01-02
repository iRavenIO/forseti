// Package sets remembers which sets of groups people have. It learns one only when somebody with it fetches an answer, and it
// keeps no person.
package sets

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/logx"
)

const (
	// Keep is how long a set is remembered after it was last seen.
	Keep = 90 * 24 * time.Hour
	// Most is how many sets are merged for one save, the newest first.
	Most = 2000

	// every is how often one copy writes one set.
	every = time.Hour
	// mostHeld is how many sets a copy counts at a time.
	mostHeld = 20_000
)

// Table is what a Seen needs of the store.
type Table interface {
	SawSet(ctx context.Context, kind string, groups []string, count int64) error
}

// Seen notes the sets of one copy.
type Seen struct {
	Table Table
	Clock clock.Clock

	mu  sync.Mutex
	all map[string]*counted
}

type counted struct {
	written time.Time
	// waiting are the fetches of day that are not written yet.
	waiting int64
	day     string
}

func dayOf(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// Note counts a fetch by somebody in these groups, which are sorted. It writes the set at most once an hour. A failure is only
// logged: the next fetch tries again.
func (s *Seen) Note(ctx context.Context, kind string, groups []string) {
	name, now := kind+" "+strings.Join(groups, " "), s.Clock.Now()
	s.mu.Lock()
	c := s.all[name]
	if c == nil {
		if s.all == nil || len(s.all) >= mostHeld {
			s.all = map[string]*counted{}
		}
		c = &counted{}
		s.all[name] = c
	}
	if day := dayOf(now); c.day != day {
		c.day, c.waiting = day, 0
	}
	c.waiting++
	if since := now.Sub(c.written); !c.written.IsZero() && since >= 0 && since < every {
		s.mu.Unlock()
		return
	}
	before, count := c.written, c.waiting
	c.written, c.waiting = now, 0
	s.mu.Unlock()
	if err := s.Table.SawSet(ctx, kind, groups, count); err != nil {
		logx.Event(ctx, "sets.not_noted", logx.ErrorKind("store"))
		s.mu.Lock()
		c.written, c.waiting = before, c.waiting+count
		s.mu.Unlock()
	}
}
