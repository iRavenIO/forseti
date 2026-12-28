// Package groups follows the groups of Heimdall: which there are, and which were removed. Forseti keeps no list of its own.
package groups

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	// Prefix begins the id of a group.
	Prefix = "grp"
	// Deleted is the message that tells of a removed group.
	Deleted = "odin.heimdall.group.deleted"

	// missingFor is how long the record must have lacked a group before a sweep marks its documents.
	missingFor = 5 * time.Minute
	sweepEvery = time.Minute
)

// Published reads the record of the groups that Heimdall publishes in the cache.
type Published struct{ Cache cache.Client }

// Existing gives the groups that there are. A record that is not there, cannot be read or has another form is an error:
// it never says that there are no groups.
func (p Published) Existing(ctx context.Context) (map[string]bool, error) {
	value, found, err := p.Cache.Get(ctx, cache.Key("heimdall", "groups"))
	if err != nil {
		return nil, err
	}
	var record struct {
		V      int      `json:"v"`
		Groups []string `json:"groups"`
	}
	if !found || json.Unmarshal([]byte(value), &record) != nil || record.V != 1 || record.Groups == nil {
		return nil, errs.New("store_unavailable", map[string]any{"store": "heimdall:groups"})
	}
	out := map[string]bool{}
	for _, id := range record.Groups {
		out[id] = true
	}
	return out, nil
}

// Table is what the package needs of the store.
type Table interface {
	// Groups are the groups with a document that is not marked gone.
	Groups(ctx context.Context) ([]string, error)
	// MarkGone marks every document of a group, and tells whether one was not marked before. No mark is taken back.
	MarkGone(ctx context.Context, group string) (bool, error)
}

// Follower marks the documents of the groups that were removed.
type Follower struct {
	Table    Table
	Existing func(ctx context.Context) (map[string]bool, error)
	Clock    clock.Clock

	mu sync.Mutex
	// missing says since when the record has lacked a group, in the sweeps of this copy one after the other.
	missing map[string]time.Time
}

// Handle takes the message of a removed group. It is safe to repeat.
func (f *Follower) Handle(ctx context.Context, m queue.Message) error {
	var data struct {
		Group string `json:"group"`
	}
	if json.Unmarshal(m.Data, &data) != nil || !ids.Valid(data.Group, Prefix) {
		// It will never become readable, so it is not asked for again.
		logx.Event(ctx, "groups.message_refused", logx.ID(m.ID))
		return nil
	}
	return f.mark(ctx, data.Group)
}

func (f *Follower) mark(ctx context.Context, group string) error {
	marked, err := f.Table.MarkGone(ctx, group)
	if marked {
		logx.Event(ctx, "groups.scope_gone", logx.ID(group))
	}
	return err
}

// Sweep makes good a message that was lost. It marks a group that the record has lacked in two sweeps of this copy at
// least five minutes apart, and in every sweep between them that read the record. A record that cannot be read starts the
// count anew.
func (f *Follower) Sweep(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	// The record is read after the table: a group that is made in between is then in both.
	held, tableErr := f.Table.Groups(ctx)
	existing, err := f.Existing(ctx)
	if err != nil {
		f.missing = nil
		return err
	}
	if tableErr != nil {
		// What the record says counts also when the table does not answer: a group that it holds is counted anew.
		maps.DeleteFunc(f.missing, func(group string, _ time.Time) bool { return existing[group] })
		return tableErr
	}
	now, missing := f.Clock.Now(), map[string]time.Time{}
	var faults []error
	for _, group := range held {
		if existing[group] {
			continue
		}
		since, seen := f.missing[group]
		if !seen {
			since = now
		}
		missing[group] = since
		if now.Sub(since) >= missingFor {
			faults = append(faults, f.mark(ctx, group))
		}
	}
	f.missing = missing
	return errors.Join(faults...)
}

// Run sweeps until ctx ends.
func (f *Follower) Run(ctx context.Context) {
	tick := time.NewTicker(sweepEvery)
	defer tick.Stop()
	for {
		if err := f.Sweep(ctx); err != nil && ctx.Err() == nil {
			logx.Event(ctx, "groups.not_swept")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
