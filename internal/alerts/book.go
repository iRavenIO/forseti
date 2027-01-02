package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	// Conflict is the alert for live documents that cannot hold together.
	Conflict = "forseti.policy.conflict"
	// ChangedByKey is the alert for a key that changed the groups of a user, and with them the documents of that user.
	ChangedByKey = "forseti.groups.changed_by_key"
	// UserUpdated is the message that tells of a changed user.
	UserUpdated = "odin.heimdall.user.updated"

	// ChangedFor is how long ChangedByKey stands after the change.
	ChangedFor = 24 * time.Hour
	// tellAgain is when a copy tells what another one took upon itself and has not told. It is longer than the queue takes.
	tellAgain = time.Minute
	noteFor   = 10 * time.Second

	// mostConflicts is how many conflicts are told of. Who ends those hears of the next ones.
	mostConflicts = 20
	// mostGroups is how many groups of a set an alert names. Odin takes no alert whose data is over 4 KiB.
	mostGroups = 40
)

// Table is what a Book needs of the store.
type Table interface {
	State(ctx context.Context, kind string) (int64, error)
	NoteConflict(ctx context.Context, key, about, data string, seen int64, anew bool) error
	EndConflicts(ctx context.Context, key string, state int64, still []string) error
	NoteEvent(ctx context.Context, key, message, data string, endsAt int64) error
	EndEvents(ctx context.Context, key string, now int64) error
	Untold(ctx context.Context, since int64) ([]domain.Alert, error)
	TakeAlert(ctx context.Context, a domain.Alert, now int64) (bool, error)
	AlertTold(ctx context.Context, a domain.Alert) error
}

// Book keeps the alerts that all copies of both services share, so that each is told once.
type Book struct {
	Table  Table
	Alerts Alerts
	Clock  clock.Clock

	mu sync.Mutex
	// noted are the conflicts that this copy noted in a state of the documents, and when.
	noted map[string]time.Time
	state int64
}

// overrider is who saved a document although it stops somebody. It is empty for every other conflict.
type overrider struct {
	by   string
	sets int64
}

// dataOf says what an alert tells of a conflict: the key, both documents and who saved each last, and the groups of a set that
// has both. It never names the person who was stopped. Odin keeps only members that are no list, so the documents are flat.
func dataOf(c domain.Conflict, o overrider) (string, error) {
	data := map[string]any{"conflict_key": c.Key}
	for i, side := range []string{"one", "two"} {
		d := c.Documents[i]
		data["scope_"+side], data["id_"+side], data["version_"+side], data["saved_by_"+side] = d.Scope, d.ID, d.Version, d.Actor
	}
	if c.Groups != nil {
		data["groups"], data["groups_count"] = c.Groups[:min(len(c.Groups), mostGroups)], len(c.Groups)
	}
	if o.by != "" {
		data["overridden_by"], data["sets_hit"] = o.by, o.sets
	}
	b, err := json.Marshal(data)
	return string(b), err
}

// InConflict keeps the alert for conflicts that were found in a state of the documents. A failure is only logged: the pass
// finds them itself.
func (b *Book) InConflict(ctx context.Context, state int64, found []domain.Conflict) {
	b.keep(ctx, state, found, overrider{})
}

// Overridden keeps the alert for what the owner saved although it stops people, and names the owner.
func (b *Book) Overridden(ctx context.Context, state int64, found []domain.Conflict, by string, sets int64) {
	b.keep(ctx, state, found, overrider{by, sets})
}

func (b *Book) keep(ctx context.Context, state int64, found []domain.Conflict, o overrider) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), noteFor)
	defer cancel()
	now := b.Clock.Now()
	err := error(nil)
	fresh := false
	for _, c := range found[:min(len(found), mostConflicts)] {
		b.mu.Lock()
		at, known := b.noted[c.About()]
		since := now.Sub(at)
		known = known && b.state == state && since >= 0 && since < tellAgain
		b.mu.Unlock()
		if known && o.by == "" {
			continue
		}
		if err = b.note(ctx, state, c, o); err != nil {
			break
		}
		fresh = true
		b.mu.Lock()
		if b.noted == nil || b.state != state {
			b.noted, b.state = map[string]time.Time{}, state
		}
		b.noted[c.About()] = now
		b.mu.Unlock()
	}
	if err == nil && fresh {
		err = b.Tell(ctx)
	}
	if err != nil {
		logx.Event(ctx, "alert.not_noted")
	}
}

func (b *Book) note(ctx context.Context, state int64, c domain.Conflict, o overrider) error {
	data, err := dataOf(c, o)
	if err != nil {
		return err
	}
	return b.Table.NoteConflict(ctx, Conflict, c.About(), data, state, o.by != "")
}

// Found keeps the alert for a conflict that somebody ran into. It asks once more, after it has read the state of the
// documents: else a conflict that ended in between would be noted in the state that ended it.
func (b *Book) Found(ctx context.Context, kind string, again func(ctx context.Context) (*domain.Conflict, error)) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), noteFor)
	defer cancel()
	state, err := b.Table.State(ctx, kind)
	if err == nil {
		var still *domain.Conflict
		if still, err = again(ctx); still != nil && err == nil {
			b.InConflict(ctx, state, []domain.Conflict{*still})
		}
	}
	if err != nil {
		logx.Event(ctx, "alert.not_noted")
	}
}

// Handle takes the message of a changed user. It is safe to repeat. A change that is over a day old raises nothing: its
// alert would have ended.
func (b *Book) Handle(ctx context.Context, m queue.Message) error {
	var data struct {
		User   string   `json:"user"`
		Fields []string `json:"fields"`
	}
	if json.Unmarshal(m.Data, &data) != nil || !ids.Valid(data.User, "usr") {
		// It will never become readable, so it is not asked for again.
		logx.Event(ctx, "alert.message_refused", logx.ID(m.ID))
		return nil
	}
	if m.Actor == nil || m.Actor.Kind != credential.Key || !slices.Contains(data.Fields, "groups") {
		return nil
	}
	now := b.Clock.Now()
	at, err := time.Parse(time.RFC3339Nano, m.At)
	if err != nil || at.After(now) {
		at = now
	}
	ends := at.Add(ChangedFor)
	if !ends.After(now) {
		return nil
	}
	told, err := json.Marshal(map[string]string{"user": data.User, "key": m.Actor.ID})
	if err != nil {
		return err
	}
	if err := b.Table.NoteEvent(ctx, ChangedByKey, m.ID, string(told), ends.UnixMilli()); err != nil {
		return err
	}
	return b.Tell(ctx)
}

// Pass ends what is over, and tells what the queue did not take. anywhere gives the conflicts of the live documents, and the
// state of the documents in which it looked.
func (b *Book) Pass(ctx context.Context, anywhere func(ctx context.Context) ([]domain.Conflict, int64, error)) error {
	found, state, err := anywhere(ctx)
	if err == nil {
		var still []string
		for i, c := range found {
			still = append(still, c.About())
			if i < mostConflicts {
				err = errors.Join(err, b.note(ctx, state, c, overrider{}))
			}
		}
		err = errors.Join(err, b.Table.EndConflicts(ctx, Conflict, state, still))
	}
	return errors.Join(err, b.Table.EndEvents(ctx, ChangedByKey, b.Clock.Now().UnixMilli()), b.Tell(ctx))
}

// Tell tells what waits for the queue and what no other copy is telling now.
func (b *Book) Tell(ctx context.Context) error {
	now := b.Clock.Now()
	waiting, err := b.Table.Untold(ctx, now.Add(-tellAgain).UnixMilli())
	if err != nil {
		return err
	}
	for _, a := range waiting {
		mine, err := b.Table.TakeAlert(ctx, a, now.UnixMilli())
		if err != nil {
			return err
		}
		if !mine {
			continue
		}
		if a.Step == domain.Clear {
			err = b.Alerts.Clear(ctx, a.Key)
		} else {
			var data map[string]any
			if err := json.Unmarshal([]byte(a.Data), &data); err != nil {
				return err
			}
			err = b.Alerts.Raise(ctx, a.Key, data)
		}
		if err != nil {
			return err
		}
		if err := b.Table.AlertTold(ctx, a); err != nil {
			return err
		}
	}
	return nil
}
