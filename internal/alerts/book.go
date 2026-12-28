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

	// changedFor is how long ChangedByKey stands after the change.
	changedFor = 24 * time.Hour
	// tellAgain is when a copy tells what another one took upon itself and has not told. It is longer than the queue takes.
	tellAgain = time.Minute
	noteFor   = 10 * time.Second
)

// Table is what a Book needs of the store.
type Table interface {
	State(ctx context.Context, kind string) (int64, error)
	NoteConflict(ctx context.Context, key string, seen int64) error
	EndConflict(ctx context.Context, key string, state int64) error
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
	// noted is the last state in which this copy noted a conflict, and at when.
	noted int64
	at    time.Time
}

// InConflict keeps the alert for a conflict that was found in a state of the documents. A failure is only logged: the pass
// finds a conflict of two documents itself, and any other is found again.
func (b *Book) InConflict(ctx context.Context, state int64) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), noteFor)
	defer cancel()
	now := b.Clock.Now()
	b.mu.Lock()
	since := now.Sub(b.at)
	known := b.noted == state && !b.at.IsZero() && since >= 0 && since < tellAgain
	b.mu.Unlock()
	if known {
		return
	}
	err := b.Table.NoteConflict(ctx, Conflict, state)
	if err == nil {
		b.mu.Lock()
		b.noted, b.at = state, now
		b.mu.Unlock()
		err = b.Tell(ctx)
	}
	if err != nil {
		logx.Event(ctx, "alert.not_noted")
	}
}

// Found keeps the alert for a conflict that somebody ran into. It asks once more, after it has read the state of the
// documents: else a conflict that ended in between would be noted in the state that ended it.
func (b *Book) Found(ctx context.Context, kind string, again func(ctx context.Context) (bool, error)) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), noteFor)
	defer cancel()
	state, err := b.Table.State(ctx, kind)
	if err == nil {
		var still bool
		if still, err = again(ctx); still && err == nil {
			b.InConflict(ctx, state)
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
	ends := at.Add(changedFor)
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

// Pass ends what is over, and tells what the queue did not take. anywhere says whether two live documents conflict, and in
// which state of the documents.
func (b *Book) Pass(ctx context.Context, anywhere func(ctx context.Context) (bool, int64, error)) error {
	conflict, state, err := anywhere(ctx)
	switch {
	case err != nil:
	case conflict:
		err = b.Table.NoteConflict(ctx, Conflict, state)
	default:
		err = b.Table.EndConflict(ctx, Conflict, state)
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
