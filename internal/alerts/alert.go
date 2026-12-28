package alerts

import (
	"context"
	"sync"

	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// Alerts tells Odin that something needs a person, and that it no longer does. Odin mails it and shows it.
type Alerts struct{ Queue queue.Publisher }

// Raise tells of an alert. data holds ids and numbers, never a label or a reason.
func (a Alerts) Raise(ctx context.Context, key string, data map[string]any) error {
	return a.send(ctx, "raised", key, data)
}

// Clear ends an alert.
func (a Alerts) Clear(ctx context.Context, key string) error {
	return a.send(ctx, "cleared", key, nil)
}

func (a Alerts) send(ctx context.Context, what, key string, data map[string]any) error {
	logx.Event(ctx, "alert."+logx.Word(what))
	if data == nil {
		data = map[string]any{}
	}
	return a.Queue.Publish(ctx, "odin.forseti.alert."+what, queue.Actor{},
		map[string]any{"key": key, "severity": "warning", "data": data})
}

// Standing is an alert for a state that begins and ends. It is raised once when the first cause begins, and cleared once
// when the last one has ended.
type Standing struct {
	Alerts Alerts
	Key    string

	mu     sync.Mutex
	causes map[string]bool
	// told is a raise that the queue has taken. open is one that it may have taken: its answer can be lost.
	told, open bool
}

// Set says whether a cause holds, and tells of a change.
func (s *Standing) Set(ctx context.Context, cause string, holds bool) {
	s.mu.Lock()
	if s.causes == nil {
		s.causes = map[string]bool{}
	}
	if s.causes[cause] = holds; !holds {
		delete(s.causes, cause)
	}
	s.mu.Unlock()
	_ = s.Tell(ctx)
}

// Holds tells whether a cause holds.
func (s *Standing) Holds(cause string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.causes[cause]
}

// Tell tells of a change that the queue has not taken yet.
func (s *Standing) Tell(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch is := len(s.causes) > 0; {
	case is && !s.told:
		s.open = true
		err := s.Alerts.Raise(ctx, s.Key, nil)
		s.told = err == nil
		return err
	case !is && s.open:
		err := s.Alerts.Clear(ctx, s.Key)
		s.open = err != nil
		s.told = false
		return err
	}
	return nil
}
