package groups

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/testkit"
)

var record = cache.Key("heimdall", "groups")

type table struct {
	held   []string
	marked []string
	err    error
}

func (f *table) Groups(context.Context) ([]string, error) { return f.held, f.err }

func (f *table) MarkGone(_ context.Context, group string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	for i, held := range f.held {
		if held == group {
			f.held = append(f.held[:i:i], f.held[i+1:]...)
			f.marked = append(f.marked, group)
			return true, nil
		}
	}
	return false, nil
}

type world struct {
	*Follower
	table *table
	clock *testkit.FakeClock
	cache *testkit.FakeCache
	a, b  string
}

func newWorld(t *testing.T) *world {
	c := testkit.Clock(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	w := &world{clock: c, cache: testkit.Cache(c), a: ids.New(Prefix), b: ids.New(Prefix)}
	w.table = &table{held: []string{w.a, w.b}}
	w.Follower = &Follower{Table: w.table, Existing: Published{Cache: w.cache}.Existing, Clock: c}
	w.record(t, w.a, w.b)
	return w
}

func (w *world) record(t *testing.T, groups ...string) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"v": 1, "groups": append([]string{}, groups...)})
	require.NoError(t, err)
	require.NoError(t, w.cache.Set(t.Context(), record, string(b), 0))
}

func TestPublished_ARecordThatSaysNothingIsAnError(t *testing.T) {
	w := newWorld(t)
	p := Published{Cache: w.cache}
	got, err := p.Existing(t.Context())
	require.NoError(t, err)
	require.Equal(t, map[string]bool{w.a: true, w.b: true}, got)
	w.record(t)
	got, err = p.Existing(t.Context())
	require.NoError(t, err)
	require.Empty(t, got)
	for _, value := range []string{"", "null", "{}", "[]", `{"v":1}`, `{"v":1,"groups":null}`, `{"v":2,"groups":[]}`, `{"groups":[]}`, `{"v":1,"groups":[1]}`, `{"v":1,"groups":["`} {
		require.NoError(t, w.cache.Set(t.Context(), record, value, 0))
		_, err = p.Existing(t.Context())
		require.Error(t, err, value)
	}
	require.NoError(t, w.cache.Del(t.Context(), record))
	_, err = p.Existing(t.Context())
	require.Error(t, err)
	w.cache.SetDown(true)
	_, err = p.Existing(t.Context())
	require.Error(t, err)
}

func TestSweep_TwoSweepsFiveMinutesApart(t *testing.T) {
	w := newWorld(t)
	require.NoError(t, w.Sweep(t.Context()))
	w.record(t, w.a)
	require.NoError(t, w.Sweep(t.Context()))
	w.clock.Add(missingFor - time.Second)
	require.NoError(t, w.Sweep(t.Context()))
	require.Empty(t, w.table.marked)
	w.clock.Add(time.Second)
	require.NoError(t, w.Sweep(t.Context()))
	require.Equal(t, []string{w.b}, w.table.marked)
	w.clock.Add(time.Hour)
	require.NoError(t, w.Sweep(t.Context()))
	require.Equal(t, []string{w.b}, w.table.marked)
}

func TestSweep_WhatStartsTheCountAnew(t *testing.T) {
	for name, between := range map[string]func(t *testing.T, w *world){
		"the record is missing":     func(t *testing.T, w *world) { require.NoError(t, w.cache.Del(t.Context(), record)) },
		"the record cannot be read": func(t *testing.T, w *world) { require.NoError(t, w.cache.Set(t.Context(), record, "{", 0)) },
		"the record has a new form": func(t *testing.T, w *world) {
			require.NoError(t, w.cache.Set(t.Context(), record, `{"v":2,"groups":[]}`, 0))
		},
		"the cache does not answer": func(_ *testing.T, w *world) { w.cache.SetDown(true) },
		"the record has the group":  func(t *testing.T, w *world) { w.record(t, w.a, w.b) },
		"the record has the group while the table does not answer": func(t *testing.T, w *world) {
			w.record(t, w.a, w.b)
			w.table.err = errors.New("down")
		},
		"both stores do not answer": func(_ *testing.T, w *world) { w.cache.SetDown(true); w.table.err = errors.New("down") },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.record(t, w.a)
			require.NoError(t, w.Sweep(t.Context()))
			w.clock.Add(4 * time.Minute)
			between(t, w)
			_ = w.Sweep(t.Context())
			w.cache.SetDown(false)
			w.table.err = nil
			w.record(t, w.a)
			w.clock.Add(time.Minute)
			require.NoError(t, w.Sweep(t.Context()))
			w.clock.Add(4 * time.Minute)
			require.NoError(t, w.Sweep(t.Context()))
			require.Empty(t, w.table.marked)
			w.clock.Add(time.Minute)
			require.NoError(t, w.Sweep(t.Context()))
			require.Equal(t, []string{w.b}, w.table.marked)
		})
	}
}

func TestSweep_AMarkThatFailedIsTriedAgain(t *testing.T) {
	w := newWorld(t)
	w.record(t, w.a)
	require.NoError(t, w.Sweep(t.Context()))
	w.clock.Add(missingFor)
	w.table.err = errors.New("down")
	require.Error(t, w.Sweep(t.Context()))
	w.table.err = nil
	require.NoError(t, w.Sweep(t.Context()))
	require.Equal(t, []string{w.b}, w.table.marked)
}

// A table that does not answer says nothing about the record, so the count goes on.
func TestSweep_ATableThatDoesNotAnswerKeepsTheCount(t *testing.T) {
	w := newWorld(t)
	w.record(t, w.a)
	require.NoError(t, w.Sweep(t.Context()))
	w.clock.Add(time.Minute)
	w.table.err = errors.New("down")
	require.Error(t, w.Sweep(t.Context()))
	w.table.err = nil
	w.clock.Add(4 * time.Minute)
	require.NoError(t, w.Sweep(t.Context()))
	require.Equal(t, []string{w.b}, w.table.marked)
}

func TestHandle_TwiceIsOnce(t *testing.T) {
	w := newWorld(t)
	told := func(data string) error {
		return w.Handle(t.Context(), queue.Message{ID: ids.New("evt"), Data: json.RawMessage(data)})
	}
	for range 2 {
		require.NoError(t, told(`{"group":"`+w.b+`"}`))
		require.Equal(t, []string{w.b}, w.table.marked)
	}
	for _, data := range []string{"", "null", "{}", `{"group":"installation"}`, `{"group":"grp_"}`, `{"group":7}`} {
		require.NoError(t, told(data), data)
	}
	require.Equal(t, []string{w.b}, w.table.marked)
	w.table.err = errors.New("down")
	require.Error(t, told(`{"group":"`+w.a+`"}`), "it is asked for again")
}
