package documents

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/check"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
	"github.com/iRavenIO/odin/pkg/testkit"
)

// oneVersion is a store with room for one version.
type oneVersion struct {
	Keeper
	live *domain.Version
	// others are the live documents of other scopes, and between runs before each save is stored.
	others  []domain.Version
	between func()
	state   int64
}

func (o *oneVersion) LiveBytes(context.Context, string) ([]domain.Version, int64, error) {
	all := slices.Clone(o.others)
	if o.live != nil {
		all = append(all, *o.live)
	}
	return all, o.state, nil
}

func (o *oneVersion) Save(_ context.Context, v domain.Version, _, state int64, _ rq.Stmt) (bool, error) {
	if o.between != nil {
		o.between()
	}
	if o.live != nil || state != o.state {
		return false, nil
	}
	o.live = &v
	return true, nil
}

func (o *oneVersion) LiveOf(context.Context, string, string) (domain.Version, bool, error) {
	if o.live == nil {
		return domain.Version{}, false, nil
	}
	return *o.live, true, nil
}

func (o *oneVersion) Holder(context.Context, string, string) (string, error) { return "", nil }
func (o *oneVersion) Highest(context.Context, string, string) (int64, error) { return 0, nil }

func versionOf(t *testing.T, scope, id string, version int64, rest string) domain.Version {
	t.Helper()
	v, err := read(fmt.Appendf(nil, "schema: 1\nkind: Policy\nid: %s\nversion: %d\n%s", id, version, rest))
	require.NoError(t, err)
	v.Kind, v.Scope, v.Actor = run, scope, "usr_one"
	return v
}

type heads struct {
	fault   error
	written int
}

func (h *heads) Bump(string) (rq.Stmt, error)         { return rq.Stmt{}, nil }
func (h *heads) Behind(context.Context) (bool, error) { return false, nil }
func (h *heads) WriteHead(context.Context, string) error {
	if h.fault == nil {
		h.written++
	}
	return h.fault
}

func TestKeep_WhatFailedAfterTheStoreIsMadeGoodByTheSameSave(t *testing.T) {
	q := testkit.Queue("tnt_one", testkit.Clock(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)))
	h, o := &heads{fault: errs.New("cache_unavailable")}, &oneVersion{}
	s := &Service{Store: o, Queue: q}
	v := versionOf(t, domain.Installation, "acme", 7, "")
	sent := func() int { return len(q.Sent(Changed)) }

	_, err := s.keep(t.Context(), h, v, 0, false)
	require.True(t, errs.Is(err, "cache_unavailable"))
	require.NotNil(t, o.live)
	require.Zero(t, sent())

	h.fault = nil
	q.SetDown(true)
	_, err = s.keep(t.Context(), h, v, 0, false)
	require.Error(t, err)
	q.SetDown(false)
	now, err := s.keep(t.Context(), h, v, 0, false)
	require.NoError(t, err)
	require.Equal(t, v, now)
	require.Equal(t, 2, h.written)
	require.Equal(t, 1, sent())
	require.JSONEq(t, `{"kind":"run","scope":"installation","id":"acme","version":7,"sha384":"`+v.SHA384+`","by":"usr_one"}`, string(q.Sent(Changed)[0].Data))

	h.fault = keeper.ErrBehind
	_, err = s.keep(t.Context(), h, v, 0, false)
	require.True(t, errs.Is(err, "policy_behind"))
	h.fault = errors.New("another")
	_, err = s.keep(t.Context(), h, v, 0, false)
	require.ErrorIs(t, err, h.fault)
	require.Equal(t, 1, sent())
	h.fault = keeper.ErrNoEpoch
	_, err = s.keep(t.Context(), h, v, 0, false)
	require.NoError(t, err)
	require.Equal(t, 2, sent())
}

func TestSave_IsCheckedAgainWhenAnotherDocumentCameBetween(t *testing.T) {
	o := &oneVersion{}
	told := []int64{}
	s := &Service{Store: o, Conflict: func(_ context.Context, state int64) { told = append(told, state) }}
	v := versionOf(t, "grp_a", "red", 1, "force: { run: { vm: { cpus: 4 } } }\n")
	save := func(accept bool) (string, error) {
		o.live = nil
		_, err := s.save(t.Context(), v, 0, accept, rq.Stmt{})
		var e *errs.Error
		if errors.As(err, &e) {
			return e.Code, err
		}
		return "", err
	}

	// While the first check runs, another group gets a document that conflicts.
	o.between = func() {
		if o.state == 0 {
			o.others, o.state = []domain.Version{versionOf(t, "grp_b", "blue", 1, "allow: { run.vm.cpus: { max: 2 } }\n")}, 1
		}
	}
	code, err := save(false)
	require.Equal(t, "policy_conflict", code, err)
	require.Nil(t, o.live)

	// The same with the conflict accepted: it is stored, and told with the state that was checked last.
	o.others, o.state = nil, 0
	code, err = save(true)
	require.Empty(t, code, err)
	require.NotNil(t, o.live)
	require.Equal(t, []int64{1}, told)

	// The installation's document is not a matter of accepting.
	o.between = nil
	o.others = []domain.Version{versionOf(t, domain.Installation, "acme", 1, "allow: { run.vm.cpus: { max: 2 } }\n")}
	code, _ = save(true)
	require.Equal(t, "policy_conflict", code)
	// And what is not there any more blocks nothing.
	o.others[0].Scope, o.others[0].Gone = "grp_b", true
	code, err = save(false)
	require.Empty(t, code, err)

	// Nor does a document of a removed group, or the one that is replaced, that cannot be read any more.
	o.others[0].Bytes = []byte("schema: 9")
	code, err = save(false)
	require.Empty(t, code, err)
	old := versionOf(t, "grp_a", "red", 1, "")
	old.Bytes = []byte("schema: 9")
	v.Version, o.live = 2, &old
	_, err = s.save(t.Context(), v, 1, false, rq.Stmt{})
	require.ErrorContains(t, err, "documents_busy")
	// Any other stops it, because nobody can say whether the two agree.
	o.others[0].Gone = false
	code, err = save(false)
	require.Empty(t, code)
	require.ErrorContains(t, err, "cannot be read")
	o.others = nil

	// A save that never finds the documents at rest ends.
	o.between = func() { o.state++ }
	code, _ = save(true)
	require.Equal(t, "documents_busy", code)
	require.Nil(t, o.live)
}

func TestBounded(t *testing.T) {
	list, more := bounded(make([]check.Conflict, mostConflicts+3))
	require.Len(t, list, mostConflicts)
	require.Equal(t, 3, more)
	list, more = bounded(make([]check.Conflict, mostConflicts))
	require.Len(t, list, mostConflicts)
	require.Zero(t, more)
}
