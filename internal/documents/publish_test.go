package documents

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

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
}

func (o *oneVersion) Save(_ context.Context, v domain.Version, _ int64, _ rq.Stmt) (bool, error) {
	if o.live != nil {
		return false, nil
	}
	o.live = &v
	return true, nil
}

func (o *oneVersion) LiveOf(context.Context, string, string) (domain.Version, bool, error) {
	return *o.live, true, nil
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
	v := domain.Version{Kind: run, Scope: domain.Installation, ID: "acme", Version: 7, SHA384: "ab", Actor: "usr_one", Bytes: []byte("secret")}
	sent := func() int { return len(q.Sent(Changed)) }

	_, err := s.keep(t.Context(), h, v, 0)
	require.True(t, errs.Is(err, "cache_unavailable"))
	require.NotNil(t, o.live)
	require.Zero(t, sent())

	h.fault = nil
	q.SetDown(true)
	_, err = s.keep(t.Context(), h, v, 0)
	require.Error(t, err)
	q.SetDown(false)
	now, err := s.keep(t.Context(), h, v, 0)
	require.NoError(t, err)
	require.Equal(t, v, now)
	require.Equal(t, 2, h.written)
	require.Equal(t, 1, sent())
	require.JSONEq(t, `{"kind":"run","scope":"installation","id":"acme","version":7,"sha384":"ab","by":"usr_one"}`, string(q.Sent(Changed)[0].Data))

	h.fault = keeper.ErrBehind
	_, err = s.keep(t.Context(), h, v, 0)
	require.True(t, errs.Is(err, "policy_behind"))
	h.fault = errors.New("another")
	_, err = s.keep(t.Context(), h, v, 0)
	require.ErrorIs(t, err, h.fault)
	require.Equal(t, 1, sent())
	h.fault = keeper.ErrNoEpoch
	_, err = s.keep(t.Context(), h, v, 0)
	require.NoError(t, err)
	require.Equal(t, 2, sent())
}
