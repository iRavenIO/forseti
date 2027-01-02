package documents

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/check"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/ledger"
	"github.com/iRavenIO/forseti/internal/ledger/ledgertest"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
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
	highest int64
	seen    []domain.SeenSet
}

func (o *oneVersion) SeenSets(context.Context, string, string, int) ([]domain.SeenSet, int, error) {
	return o.seen, 0, nil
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
func (o *oneVersion) Highest(context.Context, string, string) (int64, error) { return o.highest, nil }
func (o *oneVersion) HighestBelow(context.Context, string, string, int64) (int64, error) {
	return o.highest, nil
}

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
	s := &Service{Store: o, Ledger: ledger.Ledger{Teller: &ledgertest.Book{}}, Queue: q}
	v := versionOf(t, domain.Installation, "acme", 7, "")
	sent := func() int { return len(q.Sent(Changed)) }

	_, _, err := s.keep(t.Context(), h, v, 0, writer{})
	require.True(t, errs.Is(err, "cache_unavailable"))
	require.NotNil(t, o.live)
	require.Zero(t, sent())

	h.fault = nil
	q.SetDown(true)
	_, _, err = s.keep(t.Context(), h, v, 0, writer{})
	require.Error(t, err)
	q.SetDown(false)
	now, _, err := s.keep(t.Context(), h, v, 0, writer{})
	require.NoError(t, err)
	require.Equal(t, v, now)
	require.Equal(t, 2, h.written)
	require.Equal(t, 1, sent())
	require.JSONEq(t, `{"kind":"run","scope":"installation","id":"acme","version":7,"sha384":"`+v.SHA384+`","by":"usr_one"}`, string(q.Sent(Changed)[0].Data))

	h.fault = keeper.ErrBehind
	_, _, err = s.keep(t.Context(), h, v, 0, writer{})
	require.True(t, errs.Is(err, "policy_behind"))
	h.fault = errors.New("another")
	_, _, err = s.keep(t.Context(), h, v, 0, writer{})
	require.ErrorIs(t, err, h.fault)
	require.Equal(t, 1, sent())
	h.fault = keeper.ErrNoEpoch
	_, _, err = s.keep(t.Context(), h, v, 0, writer{})
	require.NoError(t, err)
	require.Equal(t, 2, sent())
}

func TestSave_IsCheckedAgainWhenAnotherDocumentCameBetween(t *testing.T) {
	o := &oneVersion{}
	told := []int64{}
	s := &Service{Store: o, Ledger: ledger.Ledger{Teller: &ledgertest.Book{}}, Conflict: func(_ context.Context, state int64, _ []domain.Conflict) { told = append(told, state) }}
	v := versionOf(t, "grp_a", "red", 1, "force: { run: { vm: { cpus: 4 } } }\n")
	save := func(accept ...string) (string, error) {
		o.live = nil
		_, _, err := s.save(t.Context(), v, 0, writer{accept: accept}, rq.Stmt{})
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
	code, err := save()
	require.Equal(t, "policy_conflict", code, err)
	require.Nil(t, o.live)

	// The same with the conflict accepted: it is stored, and told with the state that was checked last.
	o.others, o.state = nil, 0
	code, err = save(acceptConflicts)
	require.Empty(t, code, err)
	require.NotNil(t, o.live)
	require.Equal(t, []int64{1}, told)

	// The installation's document is not a matter of accepting.
	o.between = nil
	o.others = []domain.Version{versionOf(t, domain.Installation, "acme", 1, "allow: { run.vm.cpus: { max: 2 } }\n")}
	code, _ = save(acceptConflicts)
	require.Equal(t, "policy_conflict", code)
	// And what is not there any more blocks nothing.
	o.others[0].Scope, o.others[0].Gone = "grp_b", true
	code, err = save()
	require.Empty(t, code, err)

	// Nor does a document of a removed group, or the one that is replaced, that cannot be read any more.
	o.others[0].Bytes = []byte("schema: 9")
	code, err = save()
	require.Empty(t, code, err)
	old := versionOf(t, "grp_a", "red", 1, "")
	old.Bytes = []byte("schema: 9")
	v.Version, o.live = 2, &old
	_, _, err = s.save(t.Context(), v, 1, writer{}, rq.Stmt{})
	require.ErrorContains(t, err, "documents_busy")
	// Any other stops it, because nobody can say whether the two agree.
	o.others[0].Gone = false
	code, err = save()
	require.Empty(t, code)
	require.ErrorContains(t, err, "cannot be read")
	o.others = nil

	// A save that never finds the documents at rest ends.
	o.between = func() { o.state++ }
	code, _ = save(acceptConflicts)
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

func TestJumps(t *testing.T) {
	for _, c := range []struct {
		version, highest, from int64
		want                   bool
	}{
		{1_000_007, 7, 7, false}, {1_000_008, 7, 7, true}, {20270101, 20261228, 20261228, false}, {8, 7, 7, false}, {7, 7, 7, false},
		{20261228, 0, 0, false}, {90071992547409, 0, 0, false}, {1_000_050, 50, 7, false}, {1_000_051, 50, 7, true},
		{9007199254740991, 7, 7, true}, {3_000_000, 5_000_000, 5_000_000, false},
	} {
		require.Equal(t, c.want, jumps(c.version, c.highest, c.from), "%+v", c)
	}
}

func TestAcceptOf(t *testing.T) {
	for query, want := range map[string][]string{
		"": nil, "?accept=conflicts": {"conflicts"}, "?accept=version_jump": {"version_jump"},
		"?accept=conflicts,version_jump": {"conflicts", "version_jump"}, "?accept=version_jump&accept=conflicts": {"version_jump", "conflicts"},
	} {
		have, err := acceptOf(httptest.NewRequest("PUT", "/x"+query, nil))
		require.NoError(t, err, query)
		require.Equal(t, want, have, query)
	}
	for _, query := range []string{"?accept", "?accept=", "?accept=all", "?accept=conflicts,", "?accept=conflicts,all", "?accept=Version_jump", "?accept=conflicts%20version_jump"} {
		_, err := acceptOf(httptest.NewRequest("PUT", "/x"+query, nil))
		require.True(t, errs.Is(err, "invalid_request"), query)
	}
}

func TestSave_AJumpIsTheLastRefusalAndIsToldWhenItWasNeeded(t *testing.T) {
	blue := versionOf(t, "grp_b", "blue", 1, "allow: { run.vm.cpus: { max: 2 } }\n")
	clash := "force: { run: { vm: { cpus: 4 } } }\n"
	save := func(rest string, accept ...string) ([]string, string) {
		old := versionOf(t, "grp_a", "red", 7, "")
		o := &oneVersion{highest: 7, others: []domain.Version{old, blue}}
		s := &Service{Store: o, Ledger: ledger.Ledger{Teller: &ledgertest.Book{}}, Conflict: func(context.Context, int64, []domain.Conflict) {}}
		_, used, err := s.save(t.Context(), versionOf(t, "grp_a", "red", 1_000_008, rest), 7, writer{accept: accept}, rq.Stmt{})
		var e *errs.Error
		if errors.As(err, &e) {
			require.Nil(t, o.live)
			return used.words, e.Code
		}
		require.NoError(t, err)
		require.NotNil(t, o.live)
		return used.words, ""
	}
	for _, c := range []struct {
		rest   string
		accept []string
		used   []string
		code   string
	}{
		{"", nil, nil, "version_jump"},
		{"", []string{acceptConflicts}, nil, "version_jump"},
		{"", []string{acceptJump}, []string{acceptJump}, ""},
		{"", []string{acceptConflicts, acceptJump}, []string{acceptJump}, ""},
		{clash, nil, nil, "policy_conflict"},
		{clash, []string{acceptJump}, nil, "policy_conflict"},
		{clash, []string{acceptConflicts}, nil, "version_jump"},
		{clash, []string{acceptJump, acceptConflicts}, []string{acceptConflicts, acceptJump}, ""},
	} {
		used, code := save(c.rest, c.accept...)
		require.Equal(t, c.code, code, "%+v", c)
		require.Equal(t, c.used, used, "%+v", c)
	}
}

func TestKeep_ASaveSentAgainTellsWhatWasConfirmed(t *testing.T) {
	q := testkit.Queue("tnt_one", testkit.Clock(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)))
	next := versionOf(t, "grp_a", "red", 1_000_008, "")
	// The first try was stored, and its event was not sent.
	o := &oneVersion{highest: 7, live: &next}
	s := &Service{Store: o, Ledger: ledger.Ledger{Teller: &ledgertest.Book{}}, Queue: q}
	_, _, err := s.keep(t.Context(), &heads{}, next, 7, writer{accept: []string{acceptJump, acceptConflicts}})
	require.NoError(t, err)
	require.JSONEq(t, `{"kind":"run","scope":"grp_a","id":"red","version":1000008,"sha384":"`+next.SHA384+`","by":"usr_one","accepted":["version_jump"]}`, string(q.Sent(Changed)[0].Data))
}

func TestSave_WhatStopsSomebodyNeedsTheOwner(t *testing.T) {
	blue := versionOf(t, "grp_b", "blue", 1, "allow: { run.vm.cpus: { max: 2 } }\n")
	all := versionOf(t, domain.Installation, "acme", 1, "force: { run: { network: { mode: allowlist } } }\n")
	blue.Actor = "usr_two"
	both := []domain.SeenSet{{Groups: []string{"grp_a", "grp_b"}, Count: 3}}
	for name, c := range map[string]struct {
		seen []domain.SeenSet
		w    writer
		code string
		sets int64
		over bool
	}{
		"no set, not accepted":     {nil, writer{}, "policy_conflict", 0, false},
		"no set, accepted":         {nil, writer{accept: []string{acceptConflicts}}, "", 0, false},
		"no set, only overridden":  {nil, writer{override: true}, "policy_conflict", 0, false},
		"a set, accepted":          {both, writer{accept: []string{acceptConflicts}}, "policy_conflict", 0, false},
		"a set, overridden":        {both, writer{override: true}, "", 1, true},
		"another set and accepted": {[]domain.SeenSet{{Groups: []string{"grp_a"}}}, writer{accept: []string{acceptConflicts}}, "", 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			o := &oneVersion{others: []domain.Version{blue, all}, seen: c.seen}
			var accepted, overridden []domain.Conflict
			s := &Service{Store: o, Ledger: ledger.Ledger{Teller: &ledgertest.Book{}}, Conflict: func(_ context.Context, _ int64, found []domain.Conflict) { accepted = found },
				Overridden: func(_ context.Context, _ int64, found []domain.Conflict, by string, sets int64) {
					require.Equal(t, "usr_one", by)
					require.Equal(t, c.sets, sets)
					overridden = found
				}}
			v, _, err := s.save(t.Context(), versionOf(t, "grp_a", "red", 1, "force: { run: { vm: { cpus: 4 } } }\n"), 0, c.w, rq.Stmt{})
			if c.code != "" {
				require.True(t, errs.Is(err, c.code), "%v", err)
				require.Nil(t, o.live)
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.over, v.Overridden)
			require.Equal(t, c.sets, v.SetsHit)
			found := accepted
			if c.over {
				require.Empty(t, accepted)
				found = overridden
				require.Equal(t, both[0].Groups, found[0].Groups)
			}
			require.Len(t, found, 1)
			require.Equal(t, "run.vm.cpus grp_a grp_b", found[0].About())
			require.ElementsMatch(t, []string{"usr_one", "usr_two"}, []string{found[0].Documents[0].Actor, found[0].Documents[1].Actor})
		})
	}
}

func TestOverrideOf(t *testing.T) {
	authz.RegisterRole("owner_of_the_test", overrideSets)
	owner := credential.Caller{Kind: credential.User, User: "usr_one", Role: "owner_of_the_test"}
	for query, want := range map[string]string{"": "", "?override=sets": "", "?override": "invalid_request", "?override=all": "invalid_request",
		"?override=sets&override=sets": "invalid_request"} {
		is, err := overrideOf(httptest.NewRequest("PUT", "/x"+query, nil), owner)
		require.Equal(t, want == "" && query != "", is, query)
		require.Equal(t, want != "", err != nil && errs.Is(err, want), query)
	}
	_, err := overrideOf(httptest.NewRequest("PUT", "/x?override=sets", nil), credential.Caller{Kind: credential.User, User: "usr_one"})
	require.True(t, errs.Is(err, "forbidden"))
}
