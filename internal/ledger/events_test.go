package ledger_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/record"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/ledger"
	"github.com/iRavenIO/forseti/internal/ledger/ledgertest"
	"github.com/iRavenIO/odin/pkg/signed"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
	"github.com/iRavenIO/vor/send"
)

// fits builds the record as the sender does, and gives its text.
func fits(t *testing.T, e send.Event) string {
	t.Helper()
	made, err := record.ServiceEvent{DeviceID: "0198c0de-0000-7000-8000-000000000001", EventID: "0198c0de-0000-7000-8000-000000000002",
		Stream: "run_01MBB47F4BDZR3XKXT1P3VH0KQ", Seq: 1, Ts: 1, SeenTs: 1, Action: e.Action, Outcome: "ok", Trust: record.TrustService,
		Source: "forseti", SourceID: e.SourceID, Actor: e.Actor, Targets: e.Targets, Attrs: e.Attrs}.Make()
	require.NoError(t, err)
	return string(made.Bytes)
}

var version = domain.Version{Kind: "run", Scope: "group:grp_1", ID: "acme", Version: 7, SHA384: "ab12", Actor: "usr_one", Bytes: []byte("secret: content"),
	Warnings: []domain.Fault{{Key: "secret.key"}}}

func TestSaved(t *testing.T) {
	b := &ledgertest.Book{}
	l := ledger.Ledger{Teller: b, Installation: "tnt_one"}
	lost := errors.New("the answer was lost")
	for _, c := range []struct {
		stored bool
		err    error
	}{{true, nil}, {false, nil}, {false, lost}} {
		stored, err := l.Saved(t.Context(), version, func() (bool, error) { return c.stored, c.err })
		require.Equal(t, c.stored, stored)
		if c.err != nil {
			require.ErrorIs(t, err, c.err)
			continue
		}
		require.NoError(t, err)
	}
	acts := b.Acts()
	require.Len(t, acts, 3)
	require.NoError(t, acts[0].Err)
	require.Error(t, acts[1].Err, "another save was first")
	text := fits(t, acts[0].End)
	require.NotContains(t, text, "secret")
	for _, part := range []string{`"action":"policy.saved"`, `"kind":"run"`, `"scope":"group:grp_1"`, `"version":7`, `"sha384":"ab12"`, `"id":"acme"`, `"id":"usr_one"`, `"voucher_id":"tnt_one"`} {
		require.Contains(t, text, part)
	}
	require.NotContains(t, text, "sets_hit")
	over := version
	over.Overridden, over.SetsHit = true, 3
	_, err := l.Saved(t.Context(), over, func() (bool, error) { return true, nil })
	require.NoError(t, err)
	require.Contains(t, fits(t, b.Acts()[3].End), `"sets_hit":3`)

	b.Refuse = errors.New("it cannot be recorded")
	_, err = l.Saved(t.Context(), version, func() (bool, error) { panic("stored") })
	require.Equal(t, b.Refuse, err)
}

func TestStarted(t *testing.T) {
	b := &ledgertest.Book{}
	l := ledger.Ledger{Teller: b, Installation: "tnt_one"}
	no, lost := errors.New("refused"), errors.New("lost")
	start := func(request string, reason signed.Reason, fault error) {
		began, err := l.Started(t.Context(), "usr_one", request, reason, func() (keeper.Epoch, error) {
			return keeper.Epoch{Epoch: 2, Kid: "fsk_2", Reason: reason}, fault
		}, func(err error) bool { return errors.Is(err, no) })
		require.ErrorIs(t, err, fault)
		require.EqualValues(t, 2, began.Epoch)
	}
	start("one", signed.Stolen, lost)
	start("one", signed.Stolen, nil)
	start("one", signed.Lost, no)
	start("two", signed.Stolen, nil)
	l.First(t.Context())
	acts := b.Acts()
	require.NotEqual(t, no, acts[0].Err, "nobody knows whether it began")
	require.ErrorIs(t, acts[0].Err, lost)
	require.Equal(t, no, acts[2].Err)
	require.Equal(t, acts[0].Event.SourceID, acts[1].Event.SourceID, "the same request is the same act")
	require.NotEqual(t, acts[1].Event.SourceID, acts[2].Event.SourceID)
	require.NotEqual(t, acts[1].Event.SourceID, acts[3].Event.SourceID)
	text := fits(t, acts[1].End)
	for _, part := range []string{`"action":"epoch.started"`, `"epoch":2`, `"reason":"stolen"`, `"kid":"fsk_2"`} {
		require.Contains(t, text, part)
	}
	require.NotContains(t, fits(t, acts[0].Event), `"epoch":`)
	require.Contains(t, fits(t, acts[4].End), `"reason":"first"`)
}
