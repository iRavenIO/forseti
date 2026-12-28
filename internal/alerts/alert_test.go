package alerts

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/testkit"
)

func TestAlerts_RaisedAndCleared(t *testing.T) {
	q := testkit.Queue("tnt_one", testkit.Clock(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)))
	a := Alerts{Queue: q}
	require.NoError(t, a.Raise(t.Context(), "forseti.policy.conflict", map[string]any{"n": 7}))
	require.NoError(t, a.Clear(t.Context(), "forseti.policy.conflict"))
	raised, cleared := q.Sent("odin.forseti.alert.raised"), q.Sent("odin.forseti.alert.cleared")
	require.Len(t, raised, 1)
	require.JSONEq(t, `{"key":"forseti.policy.conflict","severity":"warning","data":{"n":7}}`, string(raised[0].Data))
	require.Len(t, cleared, 1)
	require.JSONEq(t, `{"key":"forseti.policy.conflict","severity":"warning","data":{}}`, string(cleared[0].Data))
	q.SetDown(true)
	require.Error(t, a.Raise(t.Context(), "forseti.policy.conflict", nil))
}

func TestStanding_OnceEachAndAgainWhenTheQueueWasAway(t *testing.T) {
	q := testkit.Queue("tnt_one", testkit.Clock(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)))
	s := &Standing{Alerts: Alerts{Queue: q}, Key: "forseti.store.behind"}
	count := func(raised, cleared int) {
		t.Helper()
		require.Len(t, q.Sent("odin.forseti.alert.raised"), raised)
		require.Len(t, q.Sent("odin.forseti.alert.cleared"), cleared)
	}
	require.NoError(t, s.Tell(t.Context()))
	count(0, 0)
	q.SetDown(true)
	s.Set(t.Context(), "one", true)
	require.Error(t, s.Tell(t.Context()))
	q.SetDown(false)
	require.NoError(t, s.Tell(t.Context()))
	s.Set(t.Context(), "one", true)
	require.NoError(t, s.Tell(t.Context()))
	count(1, 0)
	s.Set(t.Context(), "one", false)
	require.NoError(t, s.Tell(t.Context()))
	count(1, 1)

	// Two causes are one alert.
	s.Set(t.Context(), "one", true)
	s.Set(t.Context(), "two", true)
	s.Set(t.Context(), "one", false)
	count(2, 1)
	s.Set(t.Context(), "two", false)
	count(2, 2)

	// A raise that failed may have arrived, so the end is told all the same.
	q.SetDown(true)
	s.Set(t.Context(), "one", true)
	s.Set(t.Context(), "one", false)
	count(2, 2)
	q.SetDown(false)
	require.NoError(t, s.Tell(t.Context()))
	require.NoError(t, s.Tell(t.Context()))
	count(2, 3)
}
