package effective

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/signed"
	"github.com/iRavenIO/odin/pkg/testkit"
)

func waits(most int64) (*Waits, *testkit.FakeClock) {
	now := testkit.Clock(time.Unix(1_800_000_000, 0))
	return &Waits{Clock: now, Most: func() int64 { return most }}, now
}

// begin lets a request wait, and returns when it does.
func begin(ctx context.Context, w *Waits, user string, seq int64) chan ending {
	before, out := w.Count(), make(chan ending, 1)
	go func() {
		end, held := w.Hold(ctx, user, 1, seq, 25*time.Second)
		if !held {
			end = -1
		}
		out <- end
	}()
	for w.Count() == before {
		runtime.Gosched()
	}
	return out
}

func TestWaits_EndWithTheTimeOrAChange(t *testing.T) {
	w, now := waits(10)
	a, b := begin(t.Context(), w, "a", 7), begin(t.Context(), w, "b", 8)
	w.told(signed.Head{Epoch: 1, Seq: 8})
	w.Release()
	require.Equal(t, changed, <-a)
	require.Equal(t, 1, w.Count())
	// One that comes with less than the last look saw does not wait for the next one.
	late := begin(t.Context(), w, "a", 7)
	w.Release()
	require.Equal(t, changed, <-late)
	now.Add(25*time.Second - 1)
	w.Release()
	require.Equal(t, 1, w.Count())
	now.Add(1)
	w.Release()
	require.Equal(t, over, <-b)

	// A new epoch is a change also when its seq is lower. An older record is none.
	c := begin(t.Context(), w, "c", 9)
	w.told(signed.Head{Epoch: 1, Seq: 3})
	w.Release()
	require.Equal(t, 1, w.Count())
	w.told(signed.Head{Epoch: 2, Seq: 0})
	w.Release()
	require.Equal(t, changed, <-c)
}

func TestWaits_HaveBounds(t *testing.T) {
	w, _ := waits(6)
	var all []chan ending
	for range perUser {
		all = append(all, begin(t.Context(), w, "a", 1))
	}
	_, held := w.Hold(t.Context(), "a", 1, 1, time.Second)
	require.False(t, held)
	for _, user := range []string{"b", "c"} {
		all = append(all, begin(t.Context(), w, user, 1))
	}
	_, held = w.Hold(t.Context(), "d", 1, 1, time.Second)
	require.False(t, held)

	// A client that goes away leaves its place.
	ctx, cancel := context.WithCancel(t.Context())
	w.UserChanged(message("b", "groups"))
	require.Equal(t, stale, <-all[4])
	gone := begin(ctx, w, "b", 1)
	cancel()
	require.Equal(t, cut, <-gone)
	require.Equal(t, 5, w.Count())

	// Only a change of the groups counts, and only for that user.
	w.UserChanged(message("a", "name"))
	require.Equal(t, 5, w.Count())
	w.Close()
	for i, end := range all {
		if i != 4 {
			require.Equal(t, over, <-end)
		}
	}
	require.Empty(t, w.users)
	_, held = w.Hold(t.Context(), "a", 1, 1, time.Second)
	require.False(t, held)
}

func message(user, field string) queue.Message {
	return queue.Message{Data: fmt.Appendf(nil, `{"user":%q,"fields":[%q]}`, user, field)}
}

func TestWaits_DoNotAllEndAtOnce(t *testing.T) {
	w, now := waits(20000)
	w.all, w.users = map[*waiter]bool{}, map[string]int{}
	add := func(n int) {
		for range n {
			w.all[&waiter{epoch: 1, seq: 1, ends: now.Now().Add(time.Minute), end: make(chan ending, 1)}] = true
		}
	}
	add(2000)
	w.told(signed.Head{Epoch: 1, Seq: 2})
	w.Release()
	require.Equal(t, 1999, w.Count())
	now.Add(time.Second)
	// A second look at the same record moves nobody.
	w.told(signed.Head{Epoch: 1, Seq: 2})
	w.Release()
	require.Equal(t, 999, w.Count())
	now.Add(time.Second)
	w.Release()
	require.Zero(t, w.Count())

	add(20000)
	w.told(signed.Head{Epoch: 1, Seq: 2})
	now.Add(mostSpread)
	w.Release()
	require.Zero(t, w.Count())
}

func TestWaitOf(t *testing.T) {
	for text, want := range map[string]time.Duration{
		"": 0, "wait=10": 10 * time.Second, "respond-async, Wait = 7; x=y": 7 * time.Second, `wait="5"`: 5 * time.Second,
		"wait=90": 25 * time.Second, "wait": 0, "wait=-1": 0, "wait=x": 0, "wait=3, wait=9": 3 * time.Second, "waiting=3": 0,
	} {
		require.Equal(t, want, waitOf(http.Header{"Prefer": {text}}, func() int64 { return 25 }), text)
	}
	require.Equal(t, 4*time.Second, waitOf(http.Header{"Prefer": {"respond-async", "wait=4"}}, func() int64 { return 25 }))
}
