//go:build integration

package app

import (
	"context"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/alerts"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
)

// waiting is one person who holds an answer and asks again.
type waiting struct {
	person, token, tag string
	got                answer
	err                error
}

// hold lets each of them ask for a change, and returns when all of them wait. What it gives waits for their answers. They begin in
// groups, because a machine takes only so many new connections in one moment.
func (a *answers) hold(t *testing.T, all []*waiting) func() {
	t.Helper()
	var work sync.WaitGroup
	var ended atomic.Int64
	before := a.p.waits.Count()
	for i, w := range all {
		work.Go(func() {
			defer ended.Add(1)
			w.got, w.err = a.ask("GET", theAnswer, w.token, "", "If-None-Match", w.tag, "Prefer", "wait=20")
		})
		if (i+1)%50 == 0 || i+1 == len(all) {
			for a.p.waits.Count() != before+i+1 {
				require.Zero(t, ended.Load(), "one of them did not wait")
				time.Sleep(time.Millisecond)
			}
		}
	}
	return func() {
		t.Helper()
		work.Wait()
		for _, w := range all {
			require.NoError(t, w.err)
		}
	}
}

func (a *answers) waiter(t *testing.T) *waiting {
	t.Helper()
	w := &waiting{}
	w.person, w.token = a.person(t)
	got := a.call(t, "GET", theAnswer, w.token, "", "Prefer", "wait=20")
	require.Equal(t, 200, got.status, string(got.body))
	require.Empty(t, got.header.Get("Preference-Applied"))
	w.tag = got.header.Get("ETag")
	return w
}

func TestWait_ASaveReachesEachOnce(t *testing.T) {
	a := serveAnswers(t)
	a.save(t, theDocument, text(1, ""), "If-None-Match", "*")
	var all []*waiting
	for range 500 {
		all = append(all, a.waiter(t))
	}
	answered := a.hold(t, all)
	// Nothing tells this copy of an event, as when the queue does not answer. The look at the record is enough.
	a.p.waits.Look(t.Context())
	a.p.waits.Release()
	require.Equal(t, 500, a.p.waits.Count())
	a.save(t, theDocument, text(2, "allow: { run.vm.cpus: { max: 2 } }\n"), "If-Match", `"1"`)
	a.p.waits.Look(t.Context())
	a.now.Add(time.Second)
	a.p.waits.Release()
	answered()
	x, _ := a.expect(t, "", a.now.Now())
	_, record := a.head(t)
	x.OnCluster = &envelope.Cluster{Record: []byte(record), Groups: envelope.InGroups()}
	for _, w := range all {
		require.Equal(t, 200, w.got.status, string(w.got.body))
		require.Equal(t, "wait", w.got.header.Get("Preference-Applied"))
		x.Person = w.person
		opened, err := envelope.Open(t.Context(), w.got.body, x)
		require.NoError(t, err)
		require.Equal(t, int64(2), opened.Layers[0].Version)
		w.tag = w.got.header.Get("ETag")
	}

	// None gets it twice: who asks again waits, and the time ends that.
	answered = a.hold(t, all)
	a.p.waits.Look(t.Context())
	a.p.waits.Release()
	require.Equal(t, 500, a.p.waits.Count())
	a.now.Add(20 * time.Second)
	a.p.waits.Release()
	answered()
	for _, w := range all {
		require.Equal(t, 304, w.got.status)
		require.Equal(t, "wait", w.got.header.Get("Preference-Applied"))
		require.Equal(t, w.tag, w.got.header.Get("ETag"))
	}
}

func TestWait_HasBoundsAndEndsWithTheGroupsAndTheService(t *testing.T) {
	a := serveAnswers(t)
	a.save(t, theDocument, text(1, ""), "If-None-Match", "*")
	one, other := a.waiter(t), a.waiter(t)
	mine := []*waiting{one}
	for range 3 {
		same := *one
		mine = append(mine, &same)
	}
	answered := a.hold(t, mine)
	fifth := a.call(t, "GET", theAnswer, one.token, "", "If-None-Match", one.tag, "Prefer", "wait=20")
	require.Equal(t, 304, fifth.status)
	require.Empty(t, fifth.header.Get("Preference-Applied"))
	a.p.waits.Most = func() int64 { return 4 }
	require.Equal(t, 304, a.call(t, "GET", theAnswer, other.token, "", "If-None-Match", other.tag, "Prefer", "wait=20").status)
	a.p.waits.Most = func() int64 { return 100 }
	rest := a.hold(t, []*waiting{other})

	// The message of Heimdall ends the waits of that user only.
	ctx, cancel := context.WithCancel(t.Context())
	var work sync.WaitGroup
	a.p.followChanges(ctx, &work)
	work.Wait()
	tell := func(user, field string) {
		require.NoError(t, a.stack.Queue().Publish(t.Context(), alerts.UserUpdated, queue.Actor{Kind: "user", ID: ids.New("usr")},
			map[string]any{"user": user, "fields": []string{field}}))
	}
	tell(other.person, "name")
	tell(one.person, "groups")
	answered()
	cancel()
	for _, w := range mine {
		a.refused(t, w.got, 412, "credential_stale")
	}
	require.Equal(t, 1, a.p.waits.Count())

	a.p.waits.Close()
	rest()
	require.Equal(t, 304, other.got.status)
	require.Equal(t, 304, a.call(t, "GET", theAnswer, other.token, "", "If-None-Match", other.tag, "Prefer", "wait=20").status)
}

// The program itself looks at the record, and a shutdown ends what waits.
func TestWait_TheProgram(t *testing.T) {
	a := serveDocuments(t)
	e := a.serveEffective(t)
	admin := a.token(t, "admin")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(1, ""), "If-None-Match", "*").status)
	token := a.issuer.Token(t, map[string]any{"sub": ids.New("usr")})
	ask := func(tag string) chan answer {
		out := make(chan answer, 1)
		go func() {
			got, err := e.ask("GET", theAnswer, token, "", "If-None-Match", tag, "Prefer", "wait=50")
			if err != nil {
				got = answer{}
			}
			out <- got
		}()
		return out
	}
	waits := ask(e.call(t, "GET", theAnswer, token, "").header.Get("ETag"))
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(2, ""), "If-Match", `"1"`).status)
	got := <-waits
	require.Equal(t, 200, got.status)

	waits = ask(got.header.Get("ETag"))
	require.NoError(t, e.running.cmd.Process.Signal(syscall.SIGTERM))
	require.Equal(t, 304, (<-waits).status)
	require.NoError(t, e.running.cmd.Wait())
}
