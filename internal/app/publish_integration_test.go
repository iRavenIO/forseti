//go:build integration

package app

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/alerts"
	"github.com/iRavenIO/forseti/internal/documents"
	"github.com/iRavenIO/forseti/internal/ledger/ledgertest"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
)

// copyOf is a copy of a service inside the test, with its published records open.
func (s *setup) copyOf(t *testing.T, service string) *program {
	t.Helper()
	return s.copyAt(t, service, clock.System{})
}

// copyAt is such a copy with a clock of the test.
func (s *setup) copyAt(t *testing.T, service string, now clock.Clock) *program {
	t.Helper()
	return s.copyFor(t, service, now, s.stack.Var("ODIN_BASE_URL"))
}

// copyFor is such a copy with a base address of the test.
func (s *setup) copyFor(t *testing.T, service string, now clock.Clock, base string) *program {
	t.Helper()
	p := &program{service: service, told: &ledgertest.Book{}, db: s.db, cache: s.stack.Cache(), queue: s.stack.Queue(), sealer: s.sealer(t, service), clock: now,
		boot: boot{baseURL: base, tenant: s.stack.Tenant}}
	p.connect()
	require.True(t, p.openHeads(t.Context()))
	return p
}

// record reads the published record as a place does.
func (s *setup) record(t *testing.T) envelope.Record {
	t.Helper()
	_, text := s.head(t)
	r, err := envelope.OpenRecord([]byte(text), envelope.OwnDocuments(), func(b []byte) (string, int64, error) {
		p, err := policy.Read(b)
		if err != nil {
			return "", 0, err
		}
		return p.ID(), p.Version(), nil
	})
	require.NoError(t, err)
	return r
}

// follow collects what Forseti tells. What it gives reads all that was told before the call.
func (s *setup) follow(t *testing.T) func() []queue.Message {
	t.Helper()
	q, all := s.stack.Queue(), make(chan queue.Message, 100)
	require.NoError(t, q.Follow(t.Context(), "odin.forseti.>", func(m queue.Message) { all <- m }))
	return func() (out []queue.Message) {
		const end = "forseti.test.end"
		require.NoError(t, q.Publish(t.Context(), "odin."+end, queue.Actor{}, nil))
		for m := range all {
			if m.Type == end {
				return out
			}
			// Every program that starts tells of its settings.
			if m.Type != "forseti.settings.declared" {
				out = append(out, m)
			}
		}
		return out
	}
}

func digestOf(document string) string {
	sum := sha512.Sum384([]byte(document))
	return hex.EncodeToString(sum[:])
}

func TestPublish_ASaveIsInTheRecordAndIsTold(t *testing.T) {
	a := serveDocuments(t)
	told, person := a.follow(t), ids.New("usr")
	admin := a.issuer.Token(t, map[string]any{"role": "admin", "sub": person})
	save := func(path, document string, header ...string) {
		t.Helper()
		got := a.call(t, "PUT", path, admin, document, header...)
		require.Equal(t, 200, got.status, string(got.body))
	}
	layer := func(version int64, document string) []envelope.Layer {
		return []envelope.Layer{{Source: envelope.Installation, ID: "acme", Version: version, SHA384: digestOf(document), Bytes: []byte(document)}}
	}

	// There is no signing key yet, so there is no record. The first one holds what was saved before.
	first := text(1, "force: { run: { vm: { cpus: 3 } } }\n")
	save(theDocument, first, "If-None-Match", "*")
	_, found, err := a.cache.Get(t.Context(), headKey)
	require.NoError(t, err)
	require.False(t, found)
	a.copyOf(t, answering)
	require.Equal(t, envelope.Record{Epoch: 1, Seq: 0, Layers: layer(1, first)}, a.record(t))

	second := text(2, "allow: { run.vm.cpus: { max: 6 } }\n")
	save(theDocument, second, "If-Match", `"1"`)
	require.Equal(t, envelope.Record{Epoch: 1, Seq: 1, Layers: layer(2, second)}, a.record(t))
	save(theDocument, second, "If-Match", `"1"`)
	require.EqualValues(t, 1, a.record(t).Seq)

	// A document of a group is not in the record, but it raises seq.
	group := ids.New("grp")
	keepEntry(t, a.cache, groupsRecord)
	setEntry(t, a.cache, groupsRecord, map[string]any{"v": 1, "groups": []string{group}})
	third := named("red", "7", "")
	save(placeOfGroup(group), third, "If-None-Match", "*")
	require.Equal(t, envelope.Record{Epoch: 1, Seq: 2, Layers: layer(2, second)}, a.record(t))

	// What is refused raises nothing and is not told.
	a.refused(t, a.call(t, "PUT", theDocument, admin, text(3, ""), "If-Match", `"1"`), 409, "version_conflict")
	a.refused(t, a.call(t, "PUT", theDocument, admin, text(1, "# other\n"), "If-Match", `"2"`), 409, "version_not_higher")
	a.refused(t, a.call(t, "PUT", theDocument, admin, named("red", "8", ""), "If-Match", `"2"`), 409, "id_taken")
	require.EqualValues(t, 2, a.record(t).Seq)
	require.Equal(t, []string{"2"}, a.read(t, "SELECT CAST(seq AS TEXT) FROM forseti_state"))

	var got []string
	for _, m := range told() {
		require.Equal(t, &queue.Actor{Kind: "user", ID: person}, m.Actor)
		got = append(got, string(m.Data))
	}
	event := func(scope, id, version, document string) string {
		return `{"kind":"run","scope":"` + scope + `","id":"` + id + `","version":` + version + `,"sha384":"` + digestOf(document) + `","by":"` + person + `"}`
	}
	want := []string{event("installation", "acme", "1", first), event("installation", "acme", "2", second), event("installation", "acme", "2", second),
		event(group, "red", "7", third)}
	require.Len(t, got, len(want))
	for i := range want {
		require.JSONEq(t, want[i], got[i])
	}

	// Both services write the same record.
	_, one := a.head(t)
	for _, service := range Services {
		require.NoError(t, a.cache.Del(t.Context(), headKey))
		a.copyOf(t, service)
		_, other := a.head(t)
		require.Equal(t, one, other, service)
	}
}

func TestPublish_WithoutTheCacheNothingIsStored(t *testing.T) {
	a := serveDocuments(t)
	a.copyOf(t, answering)
	told, admin := a.follow(t), a.token(t, "admin")
	// A value of another type stands in for a cache that refuses.
	_, err := a.cache.Run(t.Context(), cache.NewScript("redis.call('DEL', KEYS[1]) return redis.call('SADD', KEYS[1], 'x')"), []string{headKey})
	require.NoError(t, err)
	document := text(1, "")
	require.Equal(t, 503, a.call(t, "PUT", theDocument, admin, document, "If-None-Match", "*").status)
	require.Empty(t, a.read(t, everyVersion))
	require.Empty(t, told())
	require.NoError(t, a.cache.Del(t.Context(), headKey))
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, document, "If-None-Match", "*").status)
	r := a.record(t)
	require.EqualValues(t, 1, r.Seq)
	require.Equal(t, digestOf(document), r.Layers[0].SHA384)
	require.Len(t, told(), 1)
}

func TestPublish_ThePassBringsTheRecordBack(t *testing.T) {
	a := serveDocuments(t)
	a.copyOf(t, answering)
	require.Equal(t, 200, a.call(t, "PUT", theDocument, a.token(t, "admin"), text(1, ""), "If-None-Match", "*").status)
	_, want := a.head(t)
	// The program does it by itself.
	require.NoError(t, a.cache.Del(t.Context(), headKey))
	a.until(t, "the record is back", func() bool {
		_, found, err := a.cache.Get(t.Context(), headKey)
		require.NoError(t, err)
		return found
	})
	one, two := a.copyOf(t, keeping), a.copyOf(t, keeping)
	for range 20 {
		require.NoError(t, a.cache.Del(t.Context(), headKey))
		var both sync.WaitGroup
		faults := make([]error, 2)
		for i, p := range []*program{one, two} {
			both.Go(func() { faults[i] = p.pass(context.Background()) })
		}
		both.Wait()
		require.Equal(t, make([]error, 2), faults)
		_, got := a.head(t)
		require.Equal(t, want, got)
	}
}

func TestPublish_AStoreThatIsBehind(t *testing.T) {
	a := serveDocuments(t)
	a.copyOf(t, answering)
	admin := a.token(t, "admin")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(1, ""), "If-None-Match", "*").status)
	// From here on only the copy inside the test makes passes, so that the test can count.
	require.NoError(t, a.running.cmd.Process.Kill())
	_ = a.running.cmd.Wait()
	p, told := a.copyOf(t, keeping), a.follow(t)
	alertsTold := func() (out []string) {
		for _, m := range told() {
			if "odin."+m.Type == documents.Changed {
				continue
			}
			var d struct{ Key string }
			require.NoError(t, json.Unmarshal(m.Data, &d))
			require.Equal(t, "forseti.store.behind", d.Key)
			out = append(out, m.Type)
		}
		return out
	}

	h, _ := a.head(t)
	above := map[string]any{"v": 1, "epoch": h.Epoch, "seq": 99, "kid": h.Kid, "installation": nil}
	setEntry(t, a.cache, headKey, above)
	_, before := a.head(t)
	require.NoError(t, p.pass(t.Context()))
	require.NoError(t, p.pass(t.Context()))
	_, after := a.head(t)
	require.Equal(t, before, after)
	require.Equal(t, []string{"forseti.alert.raised"}, alertsTold())
	heads, err := p.heads()
	require.NoError(t, err)
	behind, err := heads.Behind(t.Context())
	require.NoError(t, err)
	require.True(t, behind)

	// A queue that was away is told at the next pass.
	late, away := a.copyOf(t, keeping), testkit.Queue(a.stack.Tenant, testkit.Clock(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)))
	away.SetDown(true)
	late.behind = alerts.Standing{Alerts: alerts.Alerts{Queue: away}, Key: storeBehind}
	late.behind.Set(t.Context(), lowerState, true)
	away.SetDown(false)
	require.NoError(t, late.pass(t.Context()))
	require.Len(t, away.Sent("odin.forseti.alert.raised"), 1)
	require.Equal(t, []string{"forseti.alert.raised"}, alertsTold())

	// A copy that sees it at its start is ready, and takes no document.
	r := start(t, a.program, keeping, append(a.as(keeping), "ODIN_BASE_URL="+a.issuer.Base))
	r.ready(t)
	other := &api{setup: a.setup, base: "http://" + r.public}
	a.refused(t, other.call(t, "PUT", theDocument, admin, text(2, ""), "If-Match", `"1"`), 503, "policy_behind")
	require.Equal(t, 200, other.call(t, "GET", theDocument, admin, "").status)
	r.stop(t)
	require.Len(t, a.read(t, everyVersion), 1)
	require.Equal(t, []string{"forseti.alert.raised"}, alertsTold())

	_, err = a.db.Exec(t.Context(), rq.Stmt{SQL: "UPDATE forseti_state SET seq = 99"})
	require.NoError(t, err)
	require.NoError(t, p.pass(t.Context()))
	require.NoError(t, p.pass(t.Context()))
	require.Equal(t, []string{"forseti.alert.cleared"}, alertsTold())
	behind, err = heads.Behind(t.Context())
	require.NoError(t, err)
	require.False(t, behind)
	require.EqualValues(t, 99, a.record(t).Seq)
	require.Len(t, a.record(t).Layers, 1)
}

// lose empties the tables, as a database does that was lost.
func (s *setup) lose(t *testing.T) {
	t.Helper()
	var empty []rq.Stmt
	for _, name := range []string{"document", "version", "signing_key", "epoch", "state", "restored"} {
		empty = append(empty, rq.Stmt{SQL: "DELETE FROM forseti_" + name})
	}
	_, err := s.db.Exec(t.Context(), empty...)
	require.NoError(t, err)
}

// A database without an epoch is older than every record. A new first key does not make it good.
func TestPublish_ADatabaseThatWasLost(t *testing.T) {
	a := serveDocuments(t)
	a.copyOf(t, answering)
	admin := a.token(t, "admin")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(7, ""), "If-None-Match", "*").status)
	_, before := a.head(t)
	told := a.follow(t)
	refused := func(by *api) {
		t.Helper()
		for range 2 {
			a.refused(t, by.call(t, "PUT", theDocument, admin, text(1, ""), "If-None-Match", "*"), 503, "policy_behind")
		}
		require.Empty(t, a.read(t, everyVersion))
		_, after := a.head(t)
		require.Equal(t, before, after)
	}
	a.lose(t)
	refused(a)
	// A copy that starts now remembers nothing.
	r := start(t, a.program, keeping, append(a.as(keeping), "ODIN_BASE_URL="+a.issuer.Base))
	r.ready(t)
	started := &api{setup: a.setup, base: "http://" + r.public}
	refused(started)
	a.copyOf(t, answering)
	refused(started)
	refused(a)
	r.stop(t)
	var types []string
	for _, m := range told() {
		types = append(types, m.Type)
	}
	// One for each of the three copies, and none is cleared.
	require.Equal(t, []string{"forseti.alert.raised", "forseti.alert.raised", "forseti.alert.raised"}, types)
}

// The copy that runs has not seen that there was no epoch.
func TestPublish_ADatabaseThatWasLostAndBeganAnew(t *testing.T) {
	a := serveDocuments(t)
	a.copyOf(t, answering)
	admin := a.token(t, "admin")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(7, ""), "If-None-Match", "*").status)
	_, before := a.head(t)
	a.lose(t)
	a.copyOf(t, answering)
	a.refused(t, a.call(t, "PUT", theDocument, admin, text(1, ""), "If-None-Match", "*"), 503, "policy_behind")
	require.Empty(t, a.read(t, everyVersion))
	_, after := a.head(t)
	require.Equal(t, before, after)
}
