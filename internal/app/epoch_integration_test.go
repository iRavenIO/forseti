//go:build integration

package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/envelope"
	"github.com/iRavenIO/forseti/internal/effective"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/signed"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
	"github.com/iRavenIO/odin/pkg/testkit"
)

const (
	theAct     = "/forseti/v1/acts/epoch"
	everyEpoch = "SELECT epoch || ' ' || reason FROM forseti_epoch ORDER BY epoch"
	everyKey   = "SELECT epoch || ' ' || state FROM forseti_signing_key ORDER BY epoch"
	everyFloor = "SELECT scope || ' ' || floor FROM forseti_document ORDER BY floor"
)

// serveEffective runs one more copy of the service that signs, for the same callers as a.
func (a *api) serveEffective(t *testing.T) *api {
	t.Helper()
	r := start(t, a.program, answering, append(a.as(answering), "ODIN_BASE_URL="+a.issuer.Base))
	r.ready(t)
	go func() {
		for r.lines.Scan() {
		}
	}()
	return &api{setup: a.setup, issuer: a.issuer, cache: a.cache, base: "http://" + r.public, running: r}
}

type begun struct {
	Epoch  int64
	Reason string
	Kid    string
}

// begin asks for an epoch and expects it.
func (a *api) begin(t *testing.T, token, key, body string) (b begun) {
	t.Helper()
	got := a.call(t, "POST", theAct, token, body, "Idempotency-Key", key)
	require.Equal(t, 200, got.status, string(got.body))
	require.NoError(t, json.Unmarshal(got.body, &b))
	return b
}

func because(reason string) string { return `{"reason":"` + reason + `"}` }

func restoredAbove(versions int) string {
	return `{"reason":"restored","versions_above":` + strconv.Itoa(versions) + `,"epoch_above":0}`
}

// kids are the keys of the key set, in order.
func (a *api) kids(t *testing.T) (out []string) {
	t.Helper()
	got := a.call(t, "GET", jwks, "", "")
	require.Equal(t, 200, got.status, string(got.body))
	var set struct{ Keys []signed.JWK }
	require.NoError(t, json.Unmarshal(got.body, &set))
	for _, k := range set.Keys {
		out = append(out, k.Kid)
	}
	return out
}

// statements are the epochs, reasons and kids that the published statements name, and how many signatures each has.
func (a *api) statements(t *testing.T) (out []begun, signatures []int) {
	t.Helper()
	got := a.call(t, "GET", epochs, "", "")
	require.Equal(t, 200, got.status, string(got.body))
	var list struct {
		Statements []struct {
			Payload    string
			Signature  string
			Signatures []any
		}
	}
	require.NoError(t, json.Unmarshal(got.body, &list))
	for _, s := range list.Statements {
		payload, err := base64.RawURLEncoding.DecodeString(s.Payload)
		require.NoError(t, err)
		var says begun
		require.NoError(t, json.Unmarshal(payload, &says))
		n := len(s.Signatures)
		if s.Signature != "" {
			n++
		}
		out, signatures = append(out, says), append(signatures, n)
	}
	return out, signatures
}

func epochsTold(all []queue.Message) (out []queue.Message) {
	for _, m := range all {
		if m.Type == "forseti.epoch.changed" {
			out = append(out, m)
		}
	}
	return out
}

func TestEpoch_EachReason(t *testing.T) {
	a := serveDocuments(t)
	e := a.serveEffective(t)
	person := ids.New("usr")
	owner, admin := a.issuer.Token(t, map[string]any{"role": "owner", "sub": person}), a.token(t, "admin")
	document := text(1, "force: { run: { vm: { cpus: 3 } } }\n")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, document, "If-None-Match", "*").status)
	want := []envelope.Layer{{Source: envelope.Installation, ID: "acme", Version: 1, SHA384: digestOf(document), Bytes: []byte(document)}}
	require.Equal(t, want, a.record(t).Layers)
	told := a.follow(t)

	last := e.kids(t)
	require.Len(t, last, 1)
	history, _ := e.statements(t)
	require.Equal(t, []begun{{1, "first", last[0]}}, history)
	for i, reason := range []string{"changed", "stolen", "changed", "lost", "changed", "restored"} {
		now := e.begin(t, owner, reason+strconv.Itoa(i), because(reason))
		require.Equal(t, begun{int64(i + 2), reason, now.Kid}, now)
		require.NotContains(t, last, now.Kid)

		// A planned change leaves the old key published. Every other reason ends every key before, also one that was kept.
		keys, by := []string{now.Kid}, 1
		if reason == "changed" {
			keys, by = []string{last[len(last)-1], now.Kid}, 2
		}
		last = e.kids(t)
		require.Equal(t, keys, last, reason)
		statements, signatures := e.statements(t)
		history = append(history, now)
		require.Equal(t, history, statements)
		require.Equal(t, by, signatures[len(signatures)-1], reason)

		// The record holds the same document in the new epoch.
		head, _ := a.head(t)
		require.Equal(t, signed.Head{Epoch: now.Epoch, Seq: 0, Kid: now.Kid}, head)
		require.Equal(t, envelope.Record{Epoch: now.Epoch, Seq: 0, Layers: want}, a.record(t))

		events := epochsTold(told())
		require.Len(t, events, 1)
		require.Equal(t, &queue.Actor{Kind: "user", ID: person}, events[0].Actor)
		require.JSONEq(t, `{"epoch":`+strconv.Itoa(i+2)+`,"reason":"`+reason+`","by":"`+person+`"}`, string(events[0].Data))
	}
	// The other service goes on in the new epoch without a restart.
	require.Equal(t, 200, a.call(t, "PUT", theDocument, admin, text(2, ""), "If-Match", `"1"`).status)
	h, _ := a.head(t)
	require.Equal(t, signed.Head{Epoch: 7, Seq: 1, Kid: last[0]}, h)
}

func TestEpoch_WhoAndWhatIsRefused(t *testing.T) {
	a := serveDocuments(t)
	e := a.serveEffective(t)
	owner, body := a.token(t, "owner"), because("stolen")
	for _, role := range []string{"admin", "developer", "reader"} {
		e.refused(t, e.call(t, "POST", theAct, a.token(t, role), body, "Idempotency-Key", role), 403, "forbidden")
	}
	key := a.issuer.Key(t, "forseti.epoch.start")
	t.Cleanup(func() { require.NoError(t, a.cache.Del(context.Background(), testkit.KeyEntry(key))) })
	e.refused(t, e.call(t, "POST", theAct, key, body, "Idempotency-Key", "key"), 403, "forbidden")
	e.refused(t, e.call(t, "POST", theAct, "", body, "Idempotency-Key", "nobody"), 401, "missing_credentials")

	require.Equal(t, "Idempotency-Key", e.refused(t, e.call(t, "POST", theAct, owner, body), 400, "invalid_request")["field"])
	for field, body := range map[string]string{
		"reason":         because("first"),
		"versions_above": `{"reason":"lost","versions_above":40}`,
		"epoch_above":    `{"reason":"changed","epoch_above":2}`,
		"floor":          `{"reason":"restored","floor":2}`,
	} {
		require.Equal(t, field, e.refused(t, e.call(t, "POST", theAct, owner, body, "Idempotency-Key", field), 400, "invalid_request")["field"])
	}
	require.Equal(t, []string{"1 first"}, a.read(t, everyEpoch))
}

func TestEpoch_TheSameRequestMakesOne(t *testing.T) {
	a := serveDocuments(t)
	one, two := a.serveEffective(t), a.serveEffective(t)
	owner := a.token(t, "owner")
	// The two copies take the same request at once, again and again.
	answers := make([]answer, 8)
	faults := make([]error, len(answers))
	var all sync.WaitGroup
	for i := range answers {
		all.Go(func() {
			answers[i], faults[i] = []*api{one, two}[i%2].ask("POST", theAct, owner, restoredAbove(40), "Idempotency-Key", "same")
		})
	}
	all.Wait()
	for i, got := range answers {
		require.NoError(t, faults[i])
		require.Equal(t, 200, got.status, string(got.body))
		require.JSONEq(t, string(answers[0].body), string(got.body))
	}
	want := []string{"1 first", "2 restored"}
	require.Equal(t, want, a.read(t, everyEpoch))
	first := two.begin(t, owner, "same", restoredAbove(40))

	// The same key for something else is no answer about it.
	for _, body := range []string{restoredAbove(41), because("restored"), because("lost"), `{"reason":"restored","versions_above":40,"epoch_above":9}`} {
		one.refused(t, one.call(t, "POST", theAct, owner, body, "Idempotency-Key", "same"), 409, "idempotency_conflict")
	}
	other := a.issuer.Token(t, map[string]any{"role": "owner", "sub": ids.New("usr")})
	one.refused(t, one.call(t, "POST", theAct, other, restoredAbove(40), "Idempotency-Key", "same"), 409, "idempotency_conflict")
	require.Equal(t, want, a.read(t, everyEpoch))
	require.Equal(t, []string{"40"}, a.read(t, "SELECT CAST(versions_above AS TEXT) FROM forseti_restored"))
	require.Equal(t, []string{first.Kid}, one.kids(t))
}

// What broke off after the epoch began is ended by the same request.
func TestEpoch_AnActThatBrokeOffIsEnded(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	p, away := s.copyOf(t, answering), testkit.Queue(s.stack.Tenant, testkit.Clock(time.Now()))
	p.keys.Queue = away
	stolen := func() (keeper.Epoch, error) {
		return p.keys.Begin(t.Context(), "usr_one", "one", effective.Act{Reason: signed.Stolen})
	}
	away.SetDown(true)
	_, err := stolen()
	require.True(t, errs.Is(err, "queue_unavailable"), err)
	require.Equal(t, []string{"1 first", "2 stolen"}, s.read(t, everyEpoch))
	away.SetDown(false)
	began, err := stolen()
	require.NoError(t, err)
	require.EqualValues(t, 2, began.Epoch)
	require.Equal(t, []string{"1 first", "2 stolen"}, s.read(t, everyEpoch))
	require.Len(t, away.Sent("odin.forseti.epoch.changed"), 1)
}

func TestEpoch_ALostKey(t *testing.T) {
	a := serveDocuments(t)
	a.copyOf(t, answering)
	_, err := a.db.Exec(t.Context(), rq.Stmt{SQL: "UPDATE forseti_signing_key SET sealed_private = 'vault:v1:AAAA'"})
	require.NoError(t, err)
	e, owner := a.serveEffective(t), a.token(t, "owner")
	got := e.call(t, "POST", theAct, owner, because("changed"), "Idempotency-Key", "one")
	e.refused(t, got, 409, "old_key_closed")
	require.Contains(t, string(got.body), "reason lost")
	require.Equal(t, []string{"1 first"}, a.read(t, everyEpoch))
	// The same key may be used again: the refusal was no act.
	now := e.begin(t, owner, "one", because("lost"))
	require.EqualValues(t, 2, now.Epoch)
	require.Equal(t, []string{now.Kid}, e.kids(t))
	e.begin(t, owner, "two", because("changed"))
}

// The tables go back to a state from before, and the cache does not.
func TestEpoch_AfterARestoreNoVersionComesBack(t *testing.T) {
	a := serveDocuments(t)
	e := a.serveEffective(t)
	owner := a.token(t, "owner")
	lost, never := ids.New("grp"), ids.New("grp")
	keepEntry(t, a.cache, groupsRecord)
	setEntry(t, a.cache, groupsRecord, map[string]any{"v": 1, "groups": []string{lost, never}})
	save := func(place, document string, header ...string) answer {
		t.Helper()
		return a.call(t, "PUT", place, owner, document, header...)
	}
	require.Equal(t, 200, save(theDocument, text(5, ""), "If-None-Match", "*").status)
	require.Equal(t, 200, save(theDocument, text(6, ""), "If-Match", `"5"`).status)
	require.Equal(t, 200, save(placeOfGroup(lost), named("red", "7", ""), "If-None-Match", "*").status)
	_, before := a.head(t)

	_, err := a.db.Exec(t.Context(),
		rq.Stmt{SQL: "DELETE FROM forseti_version WHERE version > 5"},
		rq.Stmt{SQL: "DELETE FROM forseti_document WHERE scope = ?", Args: []any{lost}},
		rq.Stmt{SQL: "UPDATE forseti_document SET live_version = 5"},
		rq.Stmt{SQL: "UPDATE forseti_state SET seq = 1"})
	require.NoError(t, err)

	// Nothing is signed and nothing is saved, until the owner says that there was a restore.
	for _, reason := range []string{"changed", "stolen", "lost"} {
		e.refused(t, e.call(t, "POST", theAct, owner, because(reason), "Idempotency-Key", reason), 503, "policy_behind")
	}
	a.refused(t, save(theDocument, text(8, ""), "If-Match", `"5"`), 503, "policy_behind")
	_, after := a.head(t)
	require.Equal(t, before, after)
	require.Equal(t, []string{"1 first"}, a.read(t, everyEpoch))

	now := e.begin(t, owner, "back", restoredAbove(40))
	require.EqualValues(t, 2, now.Epoch)
	r := a.record(t)
	require.EqualValues(t, 2, r.Epoch)
	require.EqualValues(t, 5, r.Layers[0].Version)
	require.Equal(t, []string{"installation 40"}, a.read(t, everyFloor))

	// The document that is still there.
	details := a.refused(t, save(theDocument, text(40, ""), "If-Match", `"5"`), 409, "version_not_higher")
	require.EqualValues(t, 40, details["highest"])
	// A jump is counted from the floor.
	details = a.refused(t, save(theDocument, text(1_000_041, ""), "If-Match", `"5"`), 409, "version_jump")
	require.EqualValues(t, 40, details["highest"])
	require.Equal(t, 200, save(theDocument, text(41, ""), "If-Match", `"5"`).status)
	// The one that was lost with version 7, and one that never was.
	for id, scope := range map[string]string{"red": lost, "blue": never} {
		for _, version := range []string{"1", "7", "40"} {
			details := a.refused(t, save(placeOfGroup(scope), named(id, version, "# other\n"), "If-None-Match", "*"), 409, "version_not_higher")
			require.EqualValues(t, 40, details["highest"], id)
		}
		require.Equal(t, 200, save(placeOfGroup(scope), named(id, "41", "# other\n"), "If-None-Match", "*").status)
	}

	// The version that is known counts when it is the higher one, and a floor never sinks.
	e.begin(t, owner, "again", restoredAbove(3))
	require.Equal(t, []string{"41", "41", "41"}, a.read(t, "SELECT CAST(floor AS TEXT) FROM forseti_document"))
	a.refused(t, save(theDocument, text(41, "# other\n"), "If-Match", `"41"`), 409, "version_not_higher")
	require.Equal(t, 200, save(theDocument, text(42, ""), "If-Match", `"41"`).status)
}

// A database that lost everything: the service that signs starts, makes a first key, and the owner goes on from there.
func TestEpoch_AfterATotalLoss(t *testing.T) {
	a := serveDocuments(t)
	e, owner := a.serveEffective(t), a.token(t, "owner")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, owner, text(7, ""), "If-None-Match", "*").status)
	e.begin(t, owner, "one", because("stolen"))
	require.Equal(t, 200, a.call(t, "PUT", theDocument, owner, text(8, ""), "If-Match", `"7"`).status)
	told := a.follow(t)
	a.lose(t)
	// The copy that runs has no epoch to go on from.
	e.refused(t, e.call(t, "POST", theAct, owner, restoredAbove(40), "Idempotency-Key", "back"), 503, "policy_not_ready")
	a.refused(t, a.call(t, "PUT", theDocument, owner, text(1, ""), "If-None-Match", "*"), 503, "policy_behind")

	next := a.serveEffective(t)
	next.refused(t, next.call(t, "POST", theAct, owner, because("stolen"), "Idempotency-Key", "no"), 503, "policy_behind")
	now := next.begin(t, owner, "back", restoredAbove(40))
	require.EqualValues(t, 3, now.Epoch)
	a.refused(t, a.call(t, "PUT", theDocument, owner, text(8, "# other\n"), "If-None-Match", "*"), 409, "version_not_higher")
	require.Equal(t, 200, a.call(t, "PUT", theDocument, owner, text(41, ""), "If-None-Match", "*").status)
	h, _ := a.head(t)
	require.Equal(t, signed.Head{Epoch: 3, Seq: 1, Kid: now.Kid}, h)
	// Each copy that raised the alert ends it. The older copy of the service that signs may not have looked yet.
	raised, cleared := 0, 0
	a.until(t, "every alert has ended", func() bool {
		for _, m := range told() {
			// The act clears the alert for a conflict too, whether there was one or not.
			if !strings.Contains(string(m.Data), `"forseti.store.behind"`) {
				continue
			}
			switch m.Type {
			case "forseti.alert.raised":
				raised++
			case "forseti.alert.cleared":
				cleared++
			}
		}
		return raised >= 2 && raised == cleared
	})
}

func TestEpoch_TheOldKeyEnds(t *testing.T) {
	s := prepare(t)
	s.migrate(t)
	now := testkit.Clock(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	p := s.copyAt(t, answering, now)
	_, err := p.keys.Begin(t.Context(), "usr_one", "one", effective.Act{Reason: signed.Changed})
	require.NoError(t, err)
	now.Add(720*time.Hour - time.Millisecond)
	require.NoError(t, p.pass(t.Context()))
	require.Equal(t, []string{"1 kept", "2 live"}, s.read(t, everyKey))
	now.Add(time.Millisecond)
	require.NoError(t, p.pass(t.Context()))
	require.Equal(t, []string{"1 ended", "2 live"}, s.read(t, everyKey))
	require.Equal(t, []string{""}, s.read(t, "SELECT sealed_private FROM forseti_signing_key WHERE state = 'ended'"))
}

// The program itself makes the pass.
func TestEpoch_TheProgramEndsTheOldKey(t *testing.T) {
	a := serveDocuments(t)
	e := a.serveEffective(t)
	now := e.begin(t, a.token(t, "owner"), "one", because("changed"))
	require.Len(t, e.kids(t), 2)
	_, err := a.db.Exec(t.Context(), rq.Stmt{SQL: "UPDATE forseti_epoch SET at = at - 721 * 3600000"})
	require.NoError(t, err)
	a.until(t, "the old key has ended", func() bool { return a.read(t, everyKey)[0] == "1 ended" })
	require.Equal(t, []string{now.Kid}, e.kids(t))
}
