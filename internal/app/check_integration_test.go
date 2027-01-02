//go:build integration

package app

import (
	"encoding/json"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/alerts"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
)

type checked struct {
	Faults []struct {
		Key  string
		Line int
	}
	Warnings  []domain.Fault
	Conflicts []struct {
		Key, Reason string
		With        struct {
			Scope, ID string
			Version   int
		}
	}
	Changes []struct{ Key, Part, Change string }
	More    int
}

func (a *answers) check(t *testing.T, place, token, document string) (out checked) {
	t.Helper()
	got := a.documents.call(t, "POST", place+"/check", token, document, "Content-Type", "application/yaml")
	require.Equal(t, 200, got.status, string(got.body))
	require.NoError(t, json.Unmarshal(got.body, &out))
	require.NotNil(t, out.Faults)
	require.NotNil(t, out.Warnings)
	require.NotNil(t, out.Conflicts)
	require.NotNil(t, out.Changes)
	return out
}

func (c checked) changes() map[string]string {
	out := map[string]string{}
	for _, one := range c.Changes {
		out[one.Part+" "+one.Key] = one.Change
	}
	return out
}

func TestCheck_SaysWhatADocumentChangesAndSavesNothing(t *testing.T) {
	a := serveAnswers(t)
	reader, developer := a.token(t, "reader"), a.token(t, "developer")
	group, removed := ids.New("grp"), ids.New("grp")
	a.groups(t, group, removed)
	first := []string{"If-None-Match", "*"}

	const live = "force: { run: { network: { mode: allowlist } } }\nallow: { run.vm.cpus: { max: 4 } }\n"
	require.Equal(t, map[string]string{"force run.network.mode": "new", "allow run.vm.cpus": "new"}, a.check(t, theDocument, reader, text(1, live)).changes())
	a.save(t, theDocument, text(1, live), first...)

	bad := a.check(t, theDocument, reader, text(2, "force:\n  run:\n    no_such_key: 1\n"))
	require.Len(t, bad.Faults, 1)
	require.Equal(t, "force.run.no_such_key", bad.Faults[0].Key)
	require.Equal(t, 7, bad.Faults[0].Line)
	require.Empty(t, bad.Conflicts)
	require.Empty(t, bad.Changes)

	mode := "force: { run: { network: { mode: allowlist } } }\n"
	require.Equal(t, map[string]string{"allow run.vm.cpus": "looser"}, a.check(t, theDocument, reader, text(2, mode+"allow: { run.vm.cpus: { max: 8 } }\n")).changes())
	require.Equal(t, map[string]string{"allow run.vm.cpus": "stricter"}, a.check(t, theDocument, reader, text(2, mode+"allow: { run.vm.cpus: { max: 2 } }\n")).changes())
	// A withdrawal.
	require.Equal(t, map[string]string{"force run.network.mode": "gone", "allow run.vm.cpus": "gone"}, a.check(t, theDocument, reader, text(2, "")).changes())

	// The group's document cannot live with the installation's. The check and the save say the same, and accept changes nothing.
	clash := named("red", "1", "force: { run: { vm: { cpus: 6 } } }\n")
	said := a.check(t, placeOfGroup(group), reader, clash)
	require.Len(t, said.Conflicts, 1)
	require.Equal(t, "run.vm.cpus", said.Conflicts[0].Key)
	require.NotEmpty(t, said.Conflicts[0].Reason)
	require.Equal(t, "installation", said.Conflicts[0].With.Scope)
	require.Equal(t, "acme", said.Conflicts[0].With.ID)
	require.Equal(t, 1, said.Conflicts[0].With.Version)
	for _, query := range []string{"", "?accept=conflicts"} {
		details := a.refused(t, a.documents.call(t, "PUT", placeOfGroup(group)+query, a.admin, clash, first...), 409, "policy_conflict")
		b, err := json.Marshal(details)
		require.NoError(t, err)
		var refused checked
		require.NoError(t, json.Unmarshal(b, &refused))
		require.Equal(t, said.Conflicts, refused.Conflicts)
	}
	a.refused(t, a.documents.call(t, "PUT", placeOfGroup(group)+"?accept=all", a.admin, clash, first...), 400, "invalid_request")
	taken := a.check(t, placeOfGroup(group), reader, named("acme", "9", ""))
	require.Len(t, taken.Conflicts, 1)
	require.Equal(t, "id", taken.Conflicts[0].Key)

	// The document of a removed group is in nobody's way.
	a.save(t, placeOfGroup(removed), named("old", "1", "force: { run: { vm: { cpus: 4 } } }\n"), first...)
	stricter := text(2, "allow: { run.vm.cpus: { max: 2 } }\n")
	require.Len(t, a.check(t, theDocument, reader, stricter).Conflicts, 1)
	marked, err := a.keeping.store().MarkGone(t.Context(), removed)
	require.NoError(t, err)
	require.True(t, marked)
	require.Empty(t, a.check(t, theDocument, reader, stricter).Conflicts)
	a.save(t, theDocument, stricter, "If-Match", `"1"`)

	// Who may do what. Only the three saves above are in the table.
	a.refused(t, a.documents.call(t, "PUT", theDocument, developer, text(3, ""), "If-Match", `"2"`), 403, "forbidden")
	for _, token := range []string{reader, developer} {
		a.refused(t, a.documents.call(t, "GET", "/forseti/v1/view/run?groups=", token, ""), 403, "forbidden")
	}
	require.Len(t, a.read(t, everyVersion), 3)
	require.Empty(t, a.read(t, "SELECT key FROM forseti_alert"))
}

// alertsOf gives what was told of an alert since the last call.
func alertsOf(t *testing.T, told func() []queue.Message, key string) (out []string) {
	t.Helper()
	for _, m := range told() {
		var d struct {
			Key  string
			Data json.RawMessage
		}
		require.NoError(t, json.Unmarshal(m.Data, &d))
		if d.Key == key && key == alerts.Conflict && m.Type == "forseti.alert.raised" {
			require.Contains(t, string(d.Data), `"saved_by_two":"usr_`)
			out = append(out, raised)
		} else if d.Key == key {
			out = append(out, m.Type+" "+string(d.Data))
		}
	}
	return out
}

const (
	raised  = "forseti.alert.raised {}"
	cleared = "forseti.alert.cleared {}"
)

func TestConflict_AcceptedIsRaisedOnceAndClearedWhenItEnds(t *testing.T) {
	a := serveAnswers(t)
	red, blue := ids.New("grp"), ids.New("grp")
	a.groups(t, red, blue)
	told := a.follow(t)
	first := []string{"If-None-Match", "*"}
	a.save(t, placeOfGroup(blue), named("blue", "1", "allow: { run.vm.cpus: { max: 2 } }\n"), first...)
	clash := named("red", "1", "force: { run: { vm: { cpus: 4 } } }\n")
	a.refused(t, a.documents.call(t, "PUT", placeOfGroup(red), a.admin, clash, first...), 409, "policy_conflict")
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Empty(t, alertsOf(t, told, alerts.Conflict))

	a.save(t, placeOfGroup(red)+"?accept=conflicts", clash, first...)
	// The same save again, the fetch, the view and the passes of two copies find the same conflict.
	a.save(t, placeOfGroup(red)+"?accept=conflicts", clash, first...)
	_, token := a.person(t, red, blue)
	a.refused(t, a.call(t, "GET", theAnswer, token, ""), 409, "policy_conflict")
	a.refused(t, a.documents.call(t, "GET", "/forseti/v1/view/run?groups="+red+","+blue, a.admin, ""), 409, "policy_conflict")
	other := a.copyFor(t, keeping, a.now, a.issuer.Base)
	for range 2 {
		require.NoError(t, a.keeping.pass(t.Context()))
		require.NoError(t, other.pass(t.Context()))
		a.now.Add(2 * time.Minute)
	}
	require.Equal(t, []string{raised}, alertsOf(t, told, alerts.Conflict))

	a.save(t, placeOfGroup(red), named("red", "2", "force: { run: { vm: { cpus: 2 } } }\n"), "If-Match", `"1"`)
	for range 2 {
		require.NoError(t, other.pass(t.Context()))
		require.NoError(t, a.keeping.pass(t.Context()))
		a.now.Add(2 * time.Minute)
	}
	require.Equal(t, []string{cleared}, alertsOf(t, told, alerts.Conflict))
	require.Equal(t, 200, a.call(t, "GET", theAnswer, token, "").status)

	// What an older copy saved without the check is found by the pass.
	v := domain.Version{Kind: domain.Run, Scope: red, ID: "red", Version: 3, Actor: "usr_old", Warnings: []domain.Fault{},
		Bytes: []byte(named("red", "3", "force: { run: { vm: { cpus: 8 } } }\n"))}
	v.SHA384 = digestOf(string(v.Bytes))
	heads, err := a.keeping.heads()
	require.NoError(t, err)
	bump, err := heads.Bump(domain.Run)
	require.NoError(t, err)
	state, err := a.keeping.store().State(t.Context(), domain.Run)
	require.NoError(t, err)
	// A save that was checked in an earlier state is not stored.
	done, err := a.keeping.store().Save(t.Context(), v, 2, state-1, bump)
	require.NoError(t, err)
	require.False(t, done)
	done, err = a.keeping.store().Save(t.Context(), v, 2, state, bump)
	require.NoError(t, err)
	require.True(t, done)
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Equal(t, []string{raised}, alertsOf(t, told, alerts.Conflict))
	// And the end of a group ends its conflicts.
	a.now.Add(2 * time.Minute)
	_, err = a.keeping.store().MarkGone(t.Context(), blue)
	require.NoError(t, err)
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Equal(t, []string{cleared}, alertsOf(t, told, alerts.Conflict))
	// Whoever is in the removed group still has both documents, and raises nothing.
	_, token = a.person(t, red, blue) // the first token has expired
	a.refused(t, a.call(t, "GET", theAnswer, token, ""), 409, "policy_conflict")
	a.now.Add(2 * time.Minute)
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Empty(t, alertsOf(t, told, alerts.Conflict))
	require.Empty(t, a.read(t, "SELECT key FROM forseti_alert"))
}

// Three limits that agree in pairs and not together are found by the person in all three groups only. No pass can say that
// this has ended while the documents are the same.
func TestConflict_OfThreeStandsUntilADocumentChanges(t *testing.T) {
	a := serveAnswers(t)
	red, blue, green := ids.New("grp"), ids.New("grp"), ids.New("grp")
	a.groups(t, red, blue, green)
	told := a.follow(t)
	first := []string{"If-None-Match", "*"}
	a.save(t, placeOfGroup(red), named("red", "1", "allow: { run.vm.cpus: [1, 2] }\n"), first...)
	a.save(t, placeOfGroup(blue), named("blue", "1", "allow: { run.vm.cpus: [2, 3] }\n"), first...)
	a.save(t, placeOfGroup(green), named("green", "1", "allow: { run.vm.cpus: [1, 3] }\n"), first...)
	_, token := a.person(t, red, blue, green)
	for range 3 {
		require.NoError(t, a.keeping.pass(t.Context()))
		a.refused(t, a.call(t, "GET", theAnswer, token, ""), 409, "policy_conflict")
		a.now.Add(2 * time.Minute)
	}
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Equal(t, []string{raised}, alertsOf(t, told, alerts.Conflict))
	a.save(t, placeOfGroup(green), named("green", "2", ""), "If-Match", `"1"`)
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Equal(t, []string{cleared}, alertsOf(t, told, alerts.Conflict))
}

func TestView_NamesTheLayerBehindEachValue(t *testing.T) {
	a := serveAnswers(t)
	red, blue := "grp_01000000000000000000000000", "grp_02000000000000000000000000"
	a.groups(t, red, blue)
	first := []string{"If-None-Match", "*"}
	documents := []string{text(3, "allow: { run.vm.cpus: { max: 8 } }\n"),
		named("red", "2", "defaults: { run: { maxMinutes: 30 } }\nallow: { run.vm.cpus: { max: 6 } }\n"),
		named("blue", "5", "force: { run: { network: { mode: allowlist } } }\n")}
	a.save(t, theDocument, documents[0], first...)
	a.save(t, placeOfGroup(red), documents[1], first...)
	a.save(t, placeOfGroup(blue), documents[2], first...)
	user := ids.New("usr")
	a.issuer.User(t, user, map[string]any{"groups": []string{blue, red}})
	want := `{"groups":["` + red + `","` + blue + `"],
		"layers":[{"source":"forseti:installation","id":"acme","version":3,"sha384":"` + digestOf(documents[0]) + `"},
			{"source":"forseti:` + red + `","id":"red","version":2,"sha384":"` + digestOf(documents[1]) + `"},
			{"source":"forseti:` + blue + `","id":"blue","version":5,"sha384":"` + digestOf(documents[2]) + `"}],
		"blocks":[],
		"merged":{"force":{"run":{"network":{"mode":"allowlist"}}},"defaults":{"run":{"maxMinutes":30}},"limits":[{"key":"run.vm.cpus","max":6}]},
		"from":[{"key":"run.network.mode","part":"force","layers":["forseti:` + blue + `"]},
			{"key":"run.maxMinutes","part":"defaults","layers":["forseti:` + red + `"]},
			{"key":"run.vm.cpus","part":"allow","layers":["forseti:` + red + `"]}]}`
	const place = "/forseti/v1/view/run"
	for _, query := range []string{"?user=" + user, "?groups=" + blue + "," + red} {
		got := a.documents.call(t, "GET", place+query, a.admin, "")
		require.Equal(t, 200, got.status, string(got.body))
		require.JSONEq(t, want, string(got.body))
	}
	// The view shows what the person gets.
	_, opened := a.get(t, a.issuer.Token(t, map[string]any{"sub": user, "groups": []string{red, blue}}), user, red, blue)
	var shown struct{ Merged json.RawMessage }
	require.NoError(t, json.Unmarshal([]byte(want), &shown))
	require.JSONEq(t, string(shown.Merged), string(opened.Merged))

	none := a.documents.call(t, "GET", place+"?groups=", a.admin, "")
	require.Equal(t, 200, none.status, string(none.body))
	require.Contains(t, string(none.body), `"groups":[]`)

	for query, code := range map[string]string{"": "invalid_request", "?user=x": "invalid_request", "?groups=red": "invalid_request",
		"?user=" + user + "&groups=" + red: "invalid_request"} {
		a.refused(t, a.documents.call(t, "GET", place+query, a.admin, ""), 400, code)
	}
	a.refused(t, a.documents.call(t, "GET", place+"?groups="+ids.New("grp"), a.admin, ""), 404, "scope_unknown")
	a.refused(t, a.documents.call(t, "GET", place+"?user="+ids.New("usr"), a.admin, ""), 503, "store_unavailable")
	a.refused(t, a.documents.call(t, "GET", "/forseti/v1/view/other?groups=", a.admin, ""), 404, "kind_unknown")

	// A database that is behind what was published shows nothing.
	h, _ := a.head(t)
	setEntry(t, a.cache, headKey, map[string]any{"v": 1, "epoch": h.Epoch, "seq": 99, "kid": h.Kid, "installation": nil})
	a.refused(t, a.documents.call(t, "GET", place+"?groups=", a.admin, ""), 503, "policy_behind")
	a.refused(t, a.documents.call(t, "POST", theDocument+"/check", a.admin, text(9, ""), "Content-Type", "application/yaml"), 503, "policy_behind")
}

func TestChangedByKey_RaisedOnceForAMessageAndClearedADayLater(t *testing.T) {
	a := serveAnswers(t)
	told := a.follow(t)
	other := a.copyFor(t, keeping, a.now, a.issuer.Base)
	user, key := ids.New("usr"), ids.New("key")
	message := func(actor *queue.Actor, at time.Time, fields ...string) queue.Message {
		data, err := json.Marshal(map[string]any{"user": user, "fields": fields})
		require.NoError(t, err)
		return queue.Message{V: 1, ID: ids.New("evt"), At: at.UTC().Format("2006-01-02T15:04:05.000Z"), Type: "heimdall.user.updated", Actor: actor, Data: data}
	}
	byKey := &queue.Actor{Kind: "key", ID: key}
	handle := func(m queue.Message) {
		t.Helper()
		require.NoError(t, a.keeping.book.Handle(t.Context(), m))
		require.NoError(t, other.book.Handle(t.Context(), m))
	}
	begun := a.now.Now()
	handle(message(&queue.Actor{Kind: "user", ID: ids.New("usr")}, begun, "groups"))
	handle(message(nil, begun, "groups"))
	handle(message(byKey, begun, "display_name"))
	handle(message(byKey, begun.Add(-24*time.Hour), "groups"))
	require.Empty(t, alertsOf(t, told, alerts.ChangedByKey))

	one := `forseti.alert.raised {"key":"` + key + `","user":"` + user + `"}`
	handle(message(byKey, begun, "display_name", "groups"))
	require.Equal(t, []string{one}, alertsOf(t, told, alerts.ChangedByKey))
	// Another change an hour later is told too, and the alert stands until that one is a day old.
	a.now.Add(time.Hour)
	handle(message(byKey, a.now.Now(), "groups"))
	require.Equal(t, []string{one}, alertsOf(t, told, alerts.ChangedByKey))
	pass := func() {
		t.Helper()
		require.NoError(t, a.keeping.pass(t.Context()))
		require.NoError(t, other.pass(t.Context()))
	}
	a.now.Add(24*time.Hour - time.Millisecond)
	pass()
	require.Empty(t, alertsOf(t, told, alerts.ChangedByKey))
	a.now.Add(time.Millisecond)
	pass()
	pass()
	require.Equal(t, []string{cleared}, alertsOf(t, told, alerts.ChangedByKey))
	require.Empty(t, a.read(t, "SELECT key FROM forseti_alert"))
}

// The service itself listens for the message of Heimdall.
func TestChangedByKey_TheServiceListens(t *testing.T) {
	a := serveDocuments(t)
	user, key := ids.New("usr"), ids.New("key")
	require.NoError(t, a.stack.Queue().Publish(t.Context(), alerts.UserUpdated, queue.Actor{Kind: "key", ID: key},
		map[string]any{"user": user, "fields": []string{"groups"}}))
	a.until(t, "the alert is told", func() bool {
		return len(a.read(t, "SELECT data FROM forseti_alert WHERE step = 'raised' AND data LIKE '%"+user+"%'")) == 1
	})
	// It ends in order, so that the message is not left for the program of the next test.
	require.NoError(t, a.running.cmd.Process.Signal(syscall.SIGTERM))
	_ = a.running.cmd.Wait()
}

// The clear of a message that is over is told before the raise of a later one.
func TestChangedByKey_AClearThatWaitsIsNotForgotten(t *testing.T) {
	a := serveAnswers(t)
	store := a.keeping.store()
	require.NoError(t, store.NoteEvent(t.Context(), alerts.ChangedByKey, "evt_1", "{}", 10))
	require.NoError(t, store.EndEvents(t.Context(), alerts.ChangedByKey, 10))
	require.NoError(t, store.NoteEvent(t.Context(), alerts.ChangedByKey, "evt_2", "{}", 30))
	require.NoError(t, store.EndEvents(t.Context(), alerts.ChangedByKey, 20))
	require.Equal(t, []string{"evt_1 clear", "evt_2 raise"}, a.read(t, "SELECT about || ' ' || step FROM forseti_alert ORDER BY about"))
}

// After a restore the table says about the alerts what was true at the time of the backup.
func TestAlerts_AfterARestore(t *testing.T) {
	a := serveAnswers(t)
	red, blue := ids.New("grp"), ids.New("grp")
	a.groups(t, red, blue)
	told := a.follow(t)
	first := []string{"If-None-Match", "*"}
	restore := func(request string) {
		t.Helper()
		for _, q := range a.keeping.store().Restored(request, 0, 0, a.now.Now().UnixMilli()) {
			_, err := a.db.Exec(t.Context(), q)
			require.NoError(t, err)
		}
	}
	pass := func() {
		t.Helper()
		for range 2 {
			a.now.Add(2 * time.Minute)
			require.NoError(t, a.keeping.pass(t.Context()))
		}
	}
	// Both were raised after the backup, so that no row tells of them.
	restore("one")
	pass()
	require.Equal(t, []string{cleared}, alertsOf(t, told, alerts.Conflict))
	a.now.Add(24 * time.Hour)
	pass()
	require.Equal(t, []string{cleared}, alertsOf(t, told, alerts.ChangedByKey))
	require.Empty(t, a.read(t, "SELECT key FROM forseti_alert"))

	a.admin = a.issuer.Token(t, map[string]any{"role": "admin"}) // the first token has expired
	// The row says that the conflict was told. Nobody knows whether it was cleared since, so it is told again.
	a.save(t, placeOfGroup(blue), named("blue", "1", "allow: { run.vm.cpus: { max: 2 } }\n"), first...)
	a.save(t, placeOfGroup(red)+"?accept=conflicts", named("red", "1", "force: { run: { vm: { cpus: 4 } } }\n"), first...)
	pass()
	require.Equal(t, []string{raised}, alertsOf(t, told, alerts.Conflict))
	restore("two")
	pass()
	require.Equal(t, []string{raised}, alertsOf(t, told, alerts.Conflict))
}

func TestAlerts_WhatTheQueueDidNotTakeIsToldByAnotherCopy(t *testing.T) {
	a := serveAnswers(t)
	q := testkit.Queue(a.stack.Tenant, a.now)
	one := []domain.Conflict{{Key: "run.vm.cpus"}}
	copies := []*alerts.Book{}
	for range 2 {
		copies = append(copies, &alerts.Book{Table: a.keeping.store(), Alerts: alerts.Alerts{Queue: q}, Clock: a.now})
	}
	sent := func(raised, cleared int) {
		t.Helper()
		require.Len(t, q.Sent("odin.forseti.alert.raised"), raised)
		require.Len(t, q.Sent("odin.forseti.alert.cleared"), cleared)
	}
	tell := func() {
		t.Helper()
		for _, b := range copies {
			require.NoError(t, b.Tell(t.Context()))
		}
	}
	q.SetDown(true)
	copies[0].InConflict(t.Context(), 5, one)
	q.SetDown(false)
	// For a minute the other copy takes it that the first one is still telling.
	require.NoError(t, copies[1].Tell(t.Context()))
	sent(0, 0)
	a.now.Add(time.Minute)
	tell()
	sent(1, 0)

	// In the state in which it was found it does not end, and in a later one it does.
	a.now.Add(time.Minute)
	end := func(state int64) {
		t.Helper()
		require.NoError(t, a.keeping.store().EndConflicts(t.Context(), alerts.Conflict, state, nil))
	}
	end(5)
	tell()
	sent(1, 0)
	end(6)
	q.SetDown(true)
	require.Error(t, copies[0].Tell(t.Context()))
	q.SetDown(false)
	// It is found again before the clear was told for sure. Then the raise comes last.
	copies[1].InConflict(t.Context(), 7, one)
	sent(1, 0)
	a.now.Add(time.Minute)
	tell()
	sent(2, 0)
	a.now.Add(time.Minute)
	end(8)
	tell()
	sent(2, 1)
	require.Empty(t, a.read(t, "SELECT key FROM forseti_alert"))
}

func TestSave_ADocumentThatBreaksItsOwnLimit(t *testing.T) {
	a := serveDocuments(t)
	owner := a.token(t, "owner")
	broken := text(1, "force: { run: { profile: strict } }\nallow: { run.network.mode: [blocked] }\n")
	for _, query := range []string{"", "?accept=conflicts", "?override=sets"} {
		got := a.call(t, "PUT", theDocument+query, owner, broken, "If-None-Match", "*")
		a.refused(t, got, 409, "policy_conflict")
		require.Contains(t, string(got.body), `"allow.run.network.mode"`)
	}
	got := a.call(t, "POST", theDocument+"/check", owner, broken, "Content-Type", "application/yaml")
	require.Equal(t, 200, got.status)
	require.Contains(t, string(got.body), `"allow.run.network.mode"`)

	// One that was saved before this check can be read and replaced.
	require.Equal(t, 200, a.call(t, "PUT", theDocument, owner, text(1, ""), "If-None-Match", "*").status)
	_, err := a.db.Exec(t.Context(), rq.Stmt{SQL: "UPDATE forseti_version SET bytes = ?, sha384 = ?", Args: []any{[]byte(broken), digestOf(broken)}})
	require.NoError(t, err)
	require.Equal(t, broken, string(a.call(t, "GET", theDocument, owner, "").body))
	require.Equal(t, 200, a.call(t, "PUT", theDocument, owner, text(2, ""), "If-Match", `"1"`).status)
}
