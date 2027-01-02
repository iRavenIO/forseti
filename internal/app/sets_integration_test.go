//go:build integration

package app

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/alerts"
	"github.com/iRavenIO/forseti/internal/documents"
	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
)

const everySet = `SELECT "groups" || ' ' || count_day FROM forseti_seen_set ORDER BY "groups"`

// stopped is what a check or a refusal says of the sets.
type stopped struct {
	Sets []struct {
		Groups    []string
		CountDay  int64 `json:"count_day"`
		Key       string
		Documents []struct{ Scope, ID string }
	}
	Hit  int `json:"sets_hit"`
	Left int `json:"sets_left_out"`
}

func stoppedIn(t *testing.T, from any) (out stopped) {
	t.Helper()
	b, isBytes := from.([]byte)
	if !isBytes {
		var err error
		b, err = json.Marshal(from)
		require.NoError(t, err)
	}
	require.NoError(t, json.Unmarshal(b, &out))
	return out
}

func setOf(groups ...string) string {
	b, _ := json.Marshal(groups)
	return string(b)
}

func TestSets_ASaveThatStopsSomebodyIsRefused(t *testing.T) {
	a := serveAnswers(t)
	red, blue, green := "grp_01000000000000000000000000", "grp_02000000000000000000000000", "grp_03000000000000000000000000"
	a.groups(t, red, blue, green)
	told := a.follow(t)
	first := []string{"If-None-Match", "*"}
	a.save(t, placeOfGroup(red), named("red", "1", "allow: { run.vm.cpus: [1, 2] }\n"), first...)
	a.save(t, placeOfGroup(blue), named("blue", "1", "allow: { run.vm.cpus: [2, 3] }\n"), first...)
	third := named("green", "1", "allow: { run.vm.cpus: [1, 3] }\n")
	check := func(token string) stopped {
		t.Helper()
		got := a.documents.call(t, "POST", placeOfGroup(green)+"/check", token, third, "Content-Type", "application/yaml")
		require.Equal(t, 200, got.status, string(got.body))
		return stoppedIn(t, got.body)
	}
	require.Zero(t, check(a.admin).Hit)

	// The set is there once, whoever of it asks and however often. Nothing in the table names a person.
	user, token := a.person(t, green, red, blue)
	_, another := a.person(t, red, blue, green)
	require.Equal(t, 200, a.call(t, "GET", theAnswer, token, "").status)
	require.Equal(t, 200, a.call(t, "GET", theAnswer, another, "").status)
	require.Equal(t, []string{setOf(red, blue, green) + " 1"}, a.read(t, everySet))
	a.now.Add(time.Hour)
	_, token = a.person(t, red, blue, green)
	require.Equal(t, 200, a.call(t, "GET", theAnswer, token, "").status)
	require.Len(t, a.read(t, everySet), 1)
	a.admin = a.issuer.Token(t, map[string]any{"role": "admin"})
	require.NotContains(t, a.read(t, `SELECT kind || set_hash || "groups" || tenant_id FROM forseti_seen_set`)[0], user)

	said := check(a.admin)
	require.Equal(t, 1, said.Hit)
	require.Equal(t, []string{red, blue, green}, said.Sets[0].Groups)
	require.NotZero(t, said.Sets[0].CountDay)
	require.Contains(t, said.Sets[0].Key, "run.vm.cpus")
	require.Len(t, said.Sets[0].Documents, 2)
	said = check(a.token(t, "developer"))
	require.Equal(t, 1, said.Hit)
	require.Empty(t, said.Sets)

	for _, query := range []string{"", "?accept=conflicts"} {
		details := a.refused(t, a.documents.call(t, "PUT", placeOfGroup(green)+query, a.admin, third, first...), 409, "policy_conflict")
		require.Equal(t, []string{red, blue, green}, stoppedIn(t, details).Sets[0].Groups)
	}
	a.refused(t, a.documents.call(t, "PUT", placeOfGroup(green)+"?override=sets", a.admin, third, first...), 403, "forbidden")
	require.Empty(t, alertsOf(t, told, alerts.Conflict))

	// The owner may. The event, the version, the alert and the answer say it, and the person gets no answer.
	owner := ids.New("usr")
	told()
	a.admin = a.issuer.Token(t, map[string]any{"sub": owner, "role": "owner"})
	got := a.documents.call(t, "PUT", placeOfGroup(green)+"?override=sets", a.admin, third, first...)
	require.Equal(t, 200, got.status, string(got.body))
	require.Contains(t, string(got.body), "gets no answer")
	all := told()
	require.True(t, slices.ContainsFunc(all, func(m queue.Message) bool {
		return "odin."+m.Type == documents.Changed && contains(string(m.Data), `"override":true`, `"sets_hit":1`)
	}))
	require.Equal(t, []string{"1 1"}, a.read(t, "SELECT overridden || ' ' || sets_hit FROM forseti_version WHERE doc_id = 'green'"))
	require.Equal(t, 1, countOf(all, owner, `"groups":`+setOf(red, blue, green)))
	a.refused(t, a.call(t, "GET", theAnswer, token, ""), 409, "policy_conflict")
	// The pass finds the same conflict, and neither ends it nor tells of it again.
	for range 2 {
		a.now.Add(2 * time.Minute)
		require.NoError(t, a.keeping.pass(t.Context()))
	}
	require.Empty(t, alertsOf(t, told, alerts.Conflict))
}

func contains(text string, all ...string) bool {
	return !slices.ContainsFunc(all, func(one string) bool { return !strings.Contains(text, one) })
}

// countOf counts the raised alerts whose data holds the owner's word and some text.
func countOf(all []queue.Message, owner, text string) (n int) {
	for _, m := range all {
		if data := string(m.Data); m.Type == "forseti.alert.raised" && contains(data, `"overridden_by":"`+owner+`"`, text) {
			n++
		}
	}
	return n
}

func TestSets_APersonWhoJoinsAConflictingGroup(t *testing.T) {
	a := serveAnswers(t)
	red, blue := "grp_01000000000000000000000000", "grp_02000000000000000000000000"
	a.groups(t, red, blue)
	told := a.follow(t)
	first := []string{"If-None-Match", "*"}
	a.save(t, placeOfGroup(blue), named("blue", "1", "allow: { run.vm.cpus: { max: 2 } }\n"), first...)
	a.admin = a.issuer.Token(t, map[string]any{"sub": ids.New("usr"), "role": "admin"})
	// Nobody is known to be in both, so this passes.
	a.save(t, placeOfGroup(red)+"?accept=conflicts", named("red", "1", "force: { run: { vm: { cpus: 4 } } }\n"), first...)
	require.Len(t, alertsOf(t, told, alerts.Conflict), 1)
	writers := a.read(t, "SELECT actor FROM forseti_version ORDER BY scope")
	require.NotEqual(t, writers[0], writers[1])

	// Another conflict, which only the table of the sets can tell about: it is raised when somebody has it.
	a.save(t, placeOfGroup(red), named("red", "2", ""), "If-Match", `"1"`)
	a.now.Add(2 * time.Minute)
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Equal(t, []string{cleared}, alertsOf(t, told, alerts.Conflict))
	bump, err := a.keeping.reader.Load().Bump(domain.Run)
	require.NoError(t, err)
	state, err := a.keeping.store().State(t.Context(), domain.Run)
	require.NoError(t, err)
	v := domain.Version{Kind: domain.Run, Scope: red, ID: "red", Version: 3, Actor: writers[0], Bytes: []byte(named("red", "3", "force: { run: { vm: { cpus: 4 } } }\n"))}
	v.SHA384 = digestOf(string(v.Bytes))
	done, err := a.keeping.store().Save(t.Context(), v, 2, state, bump)
	require.NoError(t, err)
	require.True(t, done)
	user, token := a.person(t, red, blue)
	for range 2 {
		a.refused(t, a.call(t, "GET", theAnswer, token, ""), 409, "policy_conflict")
	}
	raisedNow := slices.DeleteFunc(told(), func(m queue.Message) bool { return m.Type != "forseti.alert.raised" })
	require.Len(t, raisedNow, 1)
	data := string(raisedNow[0].Data)
	require.True(t, contains(data, writers[0], writers[1], `"groups":`+setOf(red, blue)), data)
	require.NotContains(t, data, user)
	a.issuer.User(t, user, map[string]any{"groups": []string{red, blue}})
	details := a.refused(t, a.documents.call(t, "GET", "/forseti/v1/view/run?user="+user, a.admin, ""), 409, "policy_conflict")
	b, err := json.Marshal(details)
	require.NoError(t, err)
	require.True(t, contains(string(b), writers[0], writers[1], red, blue), string(b))

	// Now the set is known, and a conflict of it does not pass any more.
	a.refused(t, a.documents.call(t, "PUT", placeOfGroup(red)+"?accept=conflicts", a.admin,
		named("red", "4", "force: { run: { vm: { cpus: 3 } } }\n"), "If-Match", `"3"`), 409, "policy_conflict")

	a.now.Add(90 * 24 * time.Hour)
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Len(t, a.read(t, everySet), 1)
	a.now.Add(time.Minute)
	require.NoError(t, a.keeping.pass(t.Context()))
	require.Empty(t, a.read(t, everySet))
}

func TestSets_TheStoreKeepsTheNewestAndCountsADay(t *testing.T) {
	a := serveAnswers(t)
	store := a.keeping.store()
	a.now.Add(time.Until(time.Now().UTC().Truncate(24 * time.Hour).Add(34 * time.Hour)))
	see := func(count int64, groups ...string) {
		t.Helper()
		require.NoError(t, store.SawSet(t.Context(), domain.Run, groups, count))
	}
	see(2, "grp_a")
	see(3, "grp_a")
	require.Equal(t, []string{`["grp_a"] 5`}, a.read(t, everySet))
	a.now.Add(24 * time.Hour)
	see(1, "grp_a")
	require.Equal(t, []string{`["grp_a"] 1`}, a.read(t, everySet))
	a.now.Add(time.Minute)
	see(1, "grp_a", "grp_b")
	see(1)
	all, left, err := store.SeenSets(t.Context(), domain.Run, "grp_a", 1)
	require.NoError(t, err)
	require.Equal(t, 1, left)
	require.Equal(t, []domain.SeenSet{{Groups: []string{"grp_a", "grp_b"}, Count: 1}}, all)
	all, left, err = store.SeenSets(t.Context(), domain.Run, domain.Installation, 9)
	require.NoError(t, err)
	require.Zero(t, left)
	require.Len(t, all, 3)
	all, _, err = store.SeenSets(t.Context(), domain.Run, "grp_c", 9)
	require.NoError(t, err)
	require.Empty(t, all)
}
