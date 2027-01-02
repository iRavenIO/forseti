//go:build integration

package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/envelope"
)

// guarded is a condition and the policy behind it, as they stand in a body.
func guarded(tests, id, version, rest string) string {
	return "---\nkind: When\nall: [" + tests + "]\n---\n" + named(id, version, rest)
}

func TestStream_IsCheckedSavedAndGivenBack(t *testing.T) {
	a := serveAnswers(t)
	red, blue := "grp_01000000000000000000000000", "grp_02000000000000000000000000"
	a.groups(t, red, blue)
	first := []string{"If-None-Match", "*"}
	a.save(t, placeOfGroup(blue), named("blue", "1", "defaults: { run: { maxMinutes: 30 } }\nallow: { run.vm.cpus: { min: 4 } }\n"), first...)

	night := guarded("{ fact: time.minute, above: 1200 }", "red-night", "1", "force: { run: { network: { mode: blocked } } }\n")
	labels := guarded("{ fact: repo.labels, has_not: public }", "red-closed", "1", "allow: { run.maxMinutes: { max: 60 } }\n")
	body := named("red", "1", "allow: { run.vm.cpus: { max: 8 } }\n") + "# the night\n" + night + labels
	type answer struct {
		Faults, Warnings []struct {
			Key, Reason string
			Line        int
		}
		Conflicts []struct {
			Key, Block string
			With       struct{ ID string }
		}
		Changes []struct{ Key, Part, Change string }
	}
	check := func(body string) (out answer) {
		t.Helper()
		got := a.documents.call(t, "POST", placeOfGroup(red)+"/check", a.admin, body, "Content-Type", "application/yaml")
		require.Equal(t, 200, got.status, string(got.body))
		require.NoError(t, json.Unmarshal(got.body, &out))
		return out
	}
	said := check(body)
	require.Empty(t, said.Faults)
	require.Len(t, said.Warnings, 2)
	require.Contains(t, said.Warnings[0].Reason, "leaves this block")
	require.Contains(t, said.Warnings[1].Reason, "labels are set by everybody")
	require.Len(t, said.Changes, 3)

	a.save(t, placeOfGroup(red), body, first...)
	got := a.documents.call(t, "GET", placeOfGroup(red), a.admin, "")
	require.Equal(t, 200, got.status)
	require.Equal(t, body, string(got.body))
	require.Equal(t, []string{"2"}, a.read(t, "SELECT json_array_length(warnings) || '' FROM forseti_version WHERE doc_id = 'red'"))

	// A block that goes is told. A preset of another live base is not dropped, and the refusal names it.
	second := named("red", "2", "allow: { run.vm.cpus: { max: 8 } }\n")
	said = check(second)
	require.Len(t, said.Changes, 2)
	require.Equal(t, "block gone", said.Changes[0].Part+" "+said.Changes[0].Change)
	drops := second + guarded("{ fact: time.minute, above: 1200 }", "red-night", "2", "allow: { run.maxMinutes: { max: 20 } }\n")
	said = check(drops)
	require.Len(t, said.Faults, 1)
	require.Contains(t, said.Faults[0].Reason, "the preset 30")
	require.Contains(t, said.Faults[0].Reason, "policy blue")
	match := []string{"If-Match", got.header.Get("ETag")}
	details := a.refused(t, a.documents.call(t, "PUT", placeOfGroup(red), a.admin, drops, match...), 422, "policy_invalid")
	require.Contains(t, details, "faults")

	// A block that conflicts with the base of another group is refused, and a confirmation does not help.
	clash := second + guarded("{ fact: time.minute, above: 1200 }", "red-night", "2", "allow: { run.vm.cpus: { max: 2 } }\n")
	said = check(clash)
	require.Len(t, said.Conflicts, 1)
	require.Equal(t, [2]string{"red-night", "blue"}, [2]string{said.Conflicts[0].Block, said.Conflicts[0].With.ID})
	for _, query := range []string{"", "?accept=conflicts"} {
		a.refused(t, a.documents.call(t, "PUT", placeOfGroup(red)+query, a.admin, clash, match...), 409, "policy_conflict")
	}
	// One inside the document stops everybody, so the owner's word does not help either.
	inside := named("red", "2", "allow: { run.vm.cpus: { min: 4 } }\n") + guarded("{ fact: time.minute, above: 1200 }", "red-night", "2", "allow: { run.vm.cpus: { max: 2 } }\n")
	admin := a.admin
	a.admin = a.issuer.Token(t, map[string]any{"role": "owner"})
	a.refused(t, a.documents.call(t, "PUT", placeOfGroup(red)+"?override=sets", a.admin, inside, match...), 409, "policy_conflict")
	a.admin = admin

	// The id of a block is taken like the id of a base.
	etag := a.documents.call(t, "GET", placeOfGroup(blue), a.admin, "").header.Get("ETag")
	details = a.refused(t, a.documents.call(t, "PUT", placeOfGroup(blue), a.admin, named("red-night", "2", ""), "If-Match", etag), 409, "id_taken")
	require.Equal(t, "red-night", details["id"])
}

func TestStream_IsHandedOut(t *testing.T) {
	a := serveAnswers(t)
	red, blue := "grp_01000000000000000000000000", "grp_02000000000000000000000000"
	a.groups(t, red, blue)
	first := []string{"If-None-Match", "*"}
	a.save(t, "/forseti/v1/documents/run/installation", named("all", "1", "")+
		guarded("{ fact: place, is: device }", "all-device", "1", "force: { run: { network: { deny: [a.test] } } }\n"), first...)
	a.save(t, placeOfGroup(red), named("red", "1", "allow: { run.vm.cpus: { max: 8 } }\n")+
		guarded("{ fact: time.minute, above: 1200 }", "red-night", "1", "allow: { run.vm.cpus: { max: 2 } }\n")+
		guarded("{ fact: repo.labels, has: production }", "red-live", "1", "allow: { run.vm.cpus: { max: 4 } }\n"), first...)

	person, token := a.person(t, red)
	got, opened := a.get(t, token, person, red)
	require.Equal(t, 200, got.status, string(got.body))
	var order []string
	for _, l := range opened.Layers {
		order = append(order, l.ID)
		require.Equal(t, digestOf(string(l.Bytes)), l.SHA384)
	}
	require.Equal(t, []string{"all", "all-device", "red", "red-night", "red-live"}, order)
	require.Nil(t, opened.Layers[2].When)
	require.JSONEq(t, `{"all":[{"fact":"time.minute","above":1200}]}`, string(opened.Layers[3].When))
	shown := func(b []byte) string {
		t.Helper()
		var merged struct {
			Limits []struct {
				Key string
				Max float64
			}
		}
		require.NoError(t, json.Unmarshal(b, &merged))
		require.Len(t, merged.Limits, 1)
		return fmt.Sprint(merged.Limits[0].Key, " ", merged.Limits[0].Max)
	}
	require.Equal(t, "run.vm.cpus 8", shown(opened.Merged))
	night, err := time.Parse(time.RFC3339, "2027-01-04T21:00:00Z")
	require.NoError(t, err)
	applying := func(now time.Time, labels []string) (ids []string) {
		for _, l := range envelope.Applying(opened.Layers, envelope.AtCluster, []envelope.Fact{envelope.Clock(now), envelope.Known(envelope.FromForge, "repo.labels", labels)}) {
			ids = append(ids, l.ID)
		}
		return ids
	}
	require.Equal(t, []string{"all", "red", "red-night"}, applying(night, []string{}))
	require.Equal(t, []string{"all", "red", "red-live"}, applying(night.Add(-12*time.Hour), nil))

	// Work that no person starts gets the blocks of the installation too.
	record := a.record(t)
	require.Len(t, record.Layers, 2)
	require.Equal(t, "all-device", record.Layers[1].ID)
	require.JSONEq(t, `{"all":[{"fact":"place","is":"device"}]}`, string(record.Layers[1].When))

	type view struct {
		Layers []struct{ ID, SHA384 string }
		Blocks []struct {
			Source, ID, Why string
			When            json.RawMessage
			Applies         *bool
			Unknown         []string
		}
		Merged json.RawMessage
		From   []struct {
			Key    string
			Layers []string
		}
	}
	look := func(q string) (out view) {
		t.Helper()
		got := a.documents.call(t, "GET", "/forseti/v1/view/run?groups="+red+q, a.admin, "")
		require.Equal(t, 200, got.status, string(got.body))
		require.NoError(t, json.Unmarshal(got.body, &out))
		return out
	}
	v := look("")
	require.Len(t, v.Layers, 2)
	require.Equal(t, opened.Layers[2].SHA384, v.Layers[1].SHA384)
	require.Len(t, v.Blocks, 3)
	require.Equal(t, envelope.GroupSource+red, v.Blocks[1].Source)
	require.Nil(t, v.Blocks[1].Applies)
	require.Equal(t, "run.vm.cpus 8", shown(v.Merged))

	facts := func(text string) string { return "&place=cluster&facts=" + url.QueryEscape(text) }
	v = look(facts(`{"time":"2027-01-04T09:00:00Z","repo.labels":[]}`))
	require.Equal(t, [3]string{"false", "false", "false"}, [3]string{v.Blocks[0].Why, v.Blocks[1].Why, v.Blocks[2].Why})
	require.False(t, *v.Blocks[1].Applies)
	require.Equal(t, "run.vm.cpus 8", shown(v.Merged))
	// A fact that is left out is unknown, so its block applies.
	v = look(facts(`{"time":"2027-01-04T09:00:00Z"}`))
	require.Equal(t, [2]string{"false", "unknown"}, [2]string{v.Blocks[1].Why, v.Blocks[2].Why})
	require.Equal(t, []string{"repo.labels"}, v.Blocks[2].Unknown)
	require.Equal(t, "run.vm.cpus 4", shown(v.Merged))
	require.Equal(t, []string{envelope.GroupSource + red + "#red-live"}, v.From[0].Layers)
	require.Equal(t, "true", look("&place=device").Blocks[0].Why)
	a.refused(t, a.documents.call(t, "GET", "/forseti/v1/view/run?groups="+red+"&facts=%7B%7D", a.admin, ""), 400, "invalid_request")

	// Every block counts as if it applied. The refusal names the one that is the cause.
	admin := a.admin
	a.admin = a.issuer.Token(t, map[string]any{"role": "owner"})
	saved := a.documents.call(t, "PUT", placeOfGroup(blue)+"?override=sets&accept=conflicts", a.admin, named("blue", "1", "allow: { run.vm.cpus: { min: 4 } }\n"), first...)
	require.Equal(t, 200, saved.status, string(saved.body))
	a.admin = admin
	_, both := a.person(t, red, blue)
	details := a.refused(t, a.call(t, "GET", theAnswer, both, ""), 409, "policy_conflict")
	b, err := json.Marshal(details["documents"])
	require.NoError(t, err)
	require.Contains(t, string(b), `"red-night"`)
	require.Contains(t, string(b), `"blue"`)
}
