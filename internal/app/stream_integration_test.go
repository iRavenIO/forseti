//go:build integration

package app

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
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
