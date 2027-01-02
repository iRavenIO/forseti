package check

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
	"github.com/iRavenIO/forseti/internal/domain"
)

func document(t *testing.T, id, version, rest string) *policy.Policy {
	t.Helper()
	p, err := policy.Read([]byte("schema: 1\nkind: Policy\nid: " + id + "\nversion: " + version + "\n" + rest))
	require.NoError(t, err)
	return p
}

func changes(t *testing.T, was, is string) []Change {
	t.Helper()
	out, err := Changes(document(t, "red", "1", was), document(t, "red", "2", is))
	require.NoError(t, err)
	return out
}

func TestChanges_ByTheOrderOfTheKey(t *testing.T) {
	for _, one := range []struct{ part, key, was, is, want string }{
		{Force, "run.vm.cpus", "force: { run: { vm: { cpus: 4 } } }", "force: { run: { vm: { cpus: 8 } } }", Looser},
		{Force, "run.vm.memory", "force: { run: { vm: { memory: 512 MB } } }", "force: { run: { vm: { memory: 8 GB } } }", Looser},
		// Here the higher number is the stricter one.
		{Force, "vm.freeSpacePauseGB", "force: { vm: { freeSpacePauseGB: 10 } }", "force: { vm: { freeSpacePauseGB: 20 } }", Stricter},
		{Defaults, "run.vm.cpus", "defaults: { run: { vm: { cpus: 4 } } }", "defaults: { run: { vm: { cpus: 8 } } }", Looser},
		{Force, "run.network.mode", "force: { run: { network: { mode: allowlist } } }", "force: { run: { network: { mode: open } } }", Looser},
		{Force, "run.network.deny", "force: { run: { network: { deny: [a.test] } } }", "force: { run: { network: { deny: [b.test, a.test] } } }", Stricter},
		{Force, "run.network.deny", "force: { run: { network: { deny: [a.test] } } }", "force: { run: { network: { deny: [b.test] } } }", Changed},
		{Force, "run.agent.model", "force: { run: { agent: { model: one } } }", "force: { run: { agent: { model: two } } }", Changed},
		{Allow, "run.vm.cpus", "allow: { run.vm.cpus: { max: 4 } }", "allow: { run.vm.cpus: { max: 8 } }", Looser},
		{Allow, "run.vm.cpus", "allow: { run.vm.cpus: { max: 4 } }", "allow: { run.vm.cpus: { min: 2, max: 8 } }", Changed},
		{Allow, "run.vm.cpus", "allow: { run.vm.cpus: [2, 4] }", "allow: { run.vm.cpus: { max: 8 } }", Looser},
		{Allow, "run.network.mode", "allow: { run.network.mode: [allowlist] }", "allow: { run.network.mode: [open, allowlist] }", Looser},
		// They allow the same, and another value stands in for a refused one.
		{Allow, "run.vm.cpus", "allow: { run.vm.cpus: [2, 4] }", "allow: { run.vm.cpus: [4, 2] }", Changed},
	} {
		require.Equal(t, []Change{{one.key, one.part, one.want}}, changes(t, one.was, one.is), one.is)
		back := map[string]string{Looser: Stricter, Stricter: Looser, Changed: Changed}[one.want]
		require.Equal(t, []Change{{one.key, one.part, back}}, changes(t, one.is, one.was), one.was)
		require.Empty(t, changes(t, one.was, one.was))
	}
}

func TestChanges_NewAndGone(t *testing.T) {
	const all = "force: { run: { network: { mode: allowlist }, env: { A: x, B_C: y } } }\ndefaults: { run: { vm: { cpus: 2 } } }\nallow: { run.vm.cpus: { max: 4 } }"
	each := func(change string) []Change {
		return []Change{{"run.network.mode", Force, change}, {"run.env.A", Force, change}, {"run.env.B_C", Force, change},
			{"run.vm.cpus", Defaults, change}, {"run.vm.cpus", Allow, change}}
	}
	require.ElementsMatch(t, each(Gone), changes(t, all, ""))
	first, err := Changes(nil, document(t, "red", "1", all))
	require.NoError(t, err)
	require.ElementsMatch(t, each(New), first)
	// A key that moves from force to a limit is told in both parts.
	require.ElementsMatch(t, []Change{{"run.vm.cpus", Force, Gone}, {"run.vm.cpus", Allow, New}},
		changes(t, "force: { run: { vm: { cpus: 2 } } }", "allow: { run.vm.cpus: { max: 64 } }"))
}

// A profile stands for other keys, so a change of it is told as the change of those too.
func TestChanges_AProfileCountsWithItsKeys(t *testing.T) {
	for _, id := range []string{"red", "nothing"} {
		got, err := Changes(document(t, id, "1", "force: { run: { profile: strict } }"), document(t, id, "2", "force: { run: { profile: open-network } }"))
		require.NoError(t, err)
		require.Contains(t, got, Change{"run.profile", Force, Looser})
		require.Contains(t, got, Change{"run.network.mode", Force, Looser})
		require.Len(t, got, 2)
	}
}

// Every key that the library's own cases write is found, and by its own row.
func TestPartsOf_TheVectorsOfTheLibrary(t *testing.T) {
	b, err := os.ReadFile("../documents/testdata/documents.json")
	require.NoError(t, err)
	var file struct {
		Cases []struct {
			Name, Text string
			Base64     *string
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(b, &file))
	seen := 0
	for _, c := range file.Cases {
		p, err := policy.Read([]byte(c.Text))
		if c.Base64 != nil || err != nil {
			continue
		}
		parts := PartsOf(p)
		for _, s := range append(parts.Force, parts.Defaults...) {
			seen++
			require.NotEmpty(t, s.Row.Path, "%s: %s has no row", c.Name, s.Key)
		}
		// What does not change is not told, and a withdrawal takes everything away.
		same, err := Changes(p, p)
		require.NoError(t, err, c.Name)
		require.Empty(t, same, c.Name)
		gone, err := Changes(p, document(t, "other-one", "1", ""))
		require.NoError(t, err, c.Name)
		require.GreaterOrEqual(t, len(gone), len(parts.Force)+len(parts.Defaults)+len(parts.Limits), c.Name)
		for _, g := range gone {
			require.Equal(t, Gone, g.Change, c.Name)
		}
	}
	require.Greater(t, seen, 25)
}

func TestConflicts(t *testing.T) {
	low, high := "allow: { run.vm.cpus: { max: 2 } }", "force: { run: { vm: { cpus: 4 } } }"
	mine := document(t, "mine", "3", high)
	of := func(scope string, p *policy.Policy) Document {
		return Document{Scope: scope, ID: p.ID(), Version: p.Version(), Policy: p}
	}
	// A document that is gone need not be read.
	live := []Document{
		of("grp_b", document(t, "mine", "2", low)),
		{Scope: "grp_c", ID: "gone", Version: 1, Gone: true},
		of("grp_d", document(t, "agrees", "1", "allow: { run.vm.cpus: { max: 8 } }")),
		of("grp_a", document(t, "team-a", "7", low)),
		of(domain.Installation, document(t, "acme", "9", low)),
	}
	// Its own live version, a removed group and one that agrees are no conflict.
	got, err := Conflicts(of("grp_b", mine), live)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, Other{"grp_a", "team-a", 7}, got[0].With)
	require.Equal(t, Other{domain.Installation, "acme", 9}, got[1].With)
	require.Equal(t, "run.vm.cpus", got[0].Key)
	require.NotEmpty(t, got[0].Reason)

	_, _, taken := SameID(of("grp_b", mine), live)
	require.False(t, taken)
	other, id, taken := SameID(of("grp_e", mine), live)
	require.True(t, taken)
	require.Equal(t, [2]string{"grp_b", "mine"}, [2]string{other.Scope, id})
	other, _, taken = SameID(of("grp_e", document(t, "gone", "2", "")), live)
	require.True(t, taken)
	require.Equal(t, "grp_c", other.Scope)

	for _, one := range []struct {
		docs []Document
		want bool
	}{
		{live, false},
		{append(live, of("grp_e", document(t, "five", "1", high))), true},
		{append(live, Document{Scope: "grp_e", ID: "five", Version: 1, Gone: true}), false},
		{nil, false},
	} {
		found, err := InPairs(one.docs)
		require.NoError(t, err)
		require.Equal(t, one.want, len(found) != 0)
	}
}
