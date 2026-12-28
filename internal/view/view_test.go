package view

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
)

func from(t *testing.T, documents ...string) []Origin {
	t.Helper()
	var layers []policy.Layer
	for i, rest := range documents {
		name := string(rune('a' + i))
		p, err := policy.Read([]byte("schema: 1\nkind: Policy\nid: " + name + "\nversion: 1\n" + rest))
		require.NoError(t, err)
		layers = append(layers, policy.Layer{Source: name, Policy: p})
	}
	merged, err := policy.MergeLayers(layers...)
	require.NoError(t, err)
	out, err := From(layers, merged)
	require.NoError(t, err)
	return out
}

func TestFrom_NamesTheLayersBehindAValue(t *testing.T) {
	for _, one := range []struct {
		documents []string
		want      []Origin
	}{
		{[]string{""}, []Origin{}},
		// The lower number holds.
		{[]string{"force: { run: { vm: { cpus: 4 } } }", "force: { run: { vm: { cpus: 2 } } }"}, []Origin{{"run.vm.cpus", "force", []string{"b"}}}},
		{[]string{"force: { run: { vm: { cpus: 2 } } }", "", "force: { run: { vm: { cpus: 2 } } }"},
			[]Origin{{"run.vm.cpus", "force", []string{"a", "c"}}}},
		{[]string{"defaults: { run: { vm: { cpus: 2 } } }", "defaults: { run: { vm: { cpus: 6 } } }"},
			[]Origin{{"run.vm.cpus", "defaults", []string{"a"}}}},
		// Each has a part in a list that is joined.
		{[]string{"force: { run: { network: { deny: [a.test] } } }", "force: { run: { network: { deny: [b.test, a.test] } } }"},
			[]Origin{{"run.network.deny", "force", []string{"a", "b"}}}},
		{[]string{"allow: { run.vm.cpus: { max: 8 } }", "allow: { run.vm.cpus: { max: 4 } }"}, []Origin{{"run.vm.cpus", "allow", []string{"b"}}}},
		// The limit that holds is made of two.
		{[]string{"allow: { run.vm.cpus: { max: 8 } }", "", "allow: { run.vm.cpus: { min: 2 } }"}, []Origin{{"run.vm.cpus", "allow", []string{"a", "c"}}}},
		// A preset that the limit of another layer forbids is left out, and its layer is not behind the value.
		{[]string{"defaults: { run: { vm: { cpus: 2 } } }", "defaults: { run: { vm: { cpus: 6 } } }", "allow: { run.vm.cpus: { min: 4 } }"},
			[]Origin{{"run.vm.cpus", "defaults", []string{"b"}}, {"run.vm.cpus", "allow", []string{"c"}}}},
		{[]string{"defaults: { run: { network: { tlsPassthrough: [a.test, b.test] } } }", "defaults: { run: { network: { tlsPassthrough: [b.test] } } }",
			"allow: { run.network.tlsPassthrough: [b.test] }"},
			[]Origin{{"run.network.tlsPassthrough", "defaults", []string{"b"}}, {"run.network.tlsPassthrough", "allow", []string{"c"}}}},
		// A profile is behind the keys that it sets.
		{[]string{"force: { run: { profile: strict } }", "force: { run: { network: { mode: open } } }"}, []Origin{
			{"run.profile", "force", []string{"a"}}, {"run.filesystem.mode", "force", []string{"a"}}, {"run.network.mode", "force", []string{"a"}},
			{"run.guest.user", "force", []string{"a"}}, {"run.changes.apply", "force", []string{"a"}}}},
	} {
		require.ElementsMatch(t, one.want, from(t, one.documents...), one.documents)
	}
}
