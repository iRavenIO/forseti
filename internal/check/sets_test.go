package check

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/internal/domain"
)

func TestInSets(t *testing.T) {
	of := func(scope, id, rest string) Document {
		return Document{Scope: scope, ID: id, Version: 1, Actor: "usr_" + id, Policy: document(t, id, "1", rest)}
	}
	limit := func(values string) string { return "allow: { run.vm.cpus: " + values + " }\n" }
	live := []Document{of("grp_a", "a", limit("[1, 2]")), of("grp_b", "b", limit("[2, 3]")), of("grp_c", "c", ""), of(domain.Installation, "all", "")}
	all, other := domain.SeenSet{Groups: []string{"grp_a", "grp_b", "grp_c"}, Count: 7}, domain.SeenSet{Groups: []string{"grp_a", "grp_c"}, Count: 1}
	next := func(scope, id, rest string) Document {
		return Document{Scope: scope, ID: id, Version: 2, Policy: document(t, id, "2", rest)}
	}
	third := next("grp_c", "c", limit("[1, 3]"))

	pairs, err := Conflicts(third, live)
	require.NoError(t, err)
	require.Empty(t, pairs)
	hit, err := InSets(third, live, []domain.SeenSet{all, other})
	require.NoError(t, err)
	require.Len(t, hit, 1)
	require.Equal(t, all.Groups, hit[0].Groups)
	require.EqualValues(t, 7, hit[0].Count)
	require.Equal(t, "allow.run.vm.cpus", hit[0].Key)

	// What others disagree on already is no reason to refuse a document that has no part in it. Its own conflict is.
	live[0], live[1] = of("grp_a", "a", limit("[1]")), of("grp_b", "b", limit("[2]"))
	hit, err = InSets(next("grp_c", "c", "force: { run: { network: { mode: allowlist } } }\n"), live, []domain.SeenSet{all})
	require.NoError(t, err)
	require.Empty(t, hit)
	hit, err = InSets(next("grp_c", "c", "force: { run: { vm: { cpus: 1 } } }\n"), live, []domain.SeenSet{all})
	require.NoError(t, err)
	require.Len(t, hit, 1)

	// A removed group stops nobody, and the installation is in each set.
	live[1].Gone = true
	hit, err = InSets(next(domain.Installation, "all", limit("[2]")), live, []domain.SeenSet{{Groups: []string{"grp_b"}}, other, {}})
	require.NoError(t, err)
	require.Len(t, hit, 1)
	require.Equal(t, other.Groups, hit[0].Groups)

	c, err := Together([]Document{of("grp_b", "b", limit("[2]")), of("grp_a", "a", limit("[1]"))})
	require.NoError(t, err)
	require.Equal(t, "allow.run.vm.cpus grp_a grp_b", c.About())
	require.ElementsMatch(t, []string{"usr_a", "usr_b"}, []string{c.Documents[0].Actor, c.Documents[1].Actor})
}
