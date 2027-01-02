package check

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConflicts_ADocumentWithItself(t *testing.T) {
	of := map[string][]string{
		"run.filesystem.mode": {"isolated", "direct"}, "run.network.mode": {"blocked", "allowlist", "open"},
		"run.guest.user": {"agent"}, "run.changes.apply": {"manual"},
	}
	refused, saved := 0, 0
	for _, profile := range []string{"strict", "open-network", "direct"} {
		force := "force: { run: { profile: " + profile + " } }\n"
		meant, err := Meant(document(t, "acme", "1", force))
		require.NoError(t, err)
		for key, values := range of {
			set, forced := SettingOf(meant.Force, key)
			for _, value := range values {
				next := stream(t, "installation", "acme", force+"allow: { "+key+": ["+value+"] }", "")
				got, err := Conflicts(next, nil)
				require.NoError(t, err)
				if text, _ := set.Value.Text(); !forced || text == value {
					require.Empty(t, got, "%s %s %s", profile, key, value)
					saved++
					continue
				}
				require.Len(t, got, 1, "%s %s %s", profile, key, value)
				require.Equal(t, "allow."+key, got[0].Key)
				require.Equal(t, Other{"installation", "acme", 1}, got[0].With)
				refused++
			}
		}
	}
	require.Positive(t, refused)
	require.Positive(t, saved)

	// The profile of the base and the limit of a block.
	got, err := Conflicts(stream(t, "grp_a", "red", "force: { run: { profile: strict } }", "allow: { run.network.mode: [blocked] }"), nil)
	require.NoError(t, err)
	require.True(t, slices.ContainsFunc(got, func(c Conflict) bool { return c.Block == "red-block" }), "%v", got)

	// A block may hold no profile at all. The check does not rest on that.
	next := stream(t, "grp_a", "red", "", "force: { run: { profile: strict } }\nallow: { run.network.mode: [blocked] }")
	got, err = Conflicts(next, nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "red-block", got[0].Block)

	// The live version of its own scope and the broken one of another do not stand in the way.
	broken := Document{Scope: "grp_b", ID: "broken", Version: 1, Policy: document(t, "broken", "1", "force: { run: { profile: strict } }\nallow: { run.network.mode: [blocked] }")}
	got, err = Conflicts(Document{Scope: "grp_b", ID: "broken", Version: 2, Policy: document(t, "broken", "2", "")}, []Document{broken})
	require.NoError(t, err)
	require.Empty(t, got)
}
