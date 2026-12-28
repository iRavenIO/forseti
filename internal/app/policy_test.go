package app

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/aviary/go/policy"
)

// Documents are read and merged by the library of Aviary alone, at the version that go.mod names.
func TestPolicyLibrary_TheStricterLimitHolds(t *testing.T) {
	read := func(text string) *policy.Policy {
		p, err := policy.Read([]byte(text))
		require.NoError(t, err)
		return p
	}
	wide := read("schema: 1\nkind: Policy\nid: acme\nversion: 7\nallow:\n  run.vm.cpus: { max: 8 }\n")
	narrow := read("schema: 1\nkind: Policy\nid: acme-team\nversion: 1\nallow:\n  run.vm.cpus: { max: 4 }\n")
	merged, err := policy.MergeLayers(policy.Layer{Source: "installation", Policy: wide}, policy.Layer{Source: "group", Policy: narrow})
	require.NoError(t, err)
	require.Len(t, merged.Limits(), 1)
	_, most, ok := merged.Limits()[0].Range()
	require.True(t, ok)
	require.EqualValues(t, 4, *most)

	_, err = policy.Read([]byte("schema: 1\nkind: Policy\nid: acme\nversion: 7\nforce:\n  run: { no_such_key: 1 }\n"))
	require.Error(t, err)
}
