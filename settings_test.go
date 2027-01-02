package forseti

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/settings"
)

func TestSettings_AWrongValueIsRefused(t *testing.T) {
	all := Settings().Defs()
	// Declare judges a default by the rule for a value.
	declare := func(d settings.Def, value any) func() {
		d.Default = value
		return func() { settings.Declare("forseti", []settings.Def{d}) }
	}
	numbers := map[string][3]int{
		"forseti.effective.hours":        {1, 720, 72},
		"forseti.effective.wait_seconds": {1, 50, 25},
		"forseti.effective.waiters":      {100, 50000, 5000},
		"forseti.ledger.waiting":         {1000, 1000000, 100000},
		"forseti.documents.max_kib":      {1, 256, 64},
	}
	for name, n := range numbers {
		d, ok := all[name]
		require.True(t, ok, name)
		require.Equal(t, n[2], d.Default, name)
		require.Equal(t, "admin", d.WriteRole, name)
		for _, value := range []any{n[0], n[1]} {
			require.NotPanics(t, declare(d, value), "%s %v", name, value)
		}
		for _, value := range []any{n[0] - 1, n[1] + 1, "1"} {
			require.Panics(t, declare(d, value), "%s %v", name, value)
		}
	}
	own := 0
	for name := range all {
		if strings.HasPrefix(name, "forseti.") {
			own++
		}
	}
	require.Equal(t, len(numbers), own)
}
