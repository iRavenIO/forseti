package app

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/authz"
)

// What each role may do: owner, admin, developer, reader.
func TestRoles(t *testing.T) {
	table := map[string][4]bool{
		"forseti.documents.read":     {true, true, true, true},
		"forseti.documents.write":    {true, true, false, false},
		"forseti.effective.view":     {true, true, false, false},
		"forseti.epoch.start":        {true, false, false, false},
		"forseti.documents.override": {true, false, false, false},
	}
	for permission, holds := range table {
		for i, role := range []string{"owner", "admin", "developer", "reader"} {
			require.Equal(t, holds[i], authz.RoleHolds(role, permission), "%s %s", role, permission)
		}
		require.False(t, authz.RoleHolds("", permission), permission)
	}
	for role, permissions := range rolePermissions() {
		for _, permission := range permissions {
			require.Contains(t, table, permission, role)
		}
	}
}
