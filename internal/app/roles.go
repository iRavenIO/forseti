package app

import (
	"slices"

	"github.com/iRavenIO/odin/pkg/authz"
)

func init() {
	for role, permissions := range rolePermissions() {
		authz.RegisterRole(role, permissions...)
	}
}

// rolePermissions says what each role may do.
func rolePermissions() map[string][]string {
	reader := []string{"forseti.documents.read"}
	admin := append(slices.Clone(reader), "forseti.documents.write", "forseti.effective.view")
	owner := append(slices.Clone(admin), "forseti.epoch.start", "forseti.documents.override")
	return map[string][]string{"reader": reader, "developer": reader, "admin": admin, "owner": owner}
}
