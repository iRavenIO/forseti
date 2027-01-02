// Package forseti holds what the product declares at its root: its settings and its migrations.
package forseti

import (
	"embed"

	"github.com/iRavenIO/odin/pkg/settings"
	"github.com/iRavenIO/vor/tell"
)

// Migrations is here because an embedded folder must lie below the file that embeds it.
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MostHours is the most that forseti.effective.hours can be: no signed answer lives longer.
const MostHours = 720

// Settings declares the settings of Forseti.
func Settings() *settings.Set {
	number := func(name string, def int, low, high float64) settings.Def {
		return settings.Def{Name: name, Type: "number", Default: def, Min: &low, Max: &high, WriteRole: "admin"}
	}
	return settings.Declare("forseti", []settings.Def{
		number("forseti.effective.hours", 72, 1, MostHours),
		number("forseti.effective.wait_seconds", 25, 1, 50),
		number("forseti.effective.waiters", 5000, 100, 50000),
		number("forseti.documents.max_kib", 64, 1, 256),
		number("forseti.ledger.waiting", tell.Most, 1000, 1000000),
	})
}
