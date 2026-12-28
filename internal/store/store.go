// Package store holds every statement that Forseti sends to rqlite.
package store

import (
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Store is the database of one installation.
type Store struct {
	DB     *rq.DB
	Tenant string
	Clock  clock.Clock
}
