// Package head holds what both services of Forseti give the keeper of the signing key in the same way: the tables, the
// kinds, and what stands in the published head of a kind.
package head

import (
	"context"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/store"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

// Prefix begins the names of the keeper's tables.
const Prefix = "forseti_"

// Key is where the head of a kind stands in the cache.
func Key(kind string) string { return cache.Key("forseti", "live", kind) }

// Config is the part of the keeper's configuration that is the same in every service. onBehind is told when the database is
// found behind what was published, and when that ends.
func Config(s *store.Store, c cache.Client, onBehind func(ctx context.Context, behind bool)) keeper.ReaderConfig {
	return keeper.ReaderConfig{
		DB: s.DB, Prefix: Prefix, Cache: c,
		Names: map[string]string{domain.Run: Key(domain.Run)},
		Members: keeper.WithMembers(func(ctx context.Context, kind string) (map[string]any, error) {
			return members(ctx, s, kind)
		}, "installation"),
		OnBehind: onBehind,
	}
}

type installation struct {
	Layers []layer `json:"layers"`
}

type layer struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
	SHA384  string `json:"sha384"`
	Bytes   []byte `json:"bytes"`
}

// members gives what Forseti adds to the head of a kind: the documents of the installation, or null when there never was
// one. envelope.OpenRecord reads it.
func members(ctx context.Context, s *store.Store, kind string) (map[string]any, error) {
	v, found, err := s.LiveOf(ctx, kind, domain.Installation)
	if err != nil {
		return nil, err
	}
	if !found {
		return map[string]any{"installation": nil}, nil
	}
	return map[string]any{"installation": installation{[]layer{{v.ID, v.Version, v.SHA384, v.Bytes}}}}, nil
}
