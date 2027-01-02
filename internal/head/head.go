// Package head holds what both services of Forseti give the keeper of the signing key in the same way: the tables, the
// kinds, and what stands in the published head of a kind.
package head

import (
	"context"
	"encoding/json"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/forseti/internal/parsed"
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
	read := &parsed.Documents{}
	return keeper.ReaderConfig{
		DB: s.DB, Prefix: Prefix, Cache: c,
		Names: map[string]string{domain.Run: Key(domain.Run)},
		Members: keeper.WithStateMembers(func(ctx context.Context, kind string) (map[string]any, error) {
			return members(ctx, s, read, kind)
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
	// When is the condition of a block. The base has none.
	When json.RawMessage `json:"when,omitempty"`
}

// members gives what Forseti adds to the head of a kind: the base of the installation and its blocks, or null when there
// never was a document. envelope.OpenRecord reads it. A document that cannot be read goes out as it is: no place opens it.
func members(ctx context.Context, s *store.Store, read *parsed.Documents, kind string) (map[string]any, error) {
	v, found, err := s.LiveOf(ctx, kind, domain.Installation)
	if err != nil {
		return nil, err
	}
	if !found {
		return map[string]any{"installation": nil}, nil
	}
	all := []domain.Layer{{Scope: v.Scope, ID: v.ID, Version: v.Version, SHA384: v.SHA384, Bytes: v.Bytes}}
	if pieces, err := read.Split(all); err == nil {
		all = pieces
	}
	out := installation{}
	for _, l := range all {
		out.Layers = append(out.Layers, layer{l.ID, l.Version, l.SHA384, l.Bytes, l.When})
	}
	return map[string]any{"installation": out}, nil
}
