// Package head holds what both services of Forseti give the keeper of the signing key in the same way: the tables, the
// kinds, and what stands in the published head of a kind.
package head

import (
	"context"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

// Prefix begins the names of the keeper's tables.
const Prefix = "forseti_"

// Config is the part of the keeper's configuration that is the same in every service.
func Config(db *rq.DB, c cache.Client) keeper.ReaderConfig {
	return keeper.ReaderConfig{
		DB: db, Prefix: Prefix, Cache: c,
		Names:    map[string]string{domain.Run: cache.Key("forseti", "live", domain.Run)},
		Members:  keeper.WithMembers(members, "installation"),
		OnBehind: onBehind,
	}
}

// members gives what Forseti adds to the head of a kind. No document is published yet.
func members(context.Context, string) (map[string]any, error) {
	return map[string]any{"installation": nil}, nil
}

func onBehind(ctx context.Context, behind bool) {
	if behind {
		logx.Event(ctx, "store.behind")
		return
	}
	logx.Event(ctx, "store.behind_ended")
}
