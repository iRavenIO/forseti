package documents

import (
	"context"
	"errors"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/signed/keeper"
)

// Changed is the message that tells of a saved document.
const Changed = "odin.forseti.document.changed"

// Heads is what the package needs of the reader of the keeper.
type Heads interface {
	Bump(kind string) (rq.Stmt, error)
	WriteHead(ctx context.Context, kind string) error
	// Behind compares the database with the record, and tells whether it holds less than what was published.
	Behind(ctx context.Context) (bool, error)
}

// keep saves a version, writes the record and tells of it.
func (s *Service) keep(ctx context.Context, heads Heads, v domain.Version, from int64, accept []string) (domain.Version, error) {
	bump, err := heads.Bump(v.Kind)
	if err != nil {
		return v, err
	}
	now, used, err := s.save(ctx, v, from, accept, bump)
	if err != nil {
		return v, err
	}
	return now, s.publish(ctx, heads, now, used)
}

// publish writes the record of the kind, and then tells of the version. It is safe to repeat: a save that is sent again
// makes good what failed here.
func (s *Service) publish(ctx context.Context, heads Heads, v domain.Version, used []string) error {
	err := heads.WriteHead(ctx, v.Kind)
	switch {
	case errors.Is(err, keeper.ErrBehind):
		return errs.New("policy_behind")
	case errors.Is(err, keeper.ErrNoEpoch):
		// There is no signing key yet, so no record. The first one that is written holds this version.
	case err != nil:
		return err
	}
	data := map[string]any{"kind": v.Kind, "scope": v.Scope, "id": v.ID, "version": v.Version, "sha384": v.SHA384, "by": v.Actor}
	if len(used) != 0 {
		data["accepted"] = used
	}
	return s.Queue.Publish(ctx, Changed, queue.Actor{Kind: credential.User, ID: v.Actor}, data)
}
