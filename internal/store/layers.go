package store

import (
	"context"
	"slices"
	"strings"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Layers reads in one statement the epoch and the seq that state gives, and the live document of the installation and of each
// of the groups: the installation's first, then by the id of the group. So the numbers and the documents are of one moment.
// A document of a group that was removed is there too. It answers false when there is no state.
func (s *Store) Layers(ctx context.Context, state rq.Stmt, kind string, groups []string) (epoch, seq int64, all []domain.Layer, found bool, err error) {
	args := append(slices.Clone(state.Args), kind, domain.Installation)
	for _, group := range groups {
		args = append(args, group)
	}
	// A document whose version is missing comes out without bytes, and never as no document.
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: "SELECT s.epoch, s.seq, d.scope, COALESCE(d.doc_id, ''), COALESCE(d.live_version, 0), " +
		"COALESCE(v.sha384, ''), v.bytes, COALESCE(v.actor, ''), COALESCE(d.gone, 0) FROM (" + state.SQL + ") s LEFT JOIN forseti_document d ON d.kind = ? AND d.scope IN (?" +
		strings.Repeat(", ?", len(groups)) + ") LEFT JOIN forseti_version v ON v.kind = d.kind AND v.scope = d.scope AND v.version = d.live_version " +
		"ORDER BY d.scope <> '" + domain.Installation + "', d.scope", Args: args})
	if err != nil {
		return 0, 0, nil, false, err
	}
	for rows.Next() {
		var l domain.Layer
		var scope *string
		if err := rows.Scan(&epoch, &seq, &scope, &l.ID, &l.Version, &l.SHA384, &l.Bytes, &l.Actor, &l.Gone); err != nil {
			return 0, 0, nil, false, err
		}
		found = true
		if scope != nil {
			l.Scope = *scope
			all = append(all, l)
		}
	}
	return epoch, seq, all, found, nil
}
