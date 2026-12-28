package store

import (
	"context"

	"github.com/iRavenIO/odin/pkg/rq"
)

// Restored is what Forseti writes together with an epoch that begins after a restore. No document, whether the database
// still has it or not, gets a version again that is not above versionsAbove.
func (s *Store) Restored(request string, versionsAbove, epochAbove int64) []rq.Stmt {
	return []rq.Stmt{
		{SQL: "UPDATE forseti_document SET floor = MAX(floor, ?, COALESCE((SELECT MAX(v.version) FROM forseti_version v " +
			"WHERE v.kind = forseti_document.kind AND v.scope = forseti_document.scope), 0)) WHERE tenant_id = ?",
			Args: []any{versionsAbove, s.Tenant}},
		{SQL: "INSERT INTO forseti_restored (request, versions_above, epoch_above, tenant_id) VALUES (?, ?, ?, ?)",
			Args: []any{request, versionsAbove, epochAbove, s.Tenant}},
	}
}

// AskedFor tells whether the request that began an epoch after a restore named these two numbers.
func (s *Store) AskedFor(ctx context.Context, request string, versionsAbove, epochAbove int64) (bool, error) {
	var rows int
	err := s.DB.QueryOne(ctx, rq.Weak, rq.Stmt{SQL: "SELECT COUNT(*) FROM forseti_restored WHERE request = ? AND versions_above = ? AND epoch_above = ?",
		Args: []any{request, versionsAbove, epochAbove}}, &rows)
	return rows == 1, err
}
