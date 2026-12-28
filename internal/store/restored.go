package store

import (
	"context"

	"github.com/iRavenIO/forseti/internal/alerts"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Restored is what Forseti writes together with an epoch that begins after a restore. No document, whether the database
// still has it or not, gets a version again that is not above versionsAbove. at is the time in milliseconds.
//
// What the database says about the alerts is old too. The conflict is cleared, and the pass raises it again if there is one. The
// changes by a key that are not in the backup are not known, so that alert ends when the last of them has to be over.
func (s *Store) Restored(request string, versionsAbove, epochAbove, at int64) []rq.Stmt {
	return []rq.Stmt{
		{SQL: "UPDATE forseti_document SET floor = MAX(floor, ?, COALESCE((SELECT MAX(v.version) FROM forseti_version v " +
			"WHERE v.kind = forseti_document.kind AND v.scope = forseti_document.scope), 0)) WHERE tenant_id = ?",
			Args: []any{versionsAbove, s.Tenant}},
		{SQL: "INSERT INTO forseti_restored (request, versions_above, epoch_above, tenant_id) VALUES (?, ?, ?, ?)",
			Args: []any{request, versionsAbove, epochAbove, s.Tenant}},
		{SQL: "INSERT INTO forseti_alert (key, about, data, step, seen, tenant_id) VALUES (?, '', '{}', 'clear', 0, ?) " +
			"ON CONFLICT (key, about) DO UPDATE SET step = 'clear', asked_at = 0, seen = 0", Args: []any{alerts.Conflict, s.Tenant}},
		{SQL: "INSERT INTO forseti_alert (key, about, data, step, ends_at, tenant_id) VALUES (?, ?, '{}', 'raised', ?, ?) ON CONFLICT (key, about) DO NOTHING",
			Args: []any{alerts.ChangedByKey, "restored " + request, at + alerts.ChangedFor.Milliseconds(), s.Tenant}},
	}
}

// AskedFor tells whether the request that began an epoch after a restore named these two numbers.
func (s *Store) AskedFor(ctx context.Context, request string, versionsAbove, epochAbove int64) (bool, error) {
	var rows int
	err := s.DB.QueryOne(ctx, rq.Weak, rq.Stmt{SQL: "SELECT COUNT(*) FROM forseti_restored WHERE request = ? AND versions_above = ? AND epoch_above = ?",
		Args: []any{request, versionsAbove, epochAbove}}, &rows)
	return rows == 1, err
}
