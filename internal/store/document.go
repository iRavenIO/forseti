package store

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

const (
	described = "SELECT v.kind, v.scope, v.version, v.doc_id, v.sha384, v.size, v.warnings, v.actor, v.at, "
	live      = "d.gone FROM forseti_document d JOIN forseti_version v ON v.kind = d.kind AND v.scope = d.scope AND v.version = d.live_version WHERE d.tenant_id = ?"
	each      = "0 FROM forseti_version v WHERE v.tenant_id = ?"
)

func (s *Store) versions(ctx context.Context, withBytes bool, q rq.Stmt) ([]domain.Version, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, q)
	if err != nil {
		return nil, err
	}
	var out []domain.Version
	for rows.Next() {
		var v domain.Version
		var warnings string
		to := []any{&v.Kind, &v.Scope, &v.Version, &v.ID, &v.SHA384, &v.Size, &warnings, &v.Actor, &v.At, &v.Gone}
		if withBytes {
			to = slices.Insert(to, len(to)-1, any(&v.Bytes))
		}
		if err := rows.Scan(to...); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(warnings), &v.Warnings); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Store) one(ctx context.Context, q rq.Stmt) (domain.Version, bool, error) {
	all, err := s.versions(ctx, true, q)
	if err != nil || len(all) == 0 {
		return domain.Version{}, false, err
	}
	return all[0], true, nil
}

// Live are the live versions of a kind, without their bytes.
func (s *Store) Live(ctx context.Context, kind string) ([]domain.Version, error) {
	return s.versions(ctx, false, rq.Stmt{SQL: described + live + " AND d.kind = ? ORDER BY d.scope", Args: []any{s.Tenant, kind}})
}

// LiveOf is the live version of one document, and whether there is a document.
func (s *Store) LiveOf(ctx context.Context, kind, scope string) (domain.Version, bool, error) {
	return s.one(ctx, rq.Stmt{SQL: described + "v.bytes, " + live + " AND d.kind = ? AND d.scope = ?", Args: []any{s.Tenant, kind, scope}})
}

// Versions are all versions of one document, the newest first, without their bytes.
func (s *Store) Versions(ctx context.Context, kind, scope string) ([]domain.Version, error) {
	return s.versions(ctx, false, rq.Stmt{SQL: described + each + " AND v.kind = ? AND v.scope = ? ORDER BY v.version DESC",
		Args: []any{s.Tenant, kind, scope}})
}

// VersionOf is one version of one document, and whether there is one.
func (s *Store) VersionOf(ctx context.Context, kind, scope string, version int64) (domain.Version, bool, error) {
	return s.one(ctx, rq.Stmt{SQL: described + "v.bytes, " + each + " AND v.kind = ? AND v.scope = ? AND v.version = ?",
		Args: []any{s.Tenant, kind, scope, version}})
}

// Highest is the version that a new one of the document must be above.
func (s *Store) Highest(ctx context.Context, kind, scope string) (int64, error) {
	var highest int64
	err := s.DB.QueryOne(ctx, rq.Weak, rq.Stmt{SQL: "SELECT " + highestOf, Args: []any{kind, scope, kind, scope}}, &highest)
	return highest, err
}

// Holder is the scope whose live document has this id, or empty.
func (s *Store) Holder(ctx context.Context, kind, id string) (string, error) {
	var scope string
	err := s.DB.QueryOne(ctx, rq.Weak, rq.Stmt{SQL: "SELECT COALESCE((SELECT scope FROM forseti_document WHERE kind = ? AND doc_id = ?), '')",
		Args: []any{kind, id}}, &scope)
	return scope, err
}

// Groups are the groups with a document that is not marked gone.
func (s *Store) Groups(ctx context.Context) ([]string, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: "SELECT DISTINCT scope FROM forseti_document WHERE tenant_id = ? AND gone = 0 AND scope <> ?",
		Args: []any{s.Tenant, domain.Installation}})
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		var group string
		if err := rows.Scan(&group); err != nil {
			return nil, err
		}
		out = append(out, group)
	}
	return out, nil
}

// MarkGone marks every document of a group, and tells whether one was not marked before. No statement takes a mark back.
func (s *Store) MarkGone(ctx context.Context, group string) (bool, error) {
	done, err := s.DB.Exec(ctx, rq.Stmt{SQL: "UPDATE forseti_document SET gone = 1 WHERE tenant_id = ? AND scope = ? AND scope <> ? AND gone = 0",
		Args: []any{s.Tenant, group, domain.Installation}})
	return err == nil && done[0].RowsAffected != 0, err
}

const (
	highestOf = "MAX(COALESCE((SELECT MAX(version) FROM forseti_version WHERE kind = ? AND scope = ?), 0), " +
		"COALESCE((SELECT floor FROM forseti_document WHERE kind = ? AND scope = ?), 0))"
	liveOf = "COALESCE((SELECT live_version FROM forseti_document WHERE kind = ? AND scope = ?), 0)"
)

// Save keeps a version and makes it live, both or neither. read is the live version that the writer named, 0 for none.
// It answers false, and changes nothing, when another version is live, the new one is not above all others, the scope is
// gone or another scope has the id. That is also the answer when the store took the same save before, so the caller then
// looks at what is live.
func (s *Store) Save(ctx context.Context, v domain.Version, read int64) (bool, error) {
	warnings, err := json.Marshal(v.Warnings)
	if err != nil {
		return false, err
	}
	k, c := v.Kind, v.Scope
	done, err := s.DB.Exec(ctx,
		rq.Stmt{SQL: "INSERT INTO forseti_version (tenant_id, kind, scope, version, doc_id, sha384, size, bytes, warnings, actor, at) " +
			"SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE " + liveOf + " = ? AND ? > " + highestOf +
			" AND NOT EXISTS (SELECT 1 FROM forseti_document WHERE kind = ? AND (scope = ? AND gone = 1 OR scope <> ? AND doc_id = ?))",
			Args: []any{s.Tenant, k, c, v.Version, v.ID, v.SHA384, int64(len(v.Bytes)), v.Bytes, string(warnings), v.Actor,
				s.Clock.Now().UnixMilli(), k, c, read, v.Version, k, c, k, c, k, c, c, v.ID}},
		// The version above exists only if the statement before has just written it: a kept version is never above the live one.
		rq.Stmt{SQL: "INSERT INTO forseti_document (tenant_id, kind, scope, doc_id, live_version) SELECT ?, ?, ?, ?, ? WHERE " + liveOf +
			" = ? AND EXISTS (SELECT 1 FROM forseti_version WHERE kind = ? AND scope = ? AND version = ? AND version > ?) " +
			"ON CONFLICT (kind, scope) DO UPDATE SET doc_id = excluded.doc_id, live_version = excluded.live_version",
			Args: []any{s.Tenant, k, c, v.ID, v.Version, k, c, read, k, c, v.Version, read}})
	if err != nil {
		return false, err
	}
	return done[0].RowsAffected != 0, nil
}
