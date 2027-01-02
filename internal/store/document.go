package store

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

const (
	described = "SELECT v.kind, v.scope, v.version, v.doc_id, v.sha384, v.size, v.warnings, v.actor, v.at, v.overridden, v.sets_hit, "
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
		to := []any{&v.Kind, &v.Scope, &v.Version, &v.ID, &v.SHA384, &v.Size, &warnings, &v.Actor, &v.At, &v.Overridden, &v.SetsHit, &v.Gone}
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

// stateOf counts the versions of a kind and its documents that are gone. Neither ever becomes less, so the same number means
// that no document was saved and no group was removed.
const stateOf = "(SELECT COUNT(*) FROM forseti_version WHERE kind = ?) + (SELECT COUNT(*) FROM forseti_document WHERE kind = ? AND gone = 1)"

// State is a number that changes with each save and each removed group.
func (s *Store) State(ctx context.Context, kind string) (int64, error) {
	var state int64
	err := s.DB.QueryOne(ctx, rq.Weak, rq.Stmt{SQL: "SELECT " + stateOf, Args: []any{kind, kind}}, &state)
	return state, err
}

// HasEpoch tells whether an epoch ever began in this database.
func (s *Store) HasEpoch(ctx context.Context) (bool, error) {
	var n int64
	err := s.DB.QueryOne(ctx, rq.Weak, rq.Stmt{SQL: "SELECT COUNT(*) FROM forseti_epoch"}, &n)
	return n > 0, err
}

// LiveBytes are the live versions of a kind with their bytes, and a state that is not later than they are.
func (s *Store) LiveBytes(ctx context.Context, kind string) ([]domain.Version, int64, error) {
	state, err := s.State(ctx, kind)
	if err != nil {
		return nil, 0, err
	}
	all, err := s.versions(ctx, true, rq.Stmt{SQL: described + "v.bytes, " + live + " AND d.kind = ? ORDER BY d.scope", Args: []any{s.Tenant, kind}})
	return all, state, err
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

// HighestBelow is what Highest was before the version was saved.
func (s *Store) HighestBelow(ctx context.Context, kind, scope string, version int64) (int64, error) {
	var highest int64
	err := s.DB.QueryOne(ctx, rq.Weak, rq.Stmt{SQL: "SELECT COALESCE(MAX(n), 0) FROM (" +
		"SELECT version AS n FROM forseti_version WHERE kind = ? AND scope = ? " +
		"UNION ALL SELECT floor FROM forseti_document WHERE kind = ? AND scope = ? " +
		"UNION ALL SELECT versions_above FROM forseti_restored) WHERE n < ?", Args: []any{kind, scope, kind, scope, version}}, &highest)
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
		"COALESCE((SELECT floor FROM forseti_document WHERE kind = ? AND scope = ?), 0), " +
		"COALESCE((SELECT MAX(versions_above) FROM forseti_restored), 0))"
	liveOf = "COALESCE((SELECT live_version FROM forseti_document WHERE kind = ? AND scope = ?), 0)"
)

// Save keeps a version, makes it live and runs bump, all of it or nothing. read is the live version that the writer named,
// 0 for none, and state the one in which the save was checked against the other documents. It answers false, and changes nothing,
// when the state is another one, another version is live, the new one is not above all others, the scope is gone or another
// scope has the id. That is also the answer when the store took the same save before, so the
// caller then looks at what is live.
func (s *Store) Save(ctx context.Context, v domain.Version, read, state int64, bump rq.Stmt) (bool, error) {
	warnings, err := json.Marshal(v.Warnings)
	if err != nil {
		return false, err
	}
	k, c := v.Kind, v.Scope
	_, err = s.DB.Exec(ctx,
		// Without a version, when a condition does not hold, the table refuses the row, and so the whole request.
		rq.Stmt{SQL: "INSERT INTO forseti_version (tenant_id, kind, scope, version, doc_id, sha384, size, bytes, warnings, actor, at, overridden, sets_hit) " +
			"VALUES (?, ?, ?, (SELECT CASE WHEN " + stateOf + " = ? AND " + liveOf + " = ? AND ? > " + highestOf +
			" AND NOT EXISTS (SELECT 1 FROM forseti_document WHERE kind = ? AND (scope = ? AND gone = 1 OR scope <> ? AND doc_id = ?)) THEN ? END), " +
			"?, ?, ?, ?, ?, ?, ?, ?, ?)",
			Args: []any{s.Tenant, k, c, k, k, state, k, c, read, v.Version, k, c, k, c, k, c, c, v.ID, v.Version,
				v.ID, v.SHA384, int64(len(v.Bytes)), v.Bytes, string(warnings), v.Actor, s.Clock.Now().UnixMilli(), v.Overridden, v.SetsHit}},
		rq.Stmt{SQL: "INSERT INTO forseti_document (tenant_id, kind, scope, doc_id, live_version) VALUES (?, ?, ?, ?, ?) " +
			"ON CONFLICT (kind, scope) DO UPDATE SET doc_id = excluded.doc_id, live_version = excluded.live_version",
			Args: []any{s.Tenant, k, c, v.ID, v.Version}},
		bump)
	if rq.IsConstraint(err) {
		return false, nil
	}
	return err == nil, err
}
