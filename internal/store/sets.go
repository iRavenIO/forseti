package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

// SawSet notes a set of groups, which are sorted, with the fetches since it was noted last. A new day begins a new count.
func (s *Store) SawSet(ctx context.Context, kind string, groups []string, count int64) error {
	sum := sha256.Sum256([]byte(strings.Join(groups, "\n")))
	list, err := json.Marshal(append([]string{}, groups...))
	if err != nil {
		return err
	}
	const day = int64(24 * time.Hour / time.Millisecond)
	now := s.Clock.Now().UnixMilli()
	_, err = s.DB.Exec(ctx, rq.Stmt{SQL: `INSERT INTO forseti_seen_set (kind, set_hash, "groups", first_seen, last_seen, count_day, tenant_id) ` +
		"VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (kind, set_hash) DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen), " +
		"count_day = CASE WHEN last_seen / ? >= excluded.last_seen / ? THEN count_day ELSE 0 END + excluded.count_day",
		Args: []any{kind, hex.EncodeToString(sum[:]), string(list), now, now, count, s.Tenant, day, day}})
	return err
}

// SeenSets gives the sets that hold a scope, the one seen last first, and how many more there are than most. Every set holds
// the installation.
func (s *Store) SeenSets(ctx context.Context, kind, scope string, most int) (all []domain.SeenSet, left int, err error) {
	where, args := " FROM forseti_seen_set WHERE tenant_id = ? AND kind = ?", []any{s.Tenant, kind}
	if scope != domain.Installation {
		where, args = where+` AND EXISTS (SELECT 1 FROM json_each("groups") WHERE value = ?)`, append(args, scope)
	}
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: `SELECT "groups", count_day, COUNT(*) OVER ()` + where + " ORDER BY last_seen DESC, set_hash LIMIT ?",
		Args: append(args, most)})
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var one domain.SeenSet
		var list string
		if err := rows.Scan(&list, &one.Count, &left); err != nil {
			return nil, 0, err
		}
		if err := json.Unmarshal([]byte(list), &one.Groups); err != nil {
			return nil, 0, err
		}
		all = append(all, one)
	}
	return all, left - len(all), nil
}

// EndSets removes the sets that nobody had since a time, in milliseconds.
func (s *Store) EndSets(ctx context.Context, before int64) error {
	var old int
	if err := s.DB.QueryOne(ctx, rq.Weak, rq.Stmt{SQL: "SELECT COUNT(*) FROM forseti_seen_set WHERE tenant_id = ? AND last_seen < ?",
		Args: []any{s.Tenant, before}}, &old); err != nil || old == 0 {
		return err
	}
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: "DELETE FROM forseti_seen_set WHERE tenant_id = ? AND last_seen < ?", Args: []any{s.Tenant, before}})
	return err
}
