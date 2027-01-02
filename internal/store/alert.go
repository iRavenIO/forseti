package store

import (
	"context"
	"encoding/json"

	"github.com/iRavenIO/forseti/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

// NoteConflict keeps the alert for a conflict that was found in a state of the documents. One that is open stays as it is, but
// with anew it is raised again with the new data. A clear that waits is taken back.
func (s *Store) NoteConflict(ctx context.Context, key, about, data string, seen int64, anew bool) error {
	_, err := s.DB.Exec(ctx,
		// A copy may be telling of the clear right now. Then the raise waits as long as that can take, so that it comes last.
		rq.Stmt{SQL: "INSERT INTO forseti_alert (key, about, data, step, seen, asked_at, tenant_id) VALUES (?, ?, ?, 'raise', ?, " +
			"COALESCE((SELECT MAX(asked_at) FROM forseti_alert WHERE key = ? AND step = 'clear'), 0), ?) " +
			"ON CONFLICT (key, about) DO UPDATE SET seen = MAX(seen, excluded.seen), data = CASE WHEN ? THEN excluded.data ELSE data END, " +
			"step = CASE WHEN ? OR step = 'clear' THEN 'raise' ELSE step END",
			Args: []any{key, about, data, seen, key, s.Tenant, anew, anew}},
		rq.Stmt{SQL: "DELETE FROM forseti_alert WHERE key = ? AND step = 'clear'", Args: []any{key}})
	return err
}

// EndConflicts ends what was found in an earlier state of the documents than this one and is not in still. In the same state
// nothing can have ended it, and a later one was not looked at. The alert is cleared with the last one.
func (s *Store) EndConflicts(ctx context.Context, key string, state int64, still []string) error {
	list, err := json.Marshal(append([]string{}, still...))
	if err != nil {
		return err
	}
	const ended = " WHERE key = ? AND step <> 'clear' AND seen < ? AND about NOT IN (SELECT value FROM json_each(?))"
	_, err = s.DB.Exec(ctx,
		rq.Stmt{SQL: "DELETE FROM forseti_alert" + ended + " AND about <> (SELECT MAX(about) FROM forseti_alert WHERE key = ? AND step <> 'clear')",
			Args: []any{key, state, string(list), key}},
		// If one is left that has ended, it has the highest name.
		rq.Stmt{SQL: "DELETE FROM forseti_alert" + ended + " AND (SELECT COUNT(*) FROM forseti_alert WHERE key = ? AND step <> 'clear') > 1",
			Args: []any{key, state, string(list), key}},
		rq.Stmt{SQL: "UPDATE forseti_alert SET step = 'clear'" + ended, Args: []any{key, state, string(list)}})
	return err
}

// NoteEvent keeps the alert for a message. The same message twice is one.
func (s *Store) NoteEvent(ctx context.Context, key, message, data string, endsAt int64) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: "INSERT INTO forseti_alert (key, about, data, step, ends_at, tenant_id) VALUES (?, ?, ?, 'raise', ?, ?) " +
		"ON CONFLICT (key, about) DO NOTHING", Args: []any{key, message, data, endsAt, s.Tenant}})
	return err
}

// EndEvents lets an alert be cleared when the last message for it is over at a time, in milliseconds. A clear that was not told
// yet stays: the raise of a later message waits for it.
func (s *Store) EndEvents(ctx context.Context, key string, now int64) error {
	_, err := s.DB.Exec(ctx,
		rq.Stmt{SQL: "DELETE FROM forseti_alert WHERE key = ? AND ends_at <= ? AND step <> 'clear' AND about <> " +
			"(SELECT about FROM forseti_alert WHERE key = ? ORDER BY ends_at DESC, about DESC LIMIT 1)", Args: []any{key, now, key}},
		// If one is left that is over, it is the last one.
		rq.Stmt{SQL: "UPDATE forseti_alert SET step = 'clear' WHERE key = ? AND ends_at <= ? AND step <> 'clear'", Args: []any{key, now}})
	return err
}

// untold are the rows that wait for the queue, and that no copy has taken upon itself since a time. A raise waits until a
// clear of the same alert was told, or the clear could come after it.
const untold = " FROM forseti_alert a WHERE step <> 'raised' AND asked_at <= ? AND " +
	"NOT (step = 'raise' AND EXISTS (SELECT 1 FROM forseti_alert c WHERE c.key = a.key AND c.step = 'clear'))"

// Untold gives alerts that nobody has told of since a time.
func (s *Store) Untold(ctx context.Context, since int64) ([]domain.Alert, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: "SELECT key, about, data, step, asked_at" + untold + " ORDER BY key, about LIMIT 100",
		Args: []any{since}})
	if err != nil {
		return nil, err
	}
	var out []domain.Alert
	for rows.Next() {
		var a domain.Alert
		if err := rows.Scan(&a.Key, &a.About, &a.Data, &a.Step, &a.AskedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// TakeAlert takes it upon this copy to tell of an alert, and answers false when another copy did or the alert has changed.
func (s *Store) TakeAlert(ctx context.Context, a domain.Alert, now int64) (bool, error) {
	done, err := s.DB.Exec(ctx, rq.Stmt{SQL: "UPDATE forseti_alert SET asked_at = ? WHERE key = ? AND about = ? AND step = ? AND asked_at = ?",
		Args: []any{now, a.Key, a.About, a.Step, a.AskedAt}})
	return err == nil && done[0].RowsAffected == 1, err
}

// AlertTold notes that the queue has taken what was told.
func (s *Store) AlertTold(ctx context.Context, a domain.Alert) error {
	q := rq.Stmt{SQL: "UPDATE forseti_alert SET step = 'raised' WHERE key = ? AND about = ? AND step = 'raise'", Args: []any{a.Key, a.About}}
	if a.Step == domain.Clear {
		q.SQL = "DELETE FROM forseti_alert WHERE key = ? AND about = ? AND step = 'clear'"
	}
	_, err := s.DB.Exec(ctx, q)
	return err
}
