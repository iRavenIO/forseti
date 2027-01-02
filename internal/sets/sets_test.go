package sets

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/testkit"
)

type rows struct {
	lines []string
	fault error
}

func (r *rows) SawSet(_ context.Context, kind string, groups []string, count int64) error {
	if r.fault == nil {
		r.lines = append(r.lines, fmt.Sprintf("%s%v%d", kind, groups, count))
	}
	return r.fault
}

func TestSeen_WritesASetOnceAnHour(t *testing.T) {
	now, table := testkit.Clock(time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)), &rows{}
	s := &Seen{Table: table, Clock: now}
	note := func(groups ...string) { s.Note(t.Context(), "run", groups) }
	note("a", "b")
	note("a", "b")
	note("a")
	now.Add(59 * time.Minute)
	note("a", "b")
	require.Equal(t, []string{"run[a b]1", "run[a]1"}, table.lines)
	now.Add(time.Minute)
	note("a", "b")
	require.Equal(t, "run[a b]3", table.lines[2])

	// What the store did not take is counted again.
	now.Add(time.Hour)
	table.fault = errors.New("down")
	note("a", "b")
	table.fault = nil
	note("a", "b")
	require.Equal(t, "run[a b]2", table.lines[3])

	// The fetches of the day before do not count for the new one.
	note("a", "b")
	now.Add(24 * time.Hour)
	note("a", "b")
	require.Equal(t, "run[a b]1", table.lines[4])
}
