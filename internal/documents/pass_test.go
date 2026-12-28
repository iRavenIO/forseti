package documents

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/testkit"
)

func TestPass_EverySixtySeconds(t *testing.T) {
	clock, passes := testkit.Clock(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)), 0
	p := &Pass{Clock: clock, Write: func(context.Context) error {
		passes++
		return errors.New("the cache is away")
	}}
	require.True(t, p.Due(t.Context()))
	require.False(t, p.Due(t.Context()))
	clock.Add(59 * time.Second)
	require.False(t, p.Due(t.Context()))
	clock.Add(time.Second)
	require.True(t, p.Due(t.Context()))
	require.Equal(t, 2, passes)
	// A clock that was put back does not stop the passes.
	clock.Add(-time.Hour)
	require.True(t, p.Due(t.Context()))
}
