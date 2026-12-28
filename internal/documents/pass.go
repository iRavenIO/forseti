package documents

import (
	"context"
	"time"

	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/logx"
)

const (
	passEvery = time.Minute
	lookEvery = 5 * time.Second
)

// Pass writes every published record again, so that a cache that was emptied has them back.
type Pass struct {
	Write func(ctx context.Context) error
	Clock clock.Clock

	last time.Time
}

// Due writes the records when the last time is 60 seconds ago, and tells whether it did.
func (p *Pass) Due(ctx context.Context) bool {
	now := p.Clock.Now()
	if since := now.Sub(p.last); since >= 0 && since < passEvery {
		return false
	}
	p.last = now
	if err := p.Write(ctx); err != nil && ctx.Err() == nil {
		logx.Event(ctx, "heads.not_written")
	}
	return true
}

// Run looks again and again until ctx ends.
func (p *Pass) Run(ctx context.Context) {
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for {
		p.Due(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
