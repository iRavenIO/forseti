package view

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/forseti/envelope"
)

func TestPlaceOf(t *testing.T) {
	for _, c := range []struct {
		place, facts string
		good         bool
	}{
		{"cluster", `{"time":"2027-01-04T22:30:00+01:00","repo.host":"git.test","repo.labels":["a"]}`, true},
		{"device", "", true},
		{"", `{}`, false},
		{"moon", `{}`, false},
		{"cluster", `[]`, false},
		{"cluster", `{"time":"22:30"}`, false},
		{"cluster", `{"time.minute":7}`, false},
		{"cluster", `{"place":"device"}`, false},
		{"cluster", `{"repo.size":7}`, false},
		{"cluster", `{"repo.labels":[1]}`, false},
	} {
		q := url.Values{}
		if c.place != "" {
			q.Set("place", c.place)
		}
		if c.facts != "" {
			q.Set("facts", c.facts)
		}
		got, err := placeOf(q)
		require.Equal(t, c.good, err == nil, "%s %s: %v", c.place, c.facts, err)
		if c.good {
			require.Equal(t, envelope.Place(c.place), got.at)
		}
	}
	got, err := placeOf(nil)
	require.NoError(t, err)
	require.Empty(t, got.at)
}
